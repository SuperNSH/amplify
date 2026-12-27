import type { EventsOutputs } from "../core/config";
import { AmplifyError, CORE_CODES, toAmplifyError } from "../core/error";
import { backoffMs, type ReconnectOptions, reconnectPolicy } from "../core/reconnect";
import { REQUEST_TIMEOUT_MS } from "../core/retry";
import type { SessionProvider } from "../core/session";
import { nowUnixMs, withTimeout } from "../core/transport";
import { type AuthMode, type Authorization, parseAuthMode } from "./auth";
import { type EventsEndpoint, connectRequest, eventsEndpoint } from "./endpoint";
import { EVENTS_CODES } from "./error";
import { type PublishResult, publish, type RequestOptions } from "./publish";
import { isConnectionLoss } from "./reconnect";
import { type Action, type EventsEvent, EventsConnection } from "./realtime";

export interface EventsConfig {
  url: string;
  region: string;
  apiKey: string | null;
  defaultAuthMode: AuthMode;
}

export function eventsConfigFromOutputs(outputs: EventsOutputs): EventsConfig {
  return {
    url: outputs.url,
    region: outputs.awsRegion,
    apiKey: outputs.apiKey,
    defaultAuthMode: parseAuthMode(outputs.defaultAuthorizationType),
  };
}

const REFRESH_AUTH_TIMEOUT_MS = 30_000;

export interface EventsClientOptions extends RequestOptions {
  auth?: SessionProvider;
  reconnect?: ReconnectOptions | false;
}

export interface ChannelHandlers {
  next(event: unknown): void;
  ready?(): void;
  reconnecting?(error: AmplifyError): void;
  error?(error: AmplifyError): void;
}

export interface SubscribeOptions {
  refreshAuth?(): Promise<Authorization>;
}

export interface EventsSubscription {
  readonly id: string;
  unsubscribe(): void;
}

interface Pending {
  resolve(result: PublishResult): void;
  reject(error: AmplifyError): void;
}

interface Channel {
  readonly id: string;
  readonly name: string;
  auth: Authorization;
  readonly handlers: ChannelHandlers;
  readonly options: SubscribeOptions;
  live: Live | null;
  established: boolean;
  readyAt: number | null;
  attempts: number;
  timer: ReturnType<typeof setTimeout> | undefined;
}

interface Live {
  conn: EventsConnection;
  socket: WebSocket | null;
  channels: Map<string, Channel>;
  publishes: Map<string, Pending>;
  timer: ReturnType<typeof setTimeout> | undefined;
}

export class EventsClient {
  readonly config: EventsConfig;
  readonly endpoint: EventsEndpoint;
  private readonly options: EventsClientOptions;
  private readonly reconnect: Required<ReconnectOptions> | null;
  private readonly subscriptions = new Set<Channel>();
  private readonly retrying = new Set<Channel>();
  private live: Live | null = null;

  constructor(config: EventsConfig, options: EventsClientOptions = {}) {
    this.config = config;
    this.endpoint = eventsEndpoint(config.url);
    this.options = options;
    this.reconnect = reconnectPolicy(options.reconnect);
  }

  // The configured API key as an `Authorization`, if the outputs carry one.
  apiKey(): Authorization | null {
    return this.config.apiKey ? { mode: "API_KEY", apiKey: this.config.apiKey } : null;
  }

  async authorization(mode: AuthMode = this.config.defaultAuthMode): Promise<Authorization> {
    const missing = (what: string) => new AmplifyError(EVENTS_CODES.missingCredentials, `${mode} needs ${what}`);
    if (mode === "API_KEY") {
      const key = this.apiKey();
      if (key === null) throw missing("an api_key in amplify_outputs");
      return key;
    }
    if (mode !== "AMAZON_COGNITO_USER_POOLS" && mode !== "AWS_IAM") {
      throw new AmplifyError(EVENTS_CODES.invalidAuthMode, `pass the ${mode} token yourself`);
    }
    if (this.options.auth === undefined) throw missing("an auth provider; pass the auth option");
    const session = await this.options.auth.providerSession(false);
    if (mode === "AWS_IAM") {
      if (session.credentials === null) throw session.credentialsError ?? missing("AWS credentials");
      return { mode, credentials: session.credentials, region: this.config.region };
    }
    if (session.accessToken === null) throw missing("a signed-in user");
    return { mode, token: session.accessToken };
  }

  // Publishes 1 to 5 events over HTTP POST `/event`.
  publish(channel: string, events: unknown[], auth: Authorization): Promise<PublishResult> {
    return publish(this.endpoint, channel, events, auth, this.options);
  }

  async publishWithAuth(channel: string, events: unknown[], mode?: AuthMode): Promise<PublishResult> {
    const timeout = this.options.requestTimeoutMs ?? REQUEST_TIMEOUT_MS;
    return this.publish(channel, events, await withTimeout(this.authorization(mode), timeout));
  }

  subscribe(channel: string, auth: Authorization, handlers: ChannelHandlers, options: SubscribeOptions = {}): EventsSubscription {
    const sub: Channel = {
      id: crypto.randomUUID(),
      name: channel,
      auth,
      handlers,
      options: { refreshAuth: options.refreshAuth?.bind(options) ?? this.refresher(auth.mode) },
      live: null,
      established: false,
      readyAt: null,
      attempts: 0,
      timer: undefined,
    };
    this.subscriptions.add(sub);
    try {
      this.start(sub);
    } catch (error) {
      this.subscriptions.delete(sub);
      throw error;
    }
    return { id: sub.id, unsubscribe: () => this.stop(sub) };
  }

  // Publishes 1 to 5 events over the socket.
  publishRealtime(channel: string, events: unknown[], auth: Authorization): Promise<PublishResult> {
    return new Promise((resolve, reject) => {
      const id = crypto.randomUUID();
      this.attach(auth, (conn, now) => conn.publish(id, channel, events, auth, now), (live) =>
        live.publishes.set(id, { resolve, reject }),
      );
    });
  }

  close(): void {
    for (const channel of [...this.subscriptions]) this.release(channel);
    if (this.live) this.run(this.live, this.live.conn.close());
  }

  private refresher(mode: AuthMode): (() => Promise<Authorization>) | undefined {
    if (this.options.auth === undefined) return undefined;
    if (mode !== "AMAZON_COGNITO_USER_POOLS" && mode !== "AWS_IAM") return undefined;
    return () => this.authorization(mode);
  }

  private start(channel: Channel): void {
    this.attach(
      channel.auth,
      (conn, now) => conn.subscribe(channel.id, channel.name, channel.auth, now),
      (live) => {
        channel.live = live;
        live.channels.set(channel.id, channel);
      },
    );
  }

  private stop(channel: Channel): void {
    const live = channel.live;
    this.release(channel);
    if (live) this.run(live, live.conn.unsubscribe(channel.id));
  }

  private release(channel: Channel): void {
    this.subscriptions.delete(channel);
    this.retrying.delete(channel);
    clearTimeout(channel.timer);
    channel.live?.channels.delete(channel.id);
    channel.live = null;
  }

  private fail(channel: Channel, error: AmplifyError): void {
    this.release(channel);
    safely(() => channel.handlers.error?.(error));
  }

  private attach(
    auth: Authorization,
    start: (conn: EventsConnection, now: number) => Action[],
    register: (live: Live) => void,
  ): void {
    const now = nowUnixMs();
    // A closed socket can still be `this.live` while its error handlers run.
    const existing = this.live && !this.live.conn.isClosed() ? this.live : null;
    const socketRequest = existing ? null : connectRequest(this.endpoint, auth, now);
    const live: Live = existing ?? {
      conn: new EventsConnection(this.endpoint, now),
      socket: null,
      channels: new Map(),
      publishes: new Map(),
      timer: undefined,
    };
    // Validation and signing throw here, before any socket opens.
    const actions = start(live.conn, now);
    register(live);
    if (socketRequest) {
      this.live = live;
      this.open(live, socketRequest.url, socketRequest.protocols);
    }
    this.run(live, actions);
  }

  private open(live: Live, url: string, protocols: string[]): void {
    let socket: WebSocket;
    try {
      // Events reads auth only from the subprotocols; browsers allow no handshake headers.
      socket = new WebSocket(url, protocols);
    } catch (error) {
      // The caller hears this as the thrown error, not also through a handler.
      live.channels.clear();
      live.publishes.clear();
      this.run(live, live.conn.closed(1006));
      throw toAmplifyError(error);
    }
    live.socket = socket;
    socket.onopen = () => this.run(live, live.conn.opened());
    socket.onmessage = (event) => {
      if (typeof event.data === "string") this.run(live, live.conn.received(event.data, nowUnixMs()));
    };
    socket.onclose = (event) => this.run(live, live.conn.closed(event.code));
    socket.onerror = () => {};
  }

  private run(live: Live, actions: Action[]): void {
    const lost = actions.some(
      (action) =>
        action.kind === "emit" &&
        action.event.type === "disconnected" &&
        action.event.error !== null &&
        isConnectionLoss(action.event.error),
    );
    for (const action of actions) {
      if (action.kind === "send") {
        try {
          live.socket?.send(action.text);
        } catch {
          this.run(live, live.conn.closed(1006));
          return;
        }
      } else if (action.kind === "close") {
        try {
          live.socket?.close(action.code, action.reason);
        } catch {
          // The socket is already gone; the state machine has resolved everything.
        }
      } else {
        this.dispatch(live, action.event, lost);
      }
    }
    if (live.timer !== undefined) clearTimeout(live.timer);
    live.timer = undefined;
    if (live.conn.isClosed()) {
      if (this.live === live) this.live = null;
      return;
    }
    if (!live.conn.hasOperations()) {
      this.run(live, live.conn.close());
      return;
    }
    const deadline = live.conn.nextDeadline();
    if (deadline !== null) {
      live.timer = setTimeout(
        () => this.run(live, live.conn.tick(nowUnixMs())),
        Math.max(0, deadline - nowUnixMs()),
      );
    }
  }

  private dispatch(live: Live, event: EventsEvent, lost: boolean): void {
    switch (event.type) {
      case "data": {
        const channel = live.channels.get(event.id);
        if (channel) safely(() => channel.handlers.next(event.event));
        return;
      }
      case "subscribed": {
        const channel = live.channels.get(event.id);
        if (!channel) return;
        channel.established = true;
        channel.readyAt = nowUnixMs();
        safely(() => channel.handlers.ready?.());
        return;
      }
      case "published": {
        const pending = live.publishes.get(event.id);
        live.publishes.delete(event.id);
        pending?.resolve(event.result);
        return;
      }
      case "failed": {
        const channel = live.channels.get(event.id);
        live.channels.delete(event.id);
        if (channel) {
          channel.live = null;
          if (!(lost && this.retry(channel, event.error))) this.fail(channel, event.error);
        }
        const pending = live.publishes.get(event.id);
        live.publishes.delete(event.id);
        pending?.reject(event.error);
        return;
      }
      case "cancelled": {
        const channel = live.channels.get(event.id);
        live.channels.delete(event.id);
        if (channel) channel.live = null;
        const pending = live.publishes.get(event.id);
        live.publishes.delete(event.id);
        pending?.reject(
          new AmplifyError(EVENTS_CODES.connectionClosed, "the connection closed before the publish was answered"),
        );
        return;
      }
      default:
        return;
    }
  }

  private retry(channel: Channel, error: AmplifyError): boolean {
    const policy = this.reconnect;
    if (!policy || !channel.established) return false;
    if (channel.readyAt !== null && nowUnixMs() - channel.readyAt >= policy.maxDelayMs) channel.attempts = 0;
    channel.readyAt = null;
    if (channel.attempts >= policy.attempts) return false;
    channel.attempts += 1;
    this.retrying.add(channel);
    channel.timer = setTimeout(() => void this.reopen(channel), backoffMs(channel.attempts, policy, Math.random()));
    safely(() => channel.handlers.reconnecting?.(error));
    return true;
  }

  private async reopen(channel: Channel): Promise<void> {
    if (channel.options.refreshAuth) {
      try {
        channel.auth = await withTimeout(channel.options.refreshAuth(), REFRESH_AUTH_TIMEOUT_MS);
      } catch (thrown) {
        if (!this.retrying.delete(channel)) return;
        const error = toAmplifyError(thrown);
        const transient = error.code === CORE_CODES.network || error.code === CORE_CODES.timeout;
        if (!(transient && this.retry(channel, error))) this.fail(channel, error);
        return;
      }
    }
    if (!this.retrying.delete(channel)) return;
    try {
      this.start(channel);
    } catch (thrown) {
      this.fail(channel, toAmplifyError(thrown));
    }
  }
}

// A throwing callback must not stop the state machine from resolving everyone else.
function safely(callback: () => void): void {
  try {
    callback();
  } catch (error) {
    queueMicrotask(() => {
      throw error;
    });
  }
}
