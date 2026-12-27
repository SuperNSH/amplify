import type { DataOutputs } from "../core/config";
import { AmplifyError, CORE_CODES, toAmplifyError } from "../core/error";
import { backoffMs, type ReconnectOptions, reconnectPolicy } from "../core/reconnect";
import { REQUEST_TIMEOUT_MS } from "../core/retry";
import type { SessionProvider } from "../core/session";
import { nowUnixMs, withTimeout } from "../core/transport";
import { type AuthMode, type Authorization, parseAuthMode } from "./auth";
import {
  type ConnectAuthTransport,
  type RealtimeEndpoint,
  connectRequest,
  realtimeEndpoint,
} from "./endpoint";
import { DATA_CODES } from "./error";
import { type GraphQLRequest, type GraphQLResponse, graphql, type RequestOptions } from "./graphql";
import { type Action, type RealtimeEvent, RealtimeConnection } from "./realtime";

export interface DataConfig {
  url: string;
  region: string;
  apiKey: string | null;
  defaultAuthMode: AuthMode;
}

export function dataConfigFromOutputs(outputs: DataOutputs): DataConfig {
  return {
    url: outputs.url,
    region: outputs.awsRegion,
    apiKey: outputs.apiKey,
    defaultAuthMode: parseAuthMode(outputs.defaultAuthorizationType),
  };
}

// `next` gets each `data` payload; then one of `error` or `complete`, or neither after unsubscribe.
// `ready` runs once the server acknowledges; payloads published before then are never delivered.
export interface SubscriptionHandlers {
  next(payload: unknown): void;
  ready?(): void;
  reconnecting?(error: AmplifyError): void;
  error?(error: AmplifyError): void;
  complete?(): void;
}

export interface DataSubscription {
  readonly id: string;
  unsubscribe(): void;
}

export interface DataClientOptions extends RequestOptions {
  transport?: ConnectAuthTransport;
  auth?: SessionProvider;
  reconnect?: ReconnectOptions | false;
}

export interface SubscribeOptions {
  refreshAuth?(): Promise<Authorization>;
}

interface Subscriber {
  readonly id: string;
  readonly request: GraphQLRequest;
  auth: Authorization;
  readonly handlers: SubscriptionHandlers;
  readonly refreshAuth: (() => Promise<Authorization>) | undefined;
  live: Live | null;
  established: boolean;
  readyAt: number | null;
  attempts: number;
  timer: ReturnType<typeof setTimeout> | undefined;
}

interface Live {
  conn: RealtimeConnection;
  socket: WebSocket | null;
  subscribers: Map<string, Subscriber>;
  timer: ReturnType<typeof setTimeout> | undefined;
}

export class DataClient {
  readonly config: DataConfig;
  readonly endpoint: RealtimeEndpoint;
  private readonly options: DataClientOptions;
  private readonly reconnect: Required<ReconnectOptions> | null;
  private readonly subscribers = new Set<Subscriber>();
  private readonly retrying = new Set<Subscriber>();
  private live: Live | null = null;

  constructor(config: DataConfig, options: DataClientOptions = {}) {
    this.config = config;
    this.endpoint = realtimeEndpoint(config.url);
    this.options = options;
    this.reconnect = reconnectPolicy(options.reconnect);
  }

  // The configured API key as an `Authorization`, if the outputs carry one.
  apiKey(): Authorization | null {
    return this.config.apiKey ? { mode: "API_KEY", apiKey: this.config.apiKey } : null;
  }

  async authorization(mode: AuthMode = this.config.defaultAuthMode): Promise<Authorization> {
    const missing = (what: string) => new AmplifyError(DATA_CODES.missingCredentials, `${mode} needs ${what}`);
    if (mode === "API_KEY") {
      const key = this.apiKey();
      if (key === null) throw missing("an api_key in amplify_outputs");
      return key;
    }
    if (mode !== "AMAZON_COGNITO_USER_POOLS" && mode !== "AWS_IAM") {
      throw new AmplifyError(DATA_CODES.invalidAuthMode, `pass the ${mode} token yourself`);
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

  graphql(request: GraphQLRequest, auth: Authorization): Promise<GraphQLResponse> {
    return graphql(this.config.url, auth, request, this.options);
  }

  async graphqlWithAuth(request: GraphQLRequest, mode?: AuthMode): Promise<GraphQLResponse> {
    const timeout = this.options.requestTimeoutMs ?? REQUEST_TIMEOUT_MS;
    return this.graphql(request, await withTimeout(this.authorization(mode), timeout));
  }

  // Shares one `graphql-ws` socket across subscriptions; it closes when the last one ends.
  subscribe(
    request: GraphQLRequest,
    auth: Authorization,
    handlers: SubscriptionHandlers,
    options: SubscribeOptions = {},
  ): DataSubscription {
    const sub: Subscriber = {
      id: crypto.randomUUID(),
      request,
      auth,
      handlers,
      refreshAuth: options.refreshAuth?.bind(options) ?? this.refresher(auth.mode),
      live: null,
      established: false,
      readyAt: null,
      attempts: 0,
      timer: undefined,
    };
    this.subscribers.add(sub);
    try {
      this.start(sub);
    } catch (error) {
      this.subscribers.delete(sub);
      throw error;
    }
    return { id: sub.id, unsubscribe: () => this.stop(sub) };
  }

  // Cancels every subscription and closes the socket.
  close(): void {
    for (const sub of [...this.subscribers]) this.release(sub);
    if (this.live) this.run(this.live, this.live.conn.close());
  }

  private refresher(mode: AuthMode): (() => Promise<Authorization>) | undefined {
    if (this.options.auth === undefined) return undefined;
    if (mode !== "AMAZON_COGNITO_USER_POOLS" && mode !== "AWS_IAM") return undefined;
    return () => this.authorization(mode);
  }

  private start(sub: Subscriber): void {
    const now = nowUnixMs();
    // A closed socket can still be `this.live` while its error handlers run.
    const existing = this.live && !this.live.conn.isClosed() ? this.live : null;
    const transport = this.options.transport ?? "subprotocol";
    const socketRequest = existing ? null : connectRequest(this.endpoint, sub.auth, transport, now);
    const live: Live = existing ?? {
      conn: new RealtimeConnection(this.endpoint, now),
      socket: null,
      subscribers: new Map(),
      timer: undefined,
    };
    // Validation and signing throw here, before any socket opens.
    const actions = live.conn.subscribe(sub.id, sub.request, sub.auth, now);
    sub.live = live;
    live.subscribers.set(sub.id, sub);
    if (socketRequest) {
      this.live = live;
      this.open(live, socketRequest.url, socketRequest.protocols);
    }
    this.run(live, actions);
  }

  private stop(sub: Subscriber): void {
    const live = sub.live;
    this.release(sub);
    if (live) this.run(live, live.conn.unsubscribe(sub.id));
  }

  private release(sub: Subscriber): void {
    this.subscribers.delete(sub);
    this.retrying.delete(sub);
    clearTimeout(sub.timer);
    sub.live?.subscribers.delete(sub.id);
    sub.live = null;
  }

  private fail(sub: Subscriber, error: AmplifyError): void {
    this.release(sub);
    safely(() => sub.handlers.error?.(error));
  }

  private open(live: Live, url: string, protocols: string[]): void {
    let socket: WebSocket;
    try {
      // Browsers allow no handshake headers; auth rides in the subprotocols or the query.
      socket = new WebSocket(url, protocols);
    } catch (error) {
      // The caller hears this as the thrown error, not also through `handlers.error`.
      live.subscribers.clear();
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
    if (!live.conn.hasSubscriptions()) {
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

  private dispatch(live: Live, event: RealtimeEvent, lost: boolean): void {
    if (event.type === "connected" || event.type === "disconnected") return;
    const sub = live.subscribers.get(event.id);
    if (!sub) return;
    switch (event.type) {
      case "started":
        sub.established = true;
        sub.readyAt = nowUnixMs();
        safely(() => sub.handlers.ready?.());
        return;
      case "data":
        safely(() => sub.handlers.next(event.payload));
        return;
      case "completed":
        this.release(sub);
        safely(() => sub.handlers.complete?.());
        return;
      case "failed":
        live.subscribers.delete(sub.id);
        sub.live = null;
        if (!(lost && this.retry(sub, event.error))) this.fail(sub, event.error);
        return;
      case "cancelled":
        this.release(sub);
        return;
    }
  }

  private retry(sub: Subscriber, error: AmplifyError): boolean {
    const policy = this.reconnect;
    if (!policy || !sub.established) return false;
    if (sub.readyAt !== null && nowUnixMs() - sub.readyAt >= policy.maxDelayMs) sub.attempts = 0;
    sub.readyAt = null;
    if (sub.attempts >= policy.attempts) return false;
    sub.attempts += 1;
    this.retrying.add(sub);
    sub.timer = setTimeout(() => void this.reopen(sub), backoffMs(sub.attempts, policy, Math.random()));
    safely(() => sub.handlers.reconnecting?.(error));
    return true;
  }

  private async reopen(sub: Subscriber): Promise<void> {
    if (sub.refreshAuth) {
      try {
        sub.auth = await withTimeout(sub.refreshAuth(), REFRESH_AUTH_TIMEOUT_MS);
      } catch (thrown) {
        if (!this.retrying.delete(sub)) return;
        const error = toAmplifyError(thrown);
        const transient = error.code === CORE_CODES.network || error.code === CORE_CODES.timeout;
        if (!(transient && this.retry(sub, error))) this.fail(sub, error);
        return;
      }
    }
    if (!this.retrying.delete(sub)) return;
    try {
      this.start(sub);
    } catch (thrown) {
      this.fail(sub, toAmplifyError(thrown));
    }
  }
}

const REFRESH_AUTH_TIMEOUT_MS = 30_000;

function isConnectionLoss(error: AmplifyError): boolean {
  return error.code === DATA_CODES.connectionLost || error.code === DATA_CODES.timeout;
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
