import { AmplifyError, toAmplifyError } from "../core/error";
import { nowUnixMs } from "../core/transport";
import { type AuthMode, type Authorization, parseAuthMode } from "./auth";
import { type EventsEndpoint, connectRequest, eventsEndpoint } from "./endpoint";
import { EVENTS_CODES } from "./error";
import { type PublishResult, publish } from "./publish";
import { type Action, type EventsEvent, EventsConnection } from "./realtime";

// `custom.events` in `amplify_outputs.json`, as written there.
export interface EventsOutputs {
  url: string;
  aws_region: string;
  default_authorization_type: string;
  api_key?: string | null;
}

export interface EventsConfig {
  url: string;
  region: string;
  apiKey: string | null;
  defaultAuthMode: AuthMode;
}

export function eventsConfigFromOutputs(outputs: EventsOutputs): EventsConfig {
  return {
    url: outputs.url,
    region: outputs.aws_region,
    apiKey: outputs.api_key ?? null,
    defaultAuthMode: parseAuthMode(outputs.default_authorization_type),
  };
}

// `next` gets each event; `error` runs at most once, and never after the caller unsubscribed.
// `ready` runs once the server acknowledges; events published before then are never delivered.
export interface ChannelHandlers {
  next(event: unknown): void;
  ready?(): void;
  error?(error: AmplifyError): void;
}

export interface EventsSubscription {
  readonly id: string;
  unsubscribe(): void;
}

interface Pending {
  resolve(result: PublishResult): void;
  reject(error: AmplifyError): void;
}

interface Live {
  conn: EventsConnection;
  socket: WebSocket | null;
  channels: Map<string, ChannelHandlers>;
  publishes: Map<string, Pending>;
  timer: ReturnType<typeof setTimeout> | undefined;
}

export class EventsClient {
  readonly config: EventsConfig;
  readonly endpoint: EventsEndpoint;
  private live: Live | null = null;

  constructor(config: EventsConfig) {
    this.config = config;
    this.endpoint = eventsEndpoint(config.url);
  }

  // The configured API key as an `Authorization`, if the outputs carry one.
  apiKey(): Authorization | null {
    return this.config.apiKey ? { mode: "API_KEY", apiKey: this.config.apiKey } : null;
  }

  // Publishes 1 to 5 events over HTTP POST `/event`.
  publish(channel: string, events: unknown[], auth: Authorization): Promise<PublishResult> {
    return publish(this.endpoint, channel, events, auth);
  }

  // Shares one socket with subscriptions; it closes when nothing is left on it.
  subscribe(channel: string, auth: Authorization, handlers: ChannelHandlers): EventsSubscription {
    const id = crypto.randomUUID();
    const live = this.attach(auth, (conn, now) => conn.subscribe(id, channel, auth, now), (live) =>
      live.channels.set(id, handlers),
    );
    return {
      id,
      unsubscribe: () => {
        live.channels.delete(id);
        this.run(live, live.conn.unsubscribe(id));
      },
    };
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

  // Cancels every subscription and pending publish and closes the socket.
  close(): void {
    if (this.live) this.run(this.live, this.live.conn.close());
  }

  private attach(
    auth: Authorization,
    start: (conn: EventsConnection, now: number) => Action[],
    register: (live: Live) => void,
  ): Live {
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
    return live;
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
        dispatch(live, action.event);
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
}

function dispatch(live: Live, event: EventsEvent): void {
  switch (event.type) {
    case "data": {
      const handlers = live.channels.get(event.id);
      if (handlers) safely(() => handlers.next(event.event));
      return;
    }
    case "subscribed": {
      const handlers = live.channels.get(event.id);
      if (handlers) safely(() => handlers.ready?.());
      return;
    }
    case "published": {
      const pending = live.publishes.get(event.id);
      live.publishes.delete(event.id);
      pending?.resolve(event.result);
      return;
    }
    case "failed": {
      const handlers = live.channels.get(event.id);
      live.channels.delete(event.id);
      if (handlers) safely(() => handlers.error?.(event.error));
      const pending = live.publishes.get(event.id);
      live.publishes.delete(event.id);
      pending?.reject(event.error);
      return;
    }
    case "cancelled": {
      live.channels.delete(event.id);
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
