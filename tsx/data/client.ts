import { type AmplifyError, toAmplifyError } from "../core/error";
import { nowUnixMs } from "../core/transport";
import { type AuthMode, type Authorization, parseAuthMode } from "./auth";
import {
  type ConnectAuthTransport,
  type RealtimeEndpoint,
  connectRequest,
  realtimeEndpoint,
} from "./endpoint";
import { type GraphQLRequest, type GraphQLResponse, graphql } from "./graphql";
import { type Action, type RealtimeEvent, RealtimeConnection } from "./realtime";

// The `data` block of `amplify_outputs.json`, as written there.
export interface DataOutputs {
  aws_region: string;
  url: string;
  api_key?: string | null;
  default_authorization_type: string;
}

export interface DataConfig {
  url: string;
  region: string;
  apiKey: string | null;
  defaultAuthMode: AuthMode;
}

export function dataConfigFromOutputs(outputs: DataOutputs): DataConfig {
  return {
    url: outputs.url,
    region: outputs.aws_region,
    apiKey: outputs.api_key ?? null,
    defaultAuthMode: parseAuthMode(outputs.default_authorization_type),
  };
}

// `next` gets each `data` payload; then one of `error` or `complete`, or neither after unsubscribe.
// `ready` runs once the server acknowledges; payloads published before then are never delivered.
export interface SubscriptionHandlers {
  next(payload: unknown): void;
  ready?(): void;
  error?(error: AmplifyError): void;
  complete?(): void;
}

export interface DataSubscription {
  readonly id: string;
  unsubscribe(): void;
}

export interface DataClientOptions {
  transport?: ConnectAuthTransport;
}

interface Live {
  conn: RealtimeConnection;
  socket: WebSocket | null;
  handlers: Map<string, SubscriptionHandlers>;
  timer: ReturnType<typeof setTimeout> | undefined;
}

export class DataClient {
  readonly config: DataConfig;
  readonly endpoint: RealtimeEndpoint;
  private readonly transport: ConnectAuthTransport;
  private live: Live | null = null;

  constructor(config: DataConfig, options: DataClientOptions = {}) {
    this.config = config;
    this.endpoint = realtimeEndpoint(config.url);
    this.transport = options.transport ?? "subprotocol";
  }

  // The configured API key as an `Authorization`, if the outputs carry one.
  apiKey(): Authorization | null {
    return this.config.apiKey ? { mode: "API_KEY", apiKey: this.config.apiKey } : null;
  }

  graphql(request: GraphQLRequest, auth: Authorization): Promise<GraphQLResponse> {
    return graphql(this.config.url, auth, request);
  }

  // Shares one `graphql-ws` socket across subscriptions; it closes when the last one ends.
  subscribe(
    request: GraphQLRequest,
    auth: Authorization,
    handlers: SubscriptionHandlers,
  ): DataSubscription {
    const id = crypto.randomUUID();
    const now = nowUnixMs();
    // A closed socket can still be `this.live` while its error handlers run.
    const existing = this.live && !this.live.conn.isClosed() ? this.live : null;
    const socketRequest = existing ? null : connectRequest(this.endpoint, auth, this.transport, now);
    const live: Live = existing ?? {
      conn: new RealtimeConnection(this.endpoint, now),
      socket: null,
      handlers: new Map(),
      timer: undefined,
    };
    // Validation and signing throw here, before any socket opens.
    const actions = live.conn.subscribe(id, request, auth, now);
    live.handlers.set(id, handlers);
    if (socketRequest) {
      this.live = live;
      this.open(live, socketRequest.url, socketRequest.protocols);
    }
    this.run(live, actions);
    return {
      id,
      unsubscribe: () => {
        live.handlers.delete(id);
        this.run(live, live.conn.unsubscribe(id));
      },
    };
  }

  // Cancels every subscription and closes the socket.
  close(): void {
    if (this.live) this.run(this.live, this.live.conn.close());
  }

  private open(live: Live, url: string, protocols: string[]): void {
    let socket: WebSocket;
    try {
      // Browsers allow no handshake headers; auth rides in the subprotocols or the query.
      socket = new WebSocket(url, protocols);
    } catch (error) {
      // The caller hears this as the thrown error, not also through `handlers.error`.
      live.handlers.clear();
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
}

function dispatch(live: Live, event: RealtimeEvent): void {
  if (event.type === "started") {
    const handlers = live.handlers.get(event.id);
    if (handlers) safely(() => handlers.ready?.());
    return;
  }
  if (event.type === "data") {
    const handlers = live.handlers.get(event.id);
    if (handlers) safely(() => handlers.next(event.payload));
    return;
  }
  if (event.type !== "failed" && event.type !== "completed" && event.type !== "cancelled") return;
  const handlers = live.handlers.get(event.id);
  live.handlers.delete(event.id);
  if (!handlers) return;
  if (event.type === "failed") safely(() => handlers.error?.(event.error));
  if (event.type === "completed") safely(() => handlers.complete?.());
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
