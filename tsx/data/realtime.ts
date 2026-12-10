// The AppSync `graphql-ws` dialect (not `graphql-transport-ws`), as a Sans-I/O state machine.
// Feed it socket events and clock ticks; carry out the actions it returns.
import { AmplifyError, CORE_CODES } from "../core/error";
import { type Authorization, headerObject } from "./auth";
import type { RealtimeEndpoint } from "./endpoint";
import { DATA_CODES } from "./error";
import { type GraphQLRequest, errorList, errorSummary, isUnauthorized, requestBody } from "./graphql";

export const DEFAULT_CONNECTION_TIMEOUT_MS = 300_000;
export const ACK_TIMEOUT_MS = 15_000;
export const START_ACK_TIMEOUT_MS = 15_000;
const NORMAL_CLOSURE = 1000;

export type RealtimeEvent =
  | { type: "connected"; connectionTimeoutMs: number }
  | { type: "started"; id: string }
  | { type: "data"; id: string; payload: unknown }
  | { type: "completed"; id: string }
  | { type: "failed"; id: string; error: AmplifyError }
  | { type: "cancelled"; id: string }
  | { type: "disconnected"; error: AmplifyError | null };

export type Action =
  | { kind: "send"; text: string }
  | { kind: "close"; code: number; reason: string }
  | { kind: "emit"; event: RealtimeEvent };

type Phase =
  | { name: "connecting"; deadline: number }
  | { name: "ready"; kaDeadline: number }
  | { name: "closed" };

type SubState = { name: "queued" } | { name: "starting"; deadline: number } | { name: "active" };

interface Subscription {
  id: string;
  start: string;
  state: SubState;
}

const emit = (event: RealtimeEvent): Action => ({ kind: "emit", event });
const send = (frame: unknown): Action => ({ kind: "send", text: JSON.stringify(frame) });

// One `graphql-ws` socket. Every subscription ends in exactly one of `completed`,
// `failed` or `cancelled`, and the connection emits `disconnected` once.
export class RealtimeConnection {
  private phase: Phase;
  private timeoutMs = DEFAULT_CONNECTION_TIMEOUT_MS;
  private subs: Subscription[] = [];

  // Starts the clock for the handshake and `connection_ack` together.
  constructor(
    private readonly endpoint: RealtimeEndpoint,
    unixMs: number,
  ) {
    this.phase = { name: "connecting", deadline: unixMs + ACK_TIMEOUT_MS };
  }

  isClosed(): boolean {
    return this.phase.name === "closed";
  }

  hasSubscriptions(): boolean {
    return this.subs.length > 0;
  }

  nextDeadline(): number | null {
    if (this.phase.name === "closed") return null;
    let next = this.phase.name === "connecting" ? this.phase.deadline : this.phase.kaDeadline;
    for (const sub of this.subs) {
      if (sub.state.name === "starting") next = Math.min(next, sub.state.deadline);
    }
    return next;
  }

  opened(): Action[] {
    return this.phase.name === "connecting" ? [send({ type: "connection_init" })] : [];
  }

  subscribe(id: string, request: GraphQLRequest, auth: Authorization, unixMs: number): Action[] {
    if (this.isClosed()) {
      throw new AmplifyError(DATA_CODES.connectionClosed, "the Real-Time connection is closed");
    }
    if (!id || this.subs.some((sub) => sub.id === id)) {
      throw new AmplifyError(CORE_CODES.invalidArgument, "subscription ids must be non-empty and unique");
    }
    const data = requestBody(request);
    // A start is authorized like a POST of its `data` to the GraphQL endpoint.
    const authorization = headerObject(auth, this.endpoint.host, this.endpoint.graphqlUrl, data, unixMs);
    const start = JSON.stringify({
      id,
      payload: { data, extensions: { authorization } },
      type: "start",
    });
    if (this.phase.name === "ready") {
      this.subs.push({ id, start, state: { name: "starting", deadline: unixMs + START_ACK_TIMEOUT_MS } });
      return [{ kind: "send", text: start }];
    }
    this.subs.push({ id, start, state: { name: "queued" } });
    return [];
  }

  unsubscribe(id: string): Action[] {
    const sub = this.take(id);
    if (!sub) return [];
    const actions: Action[] = [];
    if (sub.state.name !== "queued") actions.push(send({ id, type: "stop" }));
    actions.push(emit({ type: "cancelled", id }));
    return actions;
  }

  received(text: string, unixMs: number): Action[] {
    if (this.isClosed()) return [];
    let message: Record<string, unknown>;
    try {
      message = JSON.parse(text);
    } catch {
      return this.fail(new AmplifyError(CORE_CODES.parseError, "a Real-Time frame is not JSON"));
    }
    if (message === null || typeof message !== "object") return [];
    const id = typeof message.id === "string" ? message.id : null;
    switch (message.type) {
      case "connection_ack":
        return this.acknowledged(message, unixMs);
      case "ka":
        if (this.phase.name === "ready") {
          this.phase = { name: "ready", kaDeadline: unixMs + this.timeoutMs };
        }
        return [];
      case "start_ack": {
        const sub = id === null ? undefined : this.find(id);
        if (!sub || sub.state.name === "active") return [];
        sub.state = { name: "active" };
        return [emit({ type: "started", id: sub.id })];
      }
      case "data": {
        const sub = id === null ? undefined : this.find(id);
        if (!sub) return [];
        return [emit({ type: "data", id: sub.id, payload: message.payload ?? null })];
      }
      case "complete": {
        const sub = id === null ? undefined : this.take(id);
        return sub ? [emit({ type: "completed", id: sub.id })] : [];
      }
      case "error":
      case "connection_error": {
        if (message.type === "error" && id !== null) {
          const sub = this.take(id);
          if (!sub) return [];
          return [emit({ type: "failed", id: sub.id, error: frameError(message, DATA_CODES.subscriptionFailed) })];
        }
        return this.fail(frameError(message, DATA_CODES.connectionFailed));
      }
      default:
        return [];
    }
  }

  tick(unixMs: number): Action[] {
    const phase = this.phase;
    if (phase.name === "closed") return [];
    if (phase.name === "connecting" && unixMs >= phase.deadline) {
      return this.fail(new AmplifyError(DATA_CODES.timeout, `no connection_ack within ${ACK_TIMEOUT_MS} ms`));
    }
    if (phase.name === "ready" && unixMs >= phase.kaDeadline) {
      return this.fail(
        new AmplifyError(DATA_CODES.connectionLost, `no keep-alive within ${this.timeoutMs} ms`),
      );
    }
    const actions: Action[] = [];
    const late = this.subs.filter((sub) => sub.state.name === "starting" && unixMs >= sub.state.deadline);
    for (const sub of late) {
      this.take(sub.id);
      actions.push(send({ id: sub.id, type: "stop" }));
      actions.push(
        emit({
          type: "failed",
          id: sub.id,
          error: new AmplifyError(DATA_CODES.timeout, `no start_ack within ${START_ACK_TIMEOUT_MS} ms`),
        }),
      );
    }
    return actions;
  }

  // The socket closed or failed to open.
  closed(code: number): Action[] {
    if (this.isClosed()) return [];
    this.phase = { name: "closed" };
    const error = new AmplifyError(DATA_CODES.connectionLost, `the socket closed with code ${code}`);
    return [...this.drain((id) => ({ type: "failed", id, error })), emit({ type: "disconnected", error })];
  }

  // The caller is done: every live subscription is cancelled.
  close(): Action[] {
    if (this.isClosed()) return [];
    this.phase = { name: "closed" };
    return [
      { kind: "close", code: NORMAL_CLOSURE, reason: "closed" },
      ...this.drain((id) => ({ type: "cancelled", id })),
      emit({ type: "disconnected", error: null }),
    ];
  }

  private acknowledged(message: Record<string, unknown>, unixMs: number): Action[] {
    if (this.phase.name !== "connecting") return [];
    const payload = message.payload as { connectionTimeoutMs?: unknown } | undefined;
    const timeout = payload?.connectionTimeoutMs;
    this.timeoutMs =
      typeof timeout === "number" && Number.isInteger(timeout) && timeout > 0
        ? timeout
        : DEFAULT_CONNECTION_TIMEOUT_MS;
    this.phase = { name: "ready", kaDeadline: unixMs + this.timeoutMs };
    const actions: Action[] = [emit({ type: "connected", connectionTimeoutMs: this.timeoutMs })];
    for (const sub of this.subs) {
      if (sub.state.name === "queued") {
        sub.state = { name: "starting", deadline: unixMs + START_ACK_TIMEOUT_MS };
        actions.push({ kind: "send", text: sub.start });
      }
    }
    return actions;
  }

  private fail(error: AmplifyError): Action[] {
    this.phase = { name: "closed" };
    return [
      { kind: "close", code: NORMAL_CLOSURE, reason: error.code },
      ...this.drain((id) => ({ type: "failed", id, error })),
      emit({ type: "disconnected", error }),
    ];
  }

  private drain(terminal: (id: string) => RealtimeEvent): Action[] {
    const subs = this.subs;
    this.subs = [];
    return subs.map((sub) => emit(terminal(sub.id)));
  }

  private find(id: string): Subscription | undefined {
    return this.subs.find((sub) => sub.id === id);
  }

  private take(id: string): Subscription | undefined {
    const at = this.subs.findIndex((sub) => sub.id === id);
    return at < 0 ? undefined : this.subs.splice(at, 1)[0];
  }
}

function frameError(message: Record<string, unknown>, code: string): AmplifyError {
  const errors = errorList((message.payload as { errors?: unknown } | undefined)?.errors);
  return new AmplifyError(isUnauthorized(errors) ? DATA_CODES.unauthorized : code, errorSummary(errors));
}
