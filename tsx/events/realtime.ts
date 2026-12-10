// The `aws-appsync-event-ws` protocol as a Sans-I/O state machine.
// Feed it socket events and clock ticks; carry out the actions it returns.
import { AmplifyError, CORE_CODES } from "../core/error";
import { type Authorization, headerObject } from "./auth";
import type { EventsEndpoint } from "./endpoint";
import { EVENTS_CODES } from "./error";
import { type PublishResult, encodeEvents, errorsError, publishResult } from "./publish";
import { validateChannel, validateId } from "./validate";

export const DEFAULT_CONNECTION_TIMEOUT_MS = 300_000;
export const ACK_TIMEOUT_MS = 15_000;
export const OPERATION_TIMEOUT_MS = 15_000;
const NORMAL_CLOSURE = 1000;

export type EventsEvent =
  | { type: "connected"; connectionTimeoutMs: number }
  | { type: "subscribed"; id: string }
  // `event` is the frame's JSON string parsed; a string that is not JSON stays a string.
  | { type: "data"; id: string; event: unknown }
  | { type: "published"; id: string; result: PublishResult }
  | { type: "failed"; id: string; error: AmplifyError }
  | { type: "cancelled"; id: string }
  | { type: "disconnected"; error: AmplifyError | null };

export type Action =
  | { kind: "send"; text: string }
  | { kind: "close"; code: number; reason: string }
  | { kind: "emit"; event: EventsEvent };

type Phase =
  | { name: "connecting"; deadline: number }
  | { name: "ready"; kaDeadline: number }
  | { name: "closed" };

type Kind = "subscribe" | "publish";
type State = { name: "queued" } | { name: "pending"; deadline: number } | { name: "active" };

interface Operation {
  id: string;
  kind: Kind;
  frame: string;
  state: State;
}

const emit = (event: EventsEvent): Action => ({ kind: "emit", event });
const unsubscribeFrame = (id: string): Action => ({
  kind: "send",
  text: JSON.stringify({ id, type: "unsubscribe" }),
});

// One `aws-appsync-event-ws` socket. Every subscription and publish ends in exactly one of
// `published`, `failed` or `cancelled`, and the connection emits `disconnected` once.
export class EventsConnection {
  private phase: Phase;
  private timeoutMs = DEFAULT_CONNECTION_TIMEOUT_MS;
  private ops: Operation[] = [];

  // Starts the clock for the handshake and `connection_ack` together.
  constructor(
    private readonly endpoint: EventsEndpoint,
    unixMs: number,
  ) {
    this.phase = { name: "connecting", deadline: unixMs + ACK_TIMEOUT_MS };
  }

  isClosed(): boolean {
    return this.phase.name === "closed";
  }

  hasOperations(): boolean {
    return this.ops.length > 0;
  }

  nextDeadline(): number | null {
    if (this.phase.name === "closed") return null;
    let next = this.phase.name === "connecting" ? this.phase.deadline : this.phase.kaDeadline;
    for (const op of this.ops) {
      if (op.state.name === "pending") next = Math.min(next, op.state.deadline);
    }
    return next;
  }

  opened(): Action[] {
    return this.phase.name === "connecting"
      ? [{ kind: "send", text: JSON.stringify({ type: "connection_init" }) }]
      : [];
  }

  subscribe(id: string, channel: string, auth: Authorization, unixMs: number): Action[] {
    this.check(id);
    validateChannel(channel, true);
    // IAM signs the frame as a POST of {"channel"} to /event.
    const signed = JSON.stringify({ channel });
    const authorization = headerObject(auth, this.endpoint.host, this.endpoint.httpUrl, signed, unixMs);
    return this.enqueue(id, "subscribe", { authorization, channel, id, type: "subscribe" }, unixMs);
  }

  // At most five events, each sent as its own JSON string.
  publish(
    id: string,
    channel: string,
    events: unknown[],
    auth: Authorization,
    unixMs: number,
  ): Action[] {
    this.check(id);
    validateChannel(channel, false);
    const encoded = encodeEvents(events);
    const signed = JSON.stringify({ channel, events: encoded });
    const authorization = headerObject(auth, this.endpoint.host, this.endpoint.httpUrl, signed, unixMs);
    return this.enqueue(
      id,
      "publish",
      { authorization, channel, events: encoded, id, type: "publish" },
      unixMs,
    );
  }

  unsubscribe(id: string): Action[] {
    const op = this.take(id, "subscribe");
    if (!op) return [];
    const actions: Action[] = [];
    if (op.state.name !== "queued") actions.push(unsubscribeFrame(id));
    actions.push(emit({ type: "cancelled", id }));
    return actions;
  }

  received(text: string, unixMs: number): Action[] {
    if (this.isClosed()) return [];
    let message: Record<string, unknown>;
    try {
      message = JSON.parse(text);
    } catch {
      return this.fail(new AmplifyError(CORE_CODES.parseError, "an Events frame is not JSON"));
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
      case "subscribe_success": {
        const op = id === null ? undefined : this.find(id, "subscribe");
        if (!op || op.state.name === "active") return [];
        op.state = { name: "active" };
        return [emit({ type: "subscribed", id: op.id })];
      }
      case "subscribe_error":
        return id === null ? [] : this.failOp(id, "subscribe", message);
      case "data": {
        const op = id === null ? undefined : this.find(id, "subscribe");
        return op ? [emit({ type: "data", id: op.id, event: parseEvent(message.event) })] : [];
      }
      case "publish_success": {
        const op = id === null ? undefined : this.take(id, "publish");
        return op ? [emit({ type: "published", id: op.id, result: publishResult(message) })] : [];
      }
      case "publish_error":
        return id === null ? [] : this.failOp(id, "publish", message);
      case "error":
      case "connection_error":
        if (message.type === "error" && id !== null) return this.failOp(id, null, message);
        return this.fail(errorsError(message.errors, EVENTS_CODES.connectionFailed));
      default:
        return [];
    }
  }

  tick(unixMs: number): Action[] {
    const phase = this.phase;
    if (phase.name === "closed") return [];
    if (phase.name === "connecting" && unixMs >= phase.deadline) {
      return this.fail(new AmplifyError(EVENTS_CODES.timeout, `no connection_ack within ${ACK_TIMEOUT_MS} ms`));
    }
    if (phase.name === "ready" && unixMs >= phase.kaDeadline) {
      return this.fail(
        new AmplifyError(EVENTS_CODES.connectionLost, `no keep-alive within ${this.timeoutMs} ms`),
      );
    }
    const actions: Action[] = [];
    const late = this.ops.filter((op) => op.state.name === "pending" && unixMs >= op.state.deadline);
    for (const op of late) {
      this.take(op.id, null);
      if (op.kind === "subscribe") actions.push(unsubscribeFrame(op.id));
      actions.push(
        emit({
          type: "failed",
          id: op.id,
          error: new AmplifyError(EVENTS_CODES.timeout, `no answer within ${OPERATION_TIMEOUT_MS} ms`),
        }),
      );
    }
    return actions;
  }

  // The socket closed or failed to open.
  closed(code: number): Action[] {
    if (this.isClosed()) return [];
    this.phase = { name: "closed" };
    const error = new AmplifyError(EVENTS_CODES.connectionLost, `the socket closed with code ${code}`);
    return [...this.drain((id) => ({ type: "failed", id, error })), emit({ type: "disconnected", error })];
  }

  // The caller is done: every live operation is cancelled.
  close(): Action[] {
    if (this.isClosed()) return [];
    this.phase = { name: "closed" };
    return [
      { kind: "close", code: NORMAL_CLOSURE, reason: "closed" },
      ...this.drain((id) => ({ type: "cancelled", id })),
      emit({ type: "disconnected", error: null }),
    ];
  }

  private check(id: string): void {
    if (this.isClosed()) {
      throw new AmplifyError(EVENTS_CODES.connectionClosed, "the Events connection is closed");
    }
    validateId(id);
    if (this.ops.some((op) => op.id === id)) {
      throw new AmplifyError(EVENTS_CODES.invalidId, "the id is already in use on this connection");
    }
  }

  private enqueue(id: string, kind: Kind, frame: unknown, unixMs: number): Action[] {
    const text = JSON.stringify(frame);
    if (this.phase.name === "ready") {
      this.ops.push({ id, kind, frame: text, state: { name: "pending", deadline: unixMs + OPERATION_TIMEOUT_MS } });
      return [{ kind: "send", text }];
    }
    this.ops.push({ id, kind, frame: text, state: { name: "queued" } });
    return [];
  }

  private acknowledged(message: Record<string, unknown>, unixMs: number): Action[] {
    if (this.phase.name !== "connecting") return [];
    // Events puts connectionTimeoutMs at the top level, not under payload.
    const timeout = message.connectionTimeoutMs;
    this.timeoutMs =
      typeof timeout === "number" && Number.isInteger(timeout) && timeout > 0
        ? timeout
        : DEFAULT_CONNECTION_TIMEOUT_MS;
    this.phase = { name: "ready", kaDeadline: unixMs + this.timeoutMs };
    const actions: Action[] = [emit({ type: "connected", connectionTimeoutMs: this.timeoutMs })];
    for (const op of this.ops) {
      if (op.state.name === "queued") {
        op.state = { name: "pending", deadline: unixMs + OPERATION_TIMEOUT_MS };
        actions.push({ kind: "send", text: op.frame });
      }
    }
    return actions;
  }

  private failOp(id: string, kind: Kind | null, message: Record<string, unknown>): Action[] {
    const op = this.take(id, kind);
    if (!op) return [];
    const code = op.kind === "subscribe" ? EVENTS_CODES.subscribeFailed : EVENTS_CODES.publishFailed;
    return [emit({ type: "failed", id: op.id, error: errorsError(message.errors, code) })];
  }

  private fail(error: AmplifyError): Action[] {
    this.phase = { name: "closed" };
    return [
      { kind: "close", code: NORMAL_CLOSURE, reason: error.code },
      ...this.drain((id) => ({ type: "failed", id, error })),
      emit({ type: "disconnected", error }),
    ];
  }

  private drain(terminal: (id: string) => EventsEvent): Action[] {
    const ops = this.ops;
    this.ops = [];
    return ops.map((op) => emit(terminal(op.id)));
  }

  private find(id: string, kind: Kind): Operation | undefined {
    return this.ops.find((op) => op.id === id && op.kind === kind);
  }

  private take(id: string, kind: Kind | null): Operation | undefined {
    const at = this.ops.findIndex((op) => op.id === id && (kind === null || op.kind === kind));
    return at < 0 ? undefined : this.ops.splice(at, 1)[0];
  }
}

function parseEvent(event: unknown): unknown {
  if (typeof event !== "string") return event ?? null;
  try {
    return JSON.parse(event);
  } catch {
    return event;
  }
}
