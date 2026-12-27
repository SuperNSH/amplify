import { AmplifyError, CORE_CODES } from "../core/error";
import { DEFAULT_RETRY, type HttpSend, REQUEST_TIMEOUT_MS, type RetryPolicy, sendBounded } from "../core/retry";
import { type HttpRequest, nowUnixMs, send } from "../core/transport";
import { type Authorization, httpHeaders } from "./auth";
import type { EventsEndpoint } from "./endpoint";
import { EVENTS_CODES } from "./error";
import { validateBatch, validateChannel } from "./validate";

export interface PublishSuccess {
  identifier: string;
  index: number;
}

export interface PublishFailure {
  identifier: string;
  index: number;
  code: string | null;
  message: string;
}

// Per-event outcomes; a publish can partly succeed.
export interface PublishResult {
  successful: PublishSuccess[];
  failed: PublishFailure[];
}

type Json = Record<string, unknown>;

function items(value: unknown): Json[] {
  return Array.isArray(value) ? value.map((item) => (item ?? {}) as Json) : [];
}

const text = (value: unknown): string => (typeof value === "string" ? value : "");
const index = (value: unknown): number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : 0;

export function publishResult(value: Json): PublishResult {
  return {
    successful: items(value.successful).map((item) => ({
      identifier: text(item.identifier),
      index: index(item.index),
    })),
    failed: items(value.failed).map((item) => ({
      identifier: text(item.identifier),
      index: index(item.index),
      code:
        typeof item.code === "string"
          ? item.code
          : typeof item.code === "number"
            ? String(item.code)
            : null,
      message: text(item.message),
    })),
  };
}

// Each event travels as its own JSON string; JSON cannot encode undefined, BigInt or cycles.
export function encodeEvents(events: unknown[]): string[] {
  validateBatch(events.length);
  return events.map((event, index) => {
    let json: string | undefined;
    try {
      json = JSON.stringify(event);
    } catch {
      json = undefined;
    }
    if (json === undefined) {
      throw new AmplifyError(EVENTS_CODES.invalidBatch, `event ${index} is not JSON-serialisable`);
    }
    return json;
  });
}

// `errorType: message` of the first error, and whether any error is `Unauthorized*`.
function errorsDetail(errors: unknown): { unauthorized: boolean; summary: string } {
  const list = items(errors);
  const first = list[0];
  const kind = first && typeof first.errorType === "string" ? first.errorType : null;
  return {
    unauthorized: list.some((error) => text(error.errorType).includes("Unauthorized")),
    summary: !first ? "no error detail" : kind ? `${kind}: ${text(first.message)}` : text(first.message),
  };
}

// `Unauthorized*` errors become `events/unauthorized`; anything else takes `code`.
export function errorsError(errors: unknown, code: string): AmplifyError {
  const { unauthorized, summary } = errorsDetail(errors);
  return new AmplifyError(unauthorized ? EVENTS_CODES.unauthorized : code, summary);
}

export function buildPublishRequest(
  endpoint: EventsEndpoint,
  channel: string,
  events: unknown[],
  auth: Authorization,
  unixMs: number,
): HttpRequest {
  validateChannel(channel, false);
  const body = JSON.stringify({ channel, events: encodeEvents(events) });
  return { method: "POST", url: endpoint.httpUrl, headers: httpHeaders(auth, endpoint.httpUrl, body, unixMs), body };
}

export function parsePublishResponse(status: number, body: string): PublishResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    parsed = undefined;
  }
  const object =
    parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Json) : null;
  const ok = status >= 200 && status < 300;
  if (!ok) {
    const { unauthorized, summary } = errorsDetail(object?.errors);
    const code =
      status === 401 || status === 403 || unauthorized ? EVENTS_CODES.unauthorized : EVENTS_CODES.httpError;
    throw new AmplifyError(code, `HTTP ${status}: ${summary}`);
  }
  if (!object) {
    throw new AmplifyError(CORE_CODES.parseError, `HTTP ${status} body is not a JSON object`);
  }
  return publishResult(object);
}

export interface RequestOptions {
  send?: HttpSend;
  requestTimeoutMs?: number;
  retry?: RetryPolicy;
}

export async function publish(
  endpoint: EventsEndpoint,
  channel: string,
  events: unknown[],
  auth: Authorization,
  options: RequestOptions = {},
): Promise<PublishResult> {
  const response = await sendBounded(
    options.send ?? send,
    () => buildPublishRequest(endpoint, channel, events, auth, nowUnixMs()),
    options.retry ?? DEFAULT_RETRY,
    "throttled",
    options.requestTimeoutMs ?? REQUEST_TIMEOUT_MS,
  );
  return parsePublishResponse(response.status, response.text);
}
