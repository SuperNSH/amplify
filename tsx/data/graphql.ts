import { AmplifyError, CORE_CODES } from "../core/error";
import { DEFAULT_RETRY, type HttpSend, REQUEST_TIMEOUT_MS, type RetryPolicy, sendBounded } from "../core/retry";
import { type HttpRequest, nowUnixMs, send } from "../core/transport";
import { type Authorization, httpHeaders } from "./auth";
import { DATA_CODES } from "./error";

export interface GraphQLRequest {
  query: string;
  variables?: Record<string, unknown>;
  operationName?: string;
}

export interface GraphQLError {
  message: string;
  errorType: string | null;
  raw: unknown;
}

// A 2xx answer. `errors` may be non-empty next to partial `data`.
export interface GraphQLResponse {
  data: unknown;
  errors: GraphQLError[];
}

// The JSON body; also the `data` string a Real-Time `start` carries. Keys in byte order, as in Rust.
export function requestBody(request: GraphQLRequest): string {
  const body: Record<string, unknown> = {};
  if (request.operationName !== undefined) body.operationName = request.operationName;
  body.query = request.query;
  body.variables = request.variables ?? {};
  return JSON.stringify(body);
}

export function errorList(value: unknown): GraphQLError[] {
  if (!Array.isArray(value)) return [];
  return value.map((raw) => {
    const item = (raw ?? {}) as { message?: unknown; errorType?: unknown };
    return {
      message: typeof item.message === "string" ? item.message : "",
      errorType: typeof item.errorType === "string" ? item.errorType : null,
      raw,
    };
  });
}

export function errorSummary(errors: GraphQLError[]): string {
  const first = errors[0];
  if (!first) return "no error detail";
  return first.errorType ? `${first.errorType}: ${first.message}` : first.message;
}

export function isUnauthorized(errors: GraphQLError[]): boolean {
  return errors.some((error) => error.errorType?.includes("Unauthorized") ?? false);
}

export function buildRequest(
  url: string,
  auth: Authorization,
  request: GraphQLRequest,
  unixMs: number,
): HttpRequest {
  const body = requestBody(request);
  return { method: "POST", url, headers: httpHeaders(auth, url, body, unixMs), body };
}

export function parseResponse(status: number, text: string): GraphQLResponse {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = undefined;
  }
  const object =
    parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  const errors = errorList(object?.errors);
  const data = object?.data ?? null;
  const ok = status >= 200 && status < 300;
  if (status === 401 || status === 403 || (ok && isUnauthorized(errors) && data === null)) {
    throw new AmplifyError(DATA_CODES.unauthorized, `HTTP ${status}: ${errorSummary(errors)}`);
  }
  if (!ok) {
    throw new AmplifyError(DATA_CODES.httpError, `HTTP ${status}: ${errorSummary(errors)}`);
  }
  if (!object) {
    throw new AmplifyError(CORE_CODES.parseError, `HTTP ${status} body is not a JSON object`);
  }
  if (data === null && errors.length > 0) {
    throw new AmplifyError(DATA_CODES.graphqlError, errorSummary(errors));
  }
  return { data, errors };
}

export interface RequestOptions {
  send?: HttpSend;
  requestTimeoutMs?: number;
  retry?: RetryPolicy;
}

export async function graphql(
  url: string,
  auth: Authorization,
  request: GraphQLRequest,
  options: RequestOptions = {},
): Promise<GraphQLResponse> {
  // A mutation that reached the server must not run twice.
  const kind = request.query.split(/[^A-Za-z]+/).includes("mutation") ? "throttled" : "idempotent";
  const response = await sendBounded(
    options.send ?? send,
    () => buildRequest(url, auth, request, nowUnixMs()),
    options.retry ?? DEFAULT_RETRY,
    kind,
    options.requestTimeoutMs ?? REQUEST_TIMEOUT_MS,
  );
  return parseResponse(response.status, response.text);
}
