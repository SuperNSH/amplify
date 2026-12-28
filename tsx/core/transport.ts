import { AmplifyError, CORE_CODES, toAmplifyError } from "./error";

export interface HttpRequest {
  method: string;
  url: string;
  headers: [string, string][];
  body?: string | Uint8Array;
  signal?: AbortSignal;
}

export interface HttpResponse {
  status: number;
  ok: boolean;
  headers: [string, string][];
  text: string;
}

// Browsers drop these from fetch, so a request that relies on them diverges by platform.
const FORBIDDEN_HEADERS = ["host", "content-length"];

export function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
}

export function checkHeaders(headers: [string, string][]): void {
  const bad = headers.find(([name]) => FORBIDDEN_HEADERS.includes(name.toLowerCase()));
  if (bad) {
    throw new AmplifyError(
      CORE_CODES.invalidArgument,
      `the \`${bad[0]}\` header is set by the platform; remove it from the request`,
    );
  }
}

/** Header pairs as fetch takes them. Repeated names join with ", " as HTTP folds them;
 * a plain object would keep only the last value of a name SigV4 signed as all of them. */
export function headerRecord(headers: [string, string][]): Record<string, string> {
  const out: Record<string, string> = {};
  const names = new Map<string, string>();
  for (const [name, value] of headers) {
    const key = name.toLowerCase();
    const first = names.get(key);
    if (first === undefined) {
      names.set(key, name);
      out[name] = value;
    } else {
      out[first] = `${out[first]}, ${value}`;
    }
  }
  return out;
}

// fetch takes only ArrayBuffer-backed views; a SharedArrayBuffer-backed one is copied.
function bodyInit(body: string | Uint8Array | undefined): string | Uint8Array<ArrayBuffer> | undefined {
  if (body === undefined || typeof body === "string") return body;
  return body.buffer instanceof ArrayBuffer ? (body as Uint8Array<ArrayBuffer>) : new Uint8Array(body);
}

/** One fetch, never with `credentials: "include"`: Cognito answers CORS with `*`. */
export async function send(request: HttpRequest): Promise<HttpResponse> {
  checkHeaders(request.headers);
  try {
    const response = await fetch(request.url, {
      method: request.method,
      headers: headerRecord(request.headers),
      body: bodyInit(request.body),
      signal: request.signal,
    });
    const headers: [string, string][] = [];
    response.headers.forEach((value: string, name: string) => headers.push([name, value]));
    return { status: response.status, ok: response.ok, headers, text: await response.text() };
  } catch (error) {
    throw toAmplifyError(error);
  }
}

/** `promise`, or `core/timeout` once `timeoutMs` passes; the engine's fetch has no deadline. */
export function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new AmplifyError(CORE_CODES.timeout, `no answer within ${timeoutMs} ms`)),
      timeoutMs,
    );
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}

let clockOffset = 0;

export function clockOffsetMs(): number {
  return clockOffset;
}

export function setClockOffsetMs(offset: number): void {
  clockOffset = offset;
}

export function nowUnixMs(): number {
  return Date.now() + clockOffset;
}

export async function sendWithin(
  transport: (request: HttpRequest) => Promise<HttpResponse>,
  request: HttpRequest,
  timeoutMs: number,
): Promise<HttpResponse> {
  const controller = new AbortController();
  const cancel = () => controller.abort();
  request.signal?.addEventListener("abort", cancel);
  if (request.signal?.aborted) controller.abort();
  try {
    return await withTimeout(transport({ ...request, signal: controller.signal }), timeoutMs);
  } catch (error) {
    controller.abort();
    throw error;
  } finally {
    request.signal?.removeEventListener("abort", cancel);
  }
}
