import { AmplifyError, CORE_CODES, toAmplifyError } from "./error";
import { clockOffsetMs, type HttpRequest, type HttpResponse, setClockOffsetMs, withTimeout } from "./transport";

export const REQUEST_TIMEOUT_MS = 30_000;

const SKEW_THRESHOLD_MS = 4 * 60 * 1000;

const SKEW_MARKERS = [
  "RequestTimeTooSkewed",
  "InvalidSignatureException",
  "RequestExpired",
  "RequestInTheFuture",
  "SignatureDoesNotMatch",
  "Signature expired",
  "Signature not yet current",
  "AuthFailure",
];

const THROTTLE_MARKERS = [
  "ThrottlingException",
  "TooManyRequestsException",
  "RequestLimitExceeded",
  "ProvisionedThroughputExceededException",
  "SlowDown",
];

export interface RetryPolicy {
  maxAttempts: number;
  baseDelayMs: number;
  maxDelayMs: number;
}

export const DEFAULT_RETRY: RetryPolicy = { maxAttempts: 3, baseDelayMs: 200, maxDelayMs: 5_000 };
export const NO_RETRY: RetryPolicy = { maxAttempts: 1, baseDelayMs: 0, maxDelayMs: 0 };

export type Retry = "idempotent" | "throttled";

export function retryDelayMs(policy: RetryPolicy, attempt: number, random = Math.random()): number {
  const cap = Math.min(policy.baseDelayMs * 2 ** Math.min(attempt - 1, 20), policy.maxDelayMs);
  return Math.floor(cap / 2 + random * (cap / 2));
}

export function isRetryable(status: number, body: string, retry: Retry): boolean {
  const throttled =
    status === 429 ||
    ((status === 400 || status === 503) && THROTTLE_MARKERS.some((marker) => body.includes(marker)));
  return throttled || (retry === "idempotent" && [500, 502, 503, 504].includes(status));
}

function header(response: HttpResponse, name: string): string | undefined {
  return response.headers.find(([key]) => key.toLowerCase() === name)?.[1];
}

export function correctClock(response: HttpResponse, localUnixMs: number): boolean {
  const kind = header(response, "x-amzn-errortype") ?? "";
  if (!SKEW_MARKERS.some((marker) => response.text.includes(marker) || kind.includes(marker))) return false;
  const stamp = header(response, "date") ?? /<ServerTime>([^<]+)<\/ServerTime>/.exec(response.text)?.[1];
  const server = stamp === undefined ? Number.NaN : Date.parse(stamp);
  if (!Number.isFinite(server)) return false;
  const offset = server - localUnixMs;
  if (Math.abs(offset - clockOffsetMs()) < SKEW_THRESHOLD_MS) return false;
  setClockOffsetMs(offset);
  return true;
}

export async function sendWithRetry(
  policy: RetryPolicy,
  retry: Retry,
  attempt: () => Promise<HttpResponse>,
): Promise<HttpResponse> {
  let tries = 1;
  let corrected = false;
  for (;;) {
    let response: HttpResponse | null = null;
    let failure: unknown;
    try {
      response = await attempt();
    } catch (thrown) {
      failure = thrown;
    }
    let again = false;
    if (response === null) {
      const { code } = toAmplifyError(failure);
      again = retry === "idempotent" && (code === CORE_CODES.network || code === CORE_CODES.timeout);
    } else if (!response.ok) {
      if (!corrected && correctClock(response, Date.now())) {
        corrected = true;
        continue;
      }
      again = isRetryable(response.status, response.text, retry);
    }
    if (!again || tries >= policy.maxAttempts) {
      if (response === null) throw failure;
      return response;
    }
    await new Promise((resolve) => setTimeout(resolve, retryDelayMs(policy, tries)));
    tries += 1;
  }
}

export type HttpSend = (request: HttpRequest) => Promise<HttpResponse>;

export async function sendBounded(
  transport: HttpSend,
  build: () => HttpRequest,
  policy: RetryPolicy,
  retry: Retry,
  timeoutMs: number,
): Promise<HttpResponse> {
  const controller = new AbortController();
  const attempt = async () => {
    if (controller.signal.aborted) throw new AmplifyError(CORE_CODES.hostError, "the request was abandoned");
    return transport({ ...build(), signal: controller.signal });
  };
  try {
    return await withTimeout(sendWithRetry(policy, retry, attempt), timeoutMs);
  } finally {
    controller.abort();
  }
}
