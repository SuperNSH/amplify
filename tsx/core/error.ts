import { redactText } from "./redact";

export const CORE_CODES = {
  accessDenied: "core/access-denied",
  hostError: "core/host-error",
  unavailable: "core/unavailable",
  timeout: "core/timeout",
  network: "core/network",
  invalidArgument: "core/invalid-argument",
  noApp: "core/no-app",
  parseError: "core/parse-error",
} as const;

const STABLE_PREFIXES = ["core/", "auth/", "data/", "events/", "storage/"];

/** `message` is the bare text, as in Rust; `toString()` adds the codes like Rust's `Display`. */
export class AmplifyError extends Error {
  readonly code: string;
  readonly nativeCode: string | null;

  constructor(code: string, message: string, nativeCode?: string) {
    super(message);
    this.name = "AmplifyError";
    this.code = code;
    this.nativeCode = nativeCode ?? null;
  }

  override toString(): string {
    return this.nativeCode ? `${this.code} (${this.nativeCode}): ${this.message}` : `${this.code}: ${this.message}`;
  }
}

const STABLE_BY_NATIVE: Record<string, string> = {
  ERR_ACCESS_DENIED: CORE_CODES.accessDenied,
  ERR_NSH_HOST_ERROR: CORE_CODES.hostError,
  ERR_FEATURE_UNAVAILABLE_ON_PLATFORM: CORE_CODES.unavailable,
  ETIMEDOUT: CORE_CODES.timeout,
};

export function isStableCode(code: string): boolean {
  return STABLE_PREFIXES.some((prefix) => code.startsWith(prefix));
}

/** Host and engine text is redacted: it can quote a presigned URL. */
export function fromHostCode(nativeCode: string, message: string): AmplifyError {
  return new AmplifyError(STABLE_BY_NATIVE[nativeCode] ?? CORE_CODES.network, redactText(message), nativeCode);
}

export function fromTransportMessage(message: string): AmplifyError {
  const refused = message.includes("is not granted") || message.includes("ERR_ACCESS_DENIED");
  return refused
    ? new AmplifyError(CORE_CODES.accessDenied, redactText(message), "ERR_ACCESS_DENIED")
    : new AmplifyError(CORE_CODES.network, redactText(message));
}

/** Keeps a namespaced code (`core/*`, `auth/*`, ...) and maps anything else as a native one. */
export function toAmplifyError(thrown: unknown): AmplifyError {
  if (thrown instanceof AmplifyError) return thrown;
  const raw = thrown as { code?: unknown; message?: unknown; nativeCode?: unknown } | null;
  const message =
    thrown instanceof Error ? thrown.message : typeof raw?.message === "string" ? raw.message : String(thrown);
  const code = typeof raw?.code === "string" ? raw.code : undefined;
  if (code !== undefined && isStableCode(code)) {
    const native = typeof raw?.nativeCode === "string" ? raw.nativeCode : undefined;
    return new AmplifyError(code, redactText(message), native);
  }
  if (code !== undefined) return fromHostCode(code, message);
  return fromTransportMessage(message);
}
