// Scrubs secrets out of text and values that may reach a log: presigned URLs carry
// live credentials in their query, and engine errors quote the URL they refused.

const SECRET_PARAM = /(^|[^A-Za-z0-9])(x-amz-security-token=|x-amz-signature=|x-amz-credential=|signature=|awsaccesskeyid=)[^&\s"'<>`]*/gi;
const URL_IN_TEXT = /[A-Za-z0-9+.-]*:\/\/[^\s"'<>`]*/g;
// No angle brackets: downstream redactors split words on them, and redacting twice
// must change nothing.
const REDACTED = "[redacted]";

/** `url` without userinfo or fragment, its query replaced by `?[redacted]`. */
export function redactUrl(url: string): string {
  const noFragment = url.split("#")[0];
  const mark = noFragment.indexOf("?");
  const bare = mark < 0 ? noFragment : noFragment.slice(0, mark);
  const query = mark < 0 ? "" : `?${REDACTED}`;
  const at = bare.indexOf("://");
  if (at < 0) return `${bare}${query}`;
  const rest = bare.slice(at + 3);
  const slash = rest.indexOf("/");
  const authority = slash < 0 ? rest : rest.slice(0, slash);
  const path = slash < 0 ? "" : rest.slice(slash);
  return `${bare.slice(0, at)}://${authority.slice(authority.lastIndexOf("@") + 1)}${path}${query}`;
}

/** `text` with every URL in it passed through {@link redactUrl} and any stray
 * credential query parameter's value replaced. */
export function redactText(text: string): string {
  return text.replace(URL_IN_TEXT, redactUrl).replace(SECRET_PARAM, `$1$2${REDACTED}`);
}

// Lower-cased field names whose values are secrets or message bodies.
const SECRET_KEYS = new Set([
  "accesstoken",
  "apikey",
  "authorization",
  "body",
  "custom",
  "idtoken",
  "password",
  "refreshtoken",
  "secretaccesskey",
  "secretblock",
  "securitytoken",
  "sessiontoken",
  "signature",
  "x-amz-security-token",
]);

/** A copy of `value` that is safe to log: what the Rust types' `Debug` hides is replaced. */
export function redactSecrets(value: unknown): unknown {
  return redactValue(value, new WeakSet());
}

function redactValue(value: unknown, seen: WeakSet<object>): unknown {
  if (typeof value === "string") return redactText(value);
  if (value === null || typeof value !== "object") return value;
  if (ArrayBuffer.isView(value)) return `[${value.byteLength} bytes]`;
  if (seen.has(value)) return "[circular]";
  seen.add(value);
  if (Array.isArray(value)) {
    // Header pairs: ["X-Amz-Security-Token", "..."].
    if (value.length === 2 && typeof value[0] === "string" && SECRET_KEYS.has(value[0].toLowerCase())) {
      return [value[0], REDACTED];
    }
    return value.map((item) => redactValue(item, seen));
  }
  const out: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    out[key] = SECRET_KEYS.has(key.toLowerCase()) && item !== null && item !== undefined ? REDACTED : redactValue(item, seen);
  }
  return out;
}
