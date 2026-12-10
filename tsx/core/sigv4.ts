import { toHex, utf8 } from "./bytes";
import { hmacSha256, sha256 } from "./crypto";
import { AmplifyError, CORE_CODES } from "./error";

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string | null;
  expirationUnixMs?: number | null;
}

export interface SigV4Request {
  method: string;
  url: string;
  region: string;
  service: string;
  headers: [string, string][];
  payload: string | Uint8Array;
  unixMs: number;
}

/** What to attach to the request. `host` went into the signature but is never
 * sent as a header: the platform derives it from the URL. */
export interface SignedHeaders {
  authorization: string;
  amzDate: string;
  contentSha256: string;
  securityToken: string | null;
  host: string;
}

export interface CanonicalRequest {
  text: string;
  signedHeaders: string;
  payloadHash: string;
  host: string;
}

const SIGNER_HEADERS = ["host", "content-length", "authorization", "x-amz-date", "x-amz-security-token"];

export function signRequest(creds: AwsCredentials, req: SigV4Request): SignedHeaders {
  if (!creds.accessKeyId || !creds.secretAccessKey) {
    throw invalid("the credentials have no access key or secret");
  }
  if (creds.sessionToken === "") throw invalid("the credentials have an empty session token");
  if (!req.region || !req.service) throw invalid("a SigV4 request needs a region and a service");
  const date = amzDate(req.unixMs);
  const day = date.slice(0, 8);
  const canonical = canonicalRequest(req, date, creds.sessionToken ?? null);
  const scope = `${day}/${req.region}/${req.service}/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${date}\n${scope}\n${toHex(sha256(utf8(canonical.text)))}`;
  let key = hmacSha256(utf8(`AWS4${creds.secretAccessKey}`), utf8(day));
  for (const part of [req.region, req.service, "aws4_request"]) key = hmacSha256(key, utf8(part));
  const signature = toHex(hmacSha256(key, utf8(stringToSign)));
  return {
    authorization: `AWS4-HMAC-SHA256 Credential=${creds.accessKeyId}/${scope}, SignedHeaders=${canonical.signedHeaders}, Signature=${signature}`,
    amzDate: date,
    contentSha256: canonical.payloadHash,
    securityToken: creds.sessionToken ?? null,
    host: canonical.host,
  };
}

export function toHeaders(signed: SignedHeaders): [string, string][] {
  const headers: [string, string][] = [
    ["Authorization", signed.authorization],
    ["X-Amz-Date", signed.amzDate],
  ];
  if (signed.securityToken !== null) headers.push(["X-Amz-Security-Token", signed.securityToken]);
  return headers;
}

export function canonicalRequest(req: SigV4Request, date: string, sessionToken: string | null): CanonicalRequest {
  const target = parseTarget(req.url);
  const headers = new Map<string, string[]>();
  for (const [rawName, value] of req.headers) {
    const name = rawName.toLowerCase();
    if (SIGNER_HEADERS.includes(name)) {
      throw invalid(`the \`${name}\` header is set by the signer or the platform`);
    }
    headers.set(name, [...(headers.get(name) ?? []), value.trim().split(/\s+/).join(" ")]);
  }
  headers.set("host", [target.host]);
  headers.set("x-amz-date", [date]);
  if (sessionToken !== null) headers.set("x-amz-security-token", [sessionToken]);
  const payload = typeof req.payload === "string" ? utf8(req.payload) : req.payload;
  const supplied = headers.get("x-amz-content-sha256");
  const payloadHash = supplied ? supplied.join(",") : toHex(sha256(payload));
  const names = [...headers.keys()].sort(byBytes);
  const signedHeaders = names.join(";");
  const headerLines = names.map((name) => `${name}:${(headers.get(name) as string[]).join(",")}\n`).join("");
  const text = [
    req.method.toUpperCase(),
    isS3(req.service) ? s3Path(target.path) : canonicalPath(target.path),
    canonicalQuery(target.query),
    headerLines,
    signedHeaders,
    payloadHash,
  ].join("\n");
  const canonical = { signedHeaders, payloadHash, host: target.host } as CanonicalRequest;
  // Not enumerable: `text` holds the session token, so JSON.stringify and console.log
  // skip it, as the Rust type's Debug does.
  Object.defineProperty(canonical, "text", { value: text, enumerable: false });
  return canonical;
}

// Split by hand: a URL parser would re-encode the path before it is signed.
function parseTarget(url: string): { host: string; path: string; query: string } {
  const schemeEnd = url.indexOf("://");
  if (schemeEnd < 0) throw invalid("the URL has no scheme");
  const scheme = url.slice(0, schemeEnd).toLowerCase();
  let rest = url.slice(schemeEnd + 3);
  const authorityEnd = rest.search(/[/?#]/);
  let authority = authorityEnd < 0 ? rest : rest.slice(0, authorityEnd);
  authority = authority.slice(authority.lastIndexOf("@") + 1);
  let host = authority.toLowerCase();
  const defaultPort = scheme === "https" || scheme === "wss" ? ":443" : scheme === "http" || scheme === "ws" ? ":80" : null;
  if (defaultPort && host.endsWith(defaultPort)) host = host.slice(0, -defaultPort.length);
  if (host === "") throw invalid("the URL has no host");
  rest = authorityEnd < 0 ? "" : rest.slice(authorityEnd);
  const hash = rest.indexOf("#");
  if (hash >= 0) rest = rest.slice(0, hash);
  const question = rest.indexOf("?");
  return question < 0
    ? { host, path: rest, query: "" }
    : { host, path: rest.slice(0, question), query: rest.slice(question + 1) };
}

function isS3(service: string): boolean {
  return service === "s3" || service === "s3-object-lambda";
}

// Everything but S3 signs the wire path normalized and then encoded again (AWS's
// "encode twice"): `/a%20b` signs as `/a%2520b`, as botocore and the JS SDK do.
function canonicalPath(path: string): string {
  const segments: string[] = [];
  for (const segment of path.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") segments.pop();
    else segments.push(segment);
  }
  const trailing = segments.length > 0 && path.endsWith("/") ? "/" : "";
  return `/${segments.map((segment) => uriEncode(utf8(segment))).join("/")}${trailing}`;
}

// S3 keys are signed as sent: no dot or slash normalization, each segment encoded once.
function s3Path(path: string): string {
  if (path === "") return "/";
  return path
    .split("/")
    .map((segment) => uriEncode(percentDecode(segment)))
    .join("/");
}

function canonicalQuery(query: string): string {
  const pairs = query
    .split("&")
    .filter((pair) => pair !== "")
    .map((pair) => {
      const eq = pair.indexOf("=");
      const name = eq < 0 ? pair : pair.slice(0, eq);
      const value = eq < 0 ? "" : pair.slice(eq + 1);
      return [uriEncode(percentDecode(name)), uriEncode(percentDecode(value))] as [string, string];
    });
  pairs.sort((a, b) => byBytes(a[0], b[0]) || byBytes(a[1], b[1]));
  return pairs.map(([name, value]) => `${name}=${value}`).join("&");
}

function uriEncode(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    const char = String.fromCharCode(byte);
    out += /[A-Za-z0-9\-_.~]/.test(char) ? char : `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

function percentDecode(text: string): Uint8Array {
  const bytes = utf8(text);
  const out: number[] = [];
  for (let at = 0; at < bytes.length; at++) {
    const hex = String.fromCharCode(bytes[at + 1] ?? 0, bytes[at + 2] ?? 0);
    if (bytes[at] === 0x25 && at + 2 < bytes.length && /^[0-9a-fA-F]{2}$/.test(hex)) {
      out.push(parseInt(hex, 16));
      at += 2;
    } else {
      out.push(bytes[at]);
    }
  }
  return new Uint8Array(out);
}

// Canonical names and query pairs are ASCII here, so code-unit order is byte order.
function byBytes(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** `YYYYMMDDTHHMMSSZ` for a Unix millisecond time, with no clock read. */
export function amzDate(unixMs: number): string {
  if (!Number.isFinite(unixMs) || unixMs < 0) throw invalid("the signing time is before 1970");
  const secs = Math.floor(unixMs / 1000);
  const [year, month, day] = civilFromDays(Math.floor(secs / 86400));
  const rem = secs % 86400;
  const pad = (n: number, width = 2) => String(n).padStart(width, "0");
  return `${pad(year, 4)}${pad(month)}${pad(day)}T${pad(Math.floor(rem / 3600))}${pad(Math.floor((rem % 3600) / 60))}${pad(rem % 60)}Z`;
}

/** Days since 1970-01-01 to a [year, month, day] civil date (Hinnant's algorithm). */
export function civilFromDays(days: number): [number, number, number] {
  const z = days + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const day = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const month = mp < 10 ? mp + 3 : mp - 9;
  return [yoe + era * 400 + (month <= 2 ? 1 : 0), month, day];
}

function invalid(message: string): AmplifyError {
  return new AmplifyError(CORE_CODES.invalidArgument, message);
}
