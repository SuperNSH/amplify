import { AmplifyError } from "../core/error";
import type { AwsCredentials } from "../core/sigv4";
import { toHex, utf8 } from "../core/bytes";
import { hmacSha256, sha256 } from "../core/crypto";
import { awsDomain } from "../core/partition";
import type { BucketConfig } from "./config";

export const NO_BUCKET = "storage/no-bucket";
export const INVALID_PATH = "storage/invalid-path";
export const NO_IDENTITY_ID = "storage/no-identity-id";
export const NO_CREDENTIALS = "storage/no-credentials";
export const CREDENTIALS_EXPIRED = "storage/credentials-expired";
/** S3 refused the request's time window: the presigned URL expired, or the device clock
 * is wrong; retrying re-signs it. */
export const URL_EXPIRED = "storage/url-expired";
export const UNAUTHORIZED = "storage/unauthorized";
export const NOT_FOUND = "storage/not-found";
export const CANCELED = "storage/canceled";
export const UNKNOWN = "storage/unknown";
export const PAUSED = "storage/paused";
export const FILE_ERROR = "storage/file-error";
const INVALID_ARGUMENT = "core/invalid-argument";
const PARSE_ERROR = "core/parse-error";

/** S3's smallest part except the last; uploads up to this size go in one PUT. */
export const MIN_PART_SIZE = 5 * 1024 * 1024;
export const MAX_PARTS = 10_000;
export const DEFAULT_CHUNK_SIZE = 5 * 1024 * 1024;
export const MAX_COPY_SIZE = 5 * 1024 * 1024 * 1024;
export const COPY_PART_SIZE = 512 * 1024 * 1024;
export const DEFAULT_URL_EXPIRES_SECONDS = 900;
export const MAX_URL_EXPIRES_SECONDS = 7 * 24 * 60 * 60;
/** How long the presigned URL behind each direct request stays valid. */
export const REQUEST_EXPIRES_SECONDS = 300;

/** A signed request ready for fetch; auth lives in the query string, never in Host or Authorization. */
export interface S3Request {
  method: string;
  url: string;
  headers: [string, string][];
  body: Uint8Array | null;
  signal?: AbortSignal;
}

export function encodeRfc3986(text: string): string {
  return encodeURIComponent(text).replace(
    /[!'()*]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase(),
  );
}

function encodeKey(key: string): string {
  return key.split("/").map(encodeRfc3986).join("/");
}

function amzDate(unixMs: number): string {
  return new Date(unixMs).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
}

function compare(a: [string, string], b: [string, string]): number {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  return a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0;
}

/** Signs at one injected instant, byte for byte like rusty-s3's `sign_with_time`. */
export class S3Signer {
  readonly host: string;
  private readonly region: string;
  readonly #credentials: AwsCredentials;
  private readonly unixMs: number;

  constructor(bucket: BucketConfig, credentials: AwsCredentials, unixMs: number) {
    if (!Number.isFinite(unixMs)) {
      throw new AmplifyError(INVALID_ARGUMENT, "unixMs is out of range");
    }
    this.host = `${bucket.bucketName}.s3.${bucket.awsRegion}.${awsDomain(bucket.awsRegion)}`;
    this.region = bucket.awsRegion;
    this.#credentials = credentials;
    this.unixMs = unixMs;
  }

  presign(
    method: string,
    key: string | null,
    expiresSeconds: number,
    query: [string, string][] = [],
    signedHeaders: [string, string][] = [],
  ): string {
    const path = key === null ? "/" : "/" + encodeKey(key);
    const date = amzDate(this.unixMs);
    const day = date.slice(0, 8);
    const scope = `${day}/${this.region}/s3/aws4_request`;
    const headers: [string, string][] = [["host", this.host], ...signedHeaders];
    headers.sort(compare);
    const headerNames = headers.map(([name]) => name).join(";");
    const params: [string, string][] = [
      ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
      ["X-Amz-Credential", `${this.#credentials.accessKeyId}/${scope}`],
      ["X-Amz-Date", date],
      ["X-Amz-Expires", String(expiresSeconds)],
      ["X-Amz-SignedHeaders", headerNames],
      ...query,
    ];
    const token = this.#credentials.sessionToken;
    if (token) params.push(["X-Amz-Security-Token", token]);
    params.sort(compare);
    const canonicalQuery = params
      .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
      .join("&");
    const canonicalHeaders = headers
      .map(([name, value]) => `${name}:${value.trim().split(/\s+/).join(" ")}\n`)
      .join("");
    const canonical = [method, path, canonicalQuery, canonicalHeaders, headerNames, "UNSIGNED-PAYLOAD"].join("\n");
    const stringToSign = ["AWS4-HMAC-SHA256", date, scope, toHex(sha256(utf8(canonical)))].join("\n");
    let signingKey = hmacSha256(utf8("AWS4" + this.#credentials.secretAccessKey), utf8(day));
    for (const part of [this.region, "s3", "aws4_request"]) {
      signingKey = hmacSha256(signingKey, utf8(part));
    }
    const signature = toHex(hmacSha256(signingKey, utf8(stringToSign)));
    return `https://${this.host}${path}?${canonicalQuery}&X-Amz-Signature=${signature}`;
  }

  presignGet(key: string, expiresSeconds: number): string {
    return this.presign("GET", key, expiresSeconds);
  }

  getObject(key: string): S3Request {
    return request("GET", this.presignGet(key, REQUEST_EXPIRES_SECONDS));
  }

  getRange(key: string, start: number, end: number, etag: string | null): S3Request {
    const headers: [string, string][] = [["Range", byteRange(start, end)]];
    if (etag !== null) headers.push(["If-Match", etag]);
    return request("GET", this.presignGet(key, REQUEST_EXPIRES_SECONDS), headers);
  }

  listParts(key: string, uploadId: string, marker: number | null): S3Request {
    const query: [string, string][] = [["uploadId", uploadId]];
    if (marker !== null) query.push(["part-number-marker", String(marker)]);
    return request("GET", this.presign("GET", key, REQUEST_EXPIRES_SECONDS, query));
  }

  copyObject(key: string, source: string): S3Request {
    const headers: [string, string][] = [["x-amz-copy-source", source]];
    return request("PUT", this.presign("PUT", key, REQUEST_EXPIRES_SECONDS, [], headers), headers);
  }

  uploadPartCopy(
    key: string,
    partNumber: number,
    uploadId: string,
    source: string,
    start: number,
    end: number,
    etag: string | null,
  ): S3Request {
    const headers: [string, string][] = [
      ["x-amz-copy-source", source],
      ["x-amz-copy-source-range", byteRange(start, end)],
    ];
    if (etag !== null) headers.push(["x-amz-copy-source-if-match", etag]);
    const query: [string, string][] = [
      ["partNumber", String(partNumber)],
      ["uploadId", uploadId],
    ];
    return request("PUT", this.presign("PUT", key, REQUEST_EXPIRES_SECONDS, query, headers), headers);
  }

  headObject(key: string): S3Request {
    return request("HEAD", this.presign("HEAD", key, REQUEST_EXPIRES_SECONDS));
  }

  deleteObject(key: string): S3Request {
    return request("DELETE", this.presign("DELETE", key, REQUEST_EXPIRES_SECONDS));
  }

  putObject(key: string, body: Uint8Array, contentType: string, metadata: Record<string, string>): S3Request {
    const [signed, headers] = metadataHeaders(contentType, metadata);
    return request("PUT", this.presign("PUT", key, REQUEST_EXPIRES_SECONDS, [], signed), headers, body);
  }

  listObjects(prefix: string, delimiter: string | null, maxKeys: number | null, token: string | null): S3Request {
    const query: [string, string][] = [
      ["list-type", "2"],
      ["encoding-type", "url"],
      ["prefix", prefix],
    ];
    if (delimiter !== null) query.push(["delimiter", delimiter]);
    if (maxKeys !== null) query.push(["max-keys", String(Math.min(maxKeys, 65535))]);
    if (token !== null) query.push(["continuation-token", token]);
    return request("GET", this.presign("GET", null, REQUEST_EXPIRES_SECONDS, query));
  }

  createMultipart(key: string, contentType: string, metadata: Record<string, string>): S3Request {
    const [signed, headers] = metadataHeaders(contentType, metadata);
    const url = this.presign("POST", key, REQUEST_EXPIRES_SECONDS, [["uploads", "1"]], signed);
    return request("POST", url, headers);
  }

  uploadPart(key: string, partNumber: number, uploadId: string, body: Uint8Array): S3Request {
    const query: [string, string][] = [
      ["partNumber", String(partNumber)],
      ["uploadId", uploadId],
    ];
    return request("PUT", this.presign("PUT", key, REQUEST_EXPIRES_SECONDS, query), [], body);
  }

  completeMultipart(key: string, uploadId: string, etags: string[]): S3Request {
    const url = this.presign("POST", key, REQUEST_EXPIRES_SECONDS, [["uploadId", uploadId]]);
    const parts = etags
      .map((etag, i) => `<Part><ETag>${escapeXml(etag)}</ETag><PartNumber>${i + 1}</PartNumber></Part>`)
      .join("");
    return request("POST", url, [], utf8(`<CompleteMultipartUpload>${parts}</CompleteMultipartUpload>`));
  }

  abortMultipart(key: string, uploadId: string): S3Request {
    return request("DELETE", this.presign("DELETE", key, REQUEST_EXPIRES_SECONDS, [["uploadId", uploadId]]));
  }
}

/** url without its query string, which for a presigned URL is the credential. */
export function redactUrl(url: string): string {
  const at = url.indexOf("?");
  return at < 0 ? url : `${url.slice(0, at)}?<redacted>`;
}

const SIGNED_PARAMS = ["x-amz-security-token=", "x-amz-signature=", "x-amz-credential="];

/** text with every URL query and every SigV4 query parameter replaced by <redacted>. */
export function redactUrls(text: string): string {
  return text
    .split(/(\s|["'<>`])/)
    .map((word) => {
      const at = word.indexOf("?");
      if (at >= 0 && word.slice(0, at).includes("://")) return redactUrl(word);
      const lower = word.toLowerCase();
      return SIGNED_PARAMS.some((name) => lower.includes(name)) ? "<redacted>" : word;
    })
    .join("");
}

function request(method: string, url: string, headers: [string, string][] = [], body: Uint8Array | null = null): S3Request {
  return { method, url, headers, body };
}

// x-amz-meta-* must be signed or S3 rejects the request; Content-Type may stay unsigned.
function metadataHeaders(contentType: string, metadata: Record<string, string>): [[string, string][], [string, string][]] {
  const signed: [string, string][] = Object.keys(metadata)
    .sort()
    .map((name) => [`x-amz-meta-${name.toLowerCase()}`, metadata[name]]);
  return [signed, [["Content-Type", contentType], ...signed]];
}

function escapeXml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function unescapeXml(text: string): string {
  return text
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function byteRange(start: number, end: number): string {
  return `bytes=${start}-${end - 1}`;
}

export function copySource(bucketName: string, key: string): string {
  return `${bucketName}/${encodeKey(key)}`;
}

export interface UploadedPart {
  number: number;
  size: number;
  etag: string;
}

export function parsePartsPage(body: string): { parts: UploadedPart[]; nextMarker: number | null } {
  if (!body.includes("<ListPartsResult")) {
    throw new AmplifyError(PARSE_ERROR, "the ListParts answer is not valid XML");
  }
  const parts = xmlBlocks(body, "Part").map((block) => ({
    number: Number(xmlText(block, "PartNumber")),
    size: Number(xmlText(block, "Size")),
    etag: xmlText(block, "ETag") ?? "",
  }));
  const marker = xmlText(body, "IsTruncated") === "true" ? xmlText(body, "NextPartNumberMarker") : null;
  return { parts, nextMarker: marker === null ? null : Number(marker) };
}

export function parseCopy(body: string, key: string): string {
  if (body.includes("<Error>")) throw mapS3Error(200, body, key);
  const etag = xmlText(body, "ETag");
  if (etag === null) throw new AmplifyError(PARSE_ERROR, "the copy answer has no ETag");
  return etag.replaceAll("&#34;", '"');
}

/** Part byte ranges: 5 MiB parts, larger when 10,000 parts would not cover the upload. */
export function partRanges(total: number, minSize = MIN_PART_SIZE): [number, number][] {
  const size = Math.max(minSize, Math.ceil(total / MAX_PARTS), 1);
  const ranges: [number, number][] = [];
  for (let start = 0; start < total; start += size) ranges.push([start, Math.min(start + size, total)]);
  return ranges;
}

/** Clamps a presigned URL lifetime to S3's 7 days and to the credentials' expiry. */
export function urlExpiry(requestedSeconds: number, credentials: AwsCredentials, unixMs: number): number {
  if (!(requestedSeconds >= 1 && requestedSeconds <= MAX_URL_EXPIRES_SECONDS)) {
    throw new AmplifyError(INVALID_ARGUMENT, "expiresIn must be between 1 second and 7 days");
  }
  const requested = Math.floor(requestedSeconds);
  const expiration = credentials.expirationUnixMs;
  if (expiration === null || expiration === undefined) return requested;
  const left = Math.max(0, Math.trunc((expiration - unixMs) / 1000));
  if (left === 0) throw new AmplifyError(CREDENTIALS_EXPIRED, "the credentials have expired");
  return Math.min(requested, left);
}

export function ensureFresh(credentials: AwsCredentials, unixMs: number): void {
  const expiration = credentials.expirationUnixMs;
  if (expiration !== null && expiration !== undefined && expiration <= unixMs) {
    throw new AmplifyError(CREDENTIALS_EXPIRED, "the credentials have expired");
  }
}

function xmlText(body: string, tag: string): string | null {
  const match = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`).exec(body);
  const text = match ? unescapeXml(match[1].trim()) : "";
  return text === "" ? null : text;
}

function xmlBlocks(body: string, tag: string): string[] {
  return Array.from(body.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, "g")), (m) => m[1]);
}

/** Maps a failed S3 answer to a stable code; the S3 error code rides in nativeCode. */
export function mapS3Error(status: number, body: string, key: string): AmplifyError {
  const s3Code = xmlText(body, "Code");
  const message = xmlText(body, "Message") ?? "";
  let code = UNKNOWN;
  if (s3Code === "ExpiredToken" || s3Code === "TokenRefreshRequired") {
    code = CREDENTIALS_EXPIRED;
  } else if (
    s3Code === "RequestExpired" ||
    s3Code === "RequestTimeTooSkewed" ||
    (s3Code === "AccessDenied" &&
      (message.startsWith("Request has expired") || message.startsWith("Request is not yet valid")))
  ) {
    code = URL_EXPIRED;
  } else if (s3Code === "NoSuchKey" || s3Code === "NoSuchUpload" || s3Code === "NoSuchBucket" || status === 404) {
    code = NOT_FOUND;
  } else if (s3Code === "AccessDenied" || s3Code === "InvalidAccessKeyId" || status === 401 || status === 403) {
    code = UNAUTHORIZED;
  }
  return new AmplifyError(code, `S3 answered ${status} for ${key}`, s3Code ?? undefined);
}

export interface ObjectProperties {
  path: string;
  size: number | null;
  contentType: string | null;
  etag: string | null;
  lastModified: string | null;
  versionId: string | null;
  metadata: Record<string, string>;
}

export function propertiesFromHeaders(path: string, headers: [string, string][]): ObjectProperties {
  const header = (name: string) => headers.find(([key]) => key.toLowerCase() === name)?.[1] ?? null;
  const metadata: Record<string, string> = {};
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (lower.startsWith("x-amz-meta-")) metadata[lower.slice("x-amz-meta-".length)] = value;
  }
  const length = header("content-length");
  return {
    path,
    size: length !== null && /^\d+$/.test(length) ? Number(length) : null,
    contentType: header("content-type"),
    etag: header("etag"),
    lastModified: header("last-modified"),
    versionId: header("x-amz-version-id"),
    metadata,
  };
}

export interface ListItem {
  path: string;
  size: number | null;
  etag: string | null;
  lastModified: string | null;
}

export interface ListPage {
  items: ListItem[];
  excludedSubpaths: string[];
  nextToken: string | null;
}

function decodeKey(text: string): string {
  return decodeURIComponent(text.replace(/\+/g, " "));
}

export function parseListPage(body: string): ListPage {
  if (!body.includes("<ListBucketResult")) {
    throw new AmplifyError(PARSE_ERROR, "the ListObjectsV2 answer is not valid XML");
  }
  // With encoding-type=url, S3 form-encodes keys and prefixes (a space is +).
  const decode = xmlText(body, "EncodingType") === "url" ? decodeKey : (key: string) => key;
  const items = xmlBlocks(body, "Contents").map((block) => {
    const size = xmlText(block, "Size");
    return {
      path: decode(xmlText(block, "Key") ?? ""),
      size: size === null ? null : Number(size),
      etag: xmlText(block, "ETag"),
      lastModified: xmlText(block, "LastModified"),
    };
  });
  const excludedSubpaths = xmlBlocks(body, "CommonPrefixes").map((block) => decode(xmlText(block, "Prefix") ?? ""));
  const truncated = xmlText(body, "IsTruncated");
  const token = truncated === "false" ? null : xmlText(body, "NextContinuationToken");
  if (truncated === "true" && token === null) {
    throw new AmplifyError(PARSE_ERROR, "a truncated ListObjectsV2 answer has no continuation token");
  }
  return { items, excludedSubpaths, nextToken: token };
}

export function parseUploadId(body: string): string {
  const id = xmlText(body, "UploadId");
  if (id === null) throw new AmplifyError(PARSE_ERROR, "the CreateMultipartUpload answer has no UploadId");
  return id;
}

/** S3 can answer CompleteMultipartUpload with 200 and an <Error> body. */
export function parseComplete(body: string, key: string): string {
  if (body.includes("<Error>")) throw mapS3Error(200, body, key);
  const etag = xmlText(body, "ETag");
  if (etag === null) throw new AmplifyError(PARSE_ERROR, "the CompleteMultipartUpload answer has no ETag");
  return etag;
}
