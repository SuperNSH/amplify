import { utf8Decode } from "../core/bytes";
import type { AmplifyOutputs, StorageOutputs } from "../core/config";
import { AmplifyError, CORE_CODES, toAmplifyError } from "../core/error";
import { checkHeaders, nowUnixMs, withTimeout } from "../core/transport";
import { bucket as bucketConfig, storageOutputs, type BucketConfig, type Permission } from "./config";
import { checkAccess, locations, resolvePath, type Location, type StorageSession } from "./paths";
import {
  CANCELED,
  DEFAULT_URL_EXPIRES_SECONDS,
  MIN_PART_SIZE,
  NO_CREDENTIALS,
  S3Signer,
  UNKNOWN,
  ensureFresh,
  mapS3Error,
  parseComplete,
  parseListPage,
  parseUploadId,
  partRanges,
  propertiesFromHeaders,
  redactUrls,
  urlExpiry,
  type ListItem,
  type ObjectProperties,
  type S3Request,
} from "./wire";

export interface S3Response {
  status: number;
  headers: [string, string][];
  body: Uint8Array;
}

export type SessionProvider = () => Promise<StorageSession>;
export type StorageTransport = (request: S3Request) => Promise<S3Response>;

/** Stops an upload at the next request boundary; the upload then rejects with storage/canceled. */
export class CancelToken {
  private cancelled = false;

  cancel(): void {
    this.cancelled = true;
  }

  get isCancelled(): boolean {
    return this.cancelled;
  }
}

export interface TransferProgress {
  transferredBytes: number;
  totalBytes: number;
}

export interface UploadOptions {
  bucket?: string;
  contentType?: string;
  metadata?: Record<string, string>;
  onProgress?: (progress: TransferProgress) => void;
  cancel?: CancelToken;
}

export interface UploadResult {
  path: string;
  etag: string | null;
  size: number;
}

export interface DownloadResult {
  body: Uint8Array;
  properties: ObjectProperties;
}

export interface GetUrlOptions {
  bucket?: string;
  expiresInSeconds?: number;
  validateObjectExistence?: boolean;
}

export interface UrlResult {
  url: string;
  expiresAtUnixMs: number;
}

export interface ListOptions {
  bucket?: string;
  pageSize?: number;
  nextToken?: string;
  /** Follows every continuation token and ignores pageSize and nextToken. */
  listAll?: boolean;
  /** Lists one level: deeper keys come back as excludedSubpaths. */
  excludeSubpaths?: boolean;
}

export interface ListOutput {
  items: ListItem[];
  excludedSubpaths: string[];
  nextToken: string | null;
}

interface Call {
  config: BucketConfig;
  session: StorageSession;
  key: string;
  /** The request is allowed when the session holds any one of these. */
  actions: Permission[];
}

/** fetch with a binary body both ways; core's send reads bodies as text. */
export const fetchTransport: StorageTransport = async (request) => {
  checkHeaders(request.headers);
  try {
    const response = await fetch(request.url, {
      method: request.method,
      headers: Object.fromEntries(request.headers),
      body: (request.body ?? undefined) as BodyInit | undefined,
    });
    const headers: [string, string][] = [];
    response.headers.forEach((value, name) => headers.push([name, value]));
    return { status: response.status, headers, body: new Uint8Array(await response.arrayBuffer()) };
  } catch (thrown) {
    throw toAmplifyError(thrown);
  }
};

/** How long a request may go unanswered, before the time its body needs. */
const REQUEST_TIMEOUT_MS = 30_000;
/** A download's size is unknown, and S3 may take minutes to assemble a multipart upload. */
const LONG_TIMEOUT_MS = 600_000;

/** Amplify Gen 2 Storage over S3 presigned requests and fetch. */
export class AmplifyStorage {
  readonly outputs: StorageOutputs;
  private session: SessionProvider | null = null;
  private send: StorageTransport = fetchTransport;
  private clock: () => number = nowUnixMs;
  private requestTimeoutMs = REQUEST_TIMEOUT_MS;

  constructor(outputs: StorageOutputs) {
    this.outputs = outputs;
  }

  /** Throws storage/no-bucket when the outputs have no storage section. */
  static fromOutputs(outputs: AmplifyOutputs): AmplifyStorage {
    return new AmplifyStorage(storageOutputs(outputs));
  }

  /** Supplies fresh Identity Pool credentials and identity for every operation. */
  withSession(session: SessionProvider): AmplifyStorage {
    this.session = session;
    return this;
  }

  withTransport(send: StorageTransport): AmplifyStorage {
    this.send = send;
    return this;
  }

  withClock(clock: () => number): AmplifyStorage {
    this.clock = clock;
    return this;
  }

  /** How long a request may go unanswered, before the time its body needs; the default is 30 seconds. */
  withRequestTimeout(ms: number): AmplifyStorage {
    this.requestTimeoutMs = ms;
    return this;
  }

  async uploadData(path: string, data: Uint8Array, options: UploadOptions = {}): Promise<UploadResult> {
    checkMetadataNames(options.metadata ?? {});
    const call = await this.prepare(path, options.bucket, ["write"]);
    const total = data.length;
    const contentType = options.contentType ?? "application/octet-stream";
    const metadata = options.metadata ?? {};
    const cancelled = () => options.cancel?.isCancelled === true;
    const progress = (transferredBytes: number) =>
      options.onProgress?.({ transferredBytes, totalBytes: total });
    if (cancelled()) throw canceled(call.key);
    if (total <= MIN_PART_SIZE) {
      const signer = (await this.signer(call)).signer;
      const response = await this.fetchOk(signer.putObject(call.key, data, contentType, metadata), call.key);
      progress(total);
      return { path: call.key, etag: header(response, "etag"), size: total };
    }

    const creator = (await this.signer(call)).signer;
    const created = await this.fetchOk(creator.createMultipart(call.key, contentType, metadata), call.key);
    const uploadId = parseUploadId(utf8Decode(created.body));
    try {
      const etag = await this.uploadParts(call, uploadId, data, cancelled, progress);
      return { path: call.key, etag, size: total };
    } catch (error) {
      // Best effort: the upload's own error matters more than a failed abort.
      await this.signer(call)
        .then(({ signer }) => this.fetch(signer.abortMultipart(call.key, uploadId)))
        .catch(() => undefined);
      throw error;
    }
  }

  private async uploadParts(
    call: Call,
    uploadId: string,
    data: Uint8Array,
    cancelled: () => boolean,
    progress: (bytes: number) => void,
  ): Promise<string> {
    const etags: string[] = [];
    const ranges = partRanges(data.length);
    for (let index = 0; index < ranges.length; index++) {
      if (cancelled()) throw canceled(call.key);
      const [start, end] = ranges[index];
      const partNumber = index + 1;
      const { signer } = await this.signer(call);
      const request = signer.uploadPart(call.key, partNumber, uploadId, data.subarray(start, end));
      const response = await this.fetchOk(request, call.key);
      const etag = header(response, "etag");
      if (etag === null) {
        throw new AmplifyError(
          UNKNOWN,
          `part ${partNumber} came back without an ETag; the bucket CORS must expose ETag`,
        );
      }
      etags.push(etag);
      progress(end);
    }
    if (cancelled()) throw canceled(call.key);
    const { signer } = await this.signer(call);
    const response = await this.fetchOk(signer.completeMultipart(call.key, uploadId, etags), call.key, LONG_TIMEOUT_MS);
    return parseComplete(utf8Decode(response.body), call.key);
  }

  async downloadData(path: string, bucket?: string): Promise<DownloadResult> {
    const call = await this.prepare(path, bucket, ["get"]);
    const { signer } = await this.signer(call);
    const response = await this.fetchOk(signer.getObject(call.key), call.key, LONG_TIMEOUT_MS);
    return { body: response.body, properties: propertiesFromHeaders(call.key, response.headers) };
  }

  /** Amplify documents getProperties under list, but S3 itself needs s3:GetObject for HEAD. */
  async getProperties(path: string, bucket?: string): Promise<ObjectProperties> {
    const call = await this.prepare(path, bucket, ["list", "get"]);
    return this.head(call);
  }

  private async head(call: Call): Promise<ObjectProperties> {
    const { signer } = await this.signer(call);
    const response = await this.fetchOk(signer.headObject(call.key), call.key);
    return propertiesFromHeaders(call.key, response.headers);
  }

  /** A presigned GET URL, valid for expiresInSeconds or until the credentials expire. */
  async getUrl(path: string, options: GetUrlOptions = {}): Promise<UrlResult> {
    const call = await this.prepare(path, options.bucket, ["get"]);
    const { signer, now } = await this.signer(call);
    const seconds = urlExpiry(options.expiresInSeconds ?? DEFAULT_URL_EXPIRES_SECONDS, call.session.credentials, now);
    if (options.validateObjectExistence) await this.head(call);
    return { url: signer.presignGet(call.key, seconds), expiresAtUnixMs: now + seconds * 1000 };
  }

  async remove(path: string, bucket?: string): Promise<string> {
    const call = await this.prepare(path, bucket, ["delete"]);
    const { signer } = await this.signer(call);
    await this.fetchOk(signer.deleteObject(call.key), call.key);
    return call.key;
  }

  async list(path: string, options: ListOptions = {}): Promise<ListOutput> {
    const call = await this.prepare(path, options.bucket, ["list"]);
    const delimiter = options.excludeSubpaths ? "/" : null;
    const listAll = options.listAll === true;
    const output: ListOutput = { items: [], excludedSubpaths: [], nextToken: null };
    let token = listAll ? null : (options.nextToken ?? null);
    const pageSize = listAll ? null : (options.pageSize ?? null);
    for (;;) {
      const { signer } = await this.signer(call);
      const request = signer.listObjects(call.key, delimiter, pageSize, token);
      const response = await this.fetchOk(request, call.key);
      const page = parseListPage(utf8Decode(response.body));
      output.items.push(...page.items);
      output.excludedSubpaths.push(...page.excludedSubpaths);
      token = page.nextToken;
      if (!listAll || token === null) break;
    }
    output.nextToken = token;
    return output;
  }

  /** The prefixes the current session may reach in a bucket, from its Gen 2 rules. */
  async listLocations(bucket?: string): Promise<Location[]> {
    const config = bucketConfig(this.outputs, bucket);
    return locations(config, await this.currentSession());
  }

  private async currentSession(): Promise<StorageSession> {
    if (!this.session) {
      throw new AmplifyError(NO_CREDENTIALS, "storage has no session provider; call withSession");
    }
    return this.session();
  }

  private async prepare(path: string, bucket: string | undefined, actions: Permission[]): Promise<Call> {
    const config = bucketConfig(this.outputs, bucket);
    const session = await this.currentSession();
    ensureFresh(session.credentials, this.clock());
    const key = resolvePath(path, session.identityId);
    checkAny(config, session, key, actions);
    return { config, session, key, actions };
  }

  /** A signer for the next request at the current instant; each presigned URL lives only
   * REQUEST_EXPIRES_SECONDS, so one instant per operation would expire mid-upload or mid-list. */
  private async signer(call: Call): Promise<{ signer: S3Signer; now: number }> {
    let now = this.clock();
    if (isExpired(call.session, now)) {
      const session = await this.currentSession();
      now = this.clock();
      ensureFresh(session.credentials, now);
      checkAny(call.config, session, call.key, call.actions);
      call.session = session;
    }
    return { signer: new S3Signer(call.config, call.session.credentials, now), now };
  }

  private async fetch(
    request: S3Request,
    timeoutMs = deadlineMs(this.requestTimeoutMs, request.body?.length ?? 0),
  ): Promise<S3Response> {
    try {
      return await withTimeout(this.send(request), timeoutMs);
    } catch (thrown) {
      // A runtime error can quote the presigned URL, whose query carries the session token.
      const error = toAmplifyError(thrown);
      error.message = redactUrls(error.message);
      if (error.stack !== undefined) error.stack = redactUrls(error.stack);
      throw error;
    }
  }

  private async fetchOk(request: S3Request, key: string, timeoutMs?: number): Promise<S3Response> {
    const response = await this.fetch(request, timeoutMs);
    if (response.status >= 200 && response.status < 300) return response;
    throw mapS3Error(response.status, utf8Decode(response.body), key);
  }
}

function isExpired(session: StorageSession, now: number): boolean {
  const expiration = session.credentials.expirationUnixMs;
  return expiration !== null && expiration !== undefined && expiration <= now;
}

function checkAny(config: BucketConfig, session: StorageSession, key: string, actions: Permission[]): void {
  let denied: unknown = null;
  for (const action of actions) {
    try {
      checkAccess(config, session, key, action);
      return;
    } catch (error) {
      denied ??= error;
    }
  }
  throw denied;
}

function header(response: S3Response, name: string): string | null {
  return response.headers.find(([key]) => key.toLowerCase() === name)?.[1] ?? null;
}

/** Two keys that differ only by case sign one header twice, which S3 refuses. */
function checkMetadataNames(metadata: Record<string, string>): void {
  const names = Object.keys(metadata).map((name) => name.toLowerCase());
  if (new Set(names).size !== names.length) {
    throw new AmplifyError(CORE_CODES.invalidArgument, "two metadata keys differ only by case");
  }
}

/**
 * A body gets 16 bytes a millisecond on top of the request timeout, so a large part is not cut short.
 * Capped at 2^31 - 1 ms, the longest delay a JavaScript timer honours; the Rust crate caps the same way.
 */
function deadlineMs(requestTimeoutMs: number, bodyLength: number): number {
  return Math.min(requestTimeoutMs + Math.floor(bodyLength / 16), 2_147_483_647);
}

function canceled(key: string): AmplifyError {
  return new AmplifyError(CANCELED, `the upload of ${key} was canceled`);
}
