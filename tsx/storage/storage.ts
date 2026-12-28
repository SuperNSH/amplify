import { utf8Decode } from "../core/bytes";
import type { AmplifyOutputs, StorageOutputs } from "../core/config";
import { AmplifyError, CORE_CODES, toAmplifyError } from "../core/error";
import { DEFAULT_RETRY, type Retry, type RetryPolicy, sendWithRetry } from "../core/retry";
import type { ProviderSession, SessionProvider as AuthProvider } from "../core/session";
import { checkHeaders, nowUnixMs, withTimeout } from "../core/transport";
import { bucket as bucketConfig, storageOutputs, type BucketConfig, type Permission } from "./config";
import { CancelToken } from "./control";
import { type FileSystem, NativeFileSystem } from "./files";
import { checkAccess, locations, resolvePath, type Location, type StorageSession } from "./paths";
import {
  COPY_PART_SIZE,
  DEFAULT_CHUNK_SIZE,
  DEFAULT_URL_EXPIRES_SECONDS,
  MAX_COPY_SIZE,
  NOT_FOUND,
  copySource,
  parseCopy,
  parsePartsPage,
  type UploadedPart,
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

export { CancelToken } from "./control";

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
  /** Continues an earlier multipart upload, keeping the parts S3 already has. */
  resumeUploadId?: string;
  /** Hears the multipart upload's id; with it a failed or paused upload is kept for resuming. */
  onUploadId?: (uploadId: string) => void;
}

export interface DownloadOptions {
  bucket?: string;
  onProgress?: (progress: TransferProgress) => void;
  cancel?: CancelToken;
  chunkSize?: number;
}

export interface CopyOptions {
  sourceBucket?: string;
  destinationBucket?: string;
  onProgress?: (progress: TransferProgress) => void;
  cancel?: CancelToken;
}

export interface CopyResult {
  path: string;
  etag: string | null;
  size: number;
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
      signal: request.signal,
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

interface Plan {
  retry: Retry;
  timeoutMs?: number;
  /** S3 can report a failure as an <Error> body under status 200. */
  errorsInBody?: boolean;
  signal?: AbortSignal;
}

const REPEATABLE: Plan = { retry: "idempotent" };
const CREATE: Plan = { retry: "throttled" };
const LARGE: Plan = { retry: "idempotent", timeoutMs: LONG_TIMEOUT_MS };
const FINISH: Plan = { retry: "idempotent", timeoutMs: LONG_TIMEOUT_MS, errorsInBody: true };

interface Source {
  size: number;
  read(start: number, end: number): Promise<Uint8Array>;
}

const CARRIED_HEADERS = ["cache-control", "content-disposition", "content-encoding", "content-language"];

/** Amplify Gen 2 Storage over S3 presigned requests and fetch. */
export class AmplifyStorage {
  readonly outputs: StorageOutputs;
  private session: SessionProvider | null = null;
  private send: StorageTransport = fetchTransport;
  private clock: () => number = nowUnixMs;
  private requestTimeoutMs = REQUEST_TIMEOUT_MS;
  private retry: RetryPolicy = DEFAULT_RETRY;
  private files: FileSystem = new NativeFileSystem();
  private refresh: SessionProvider | null = null;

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
    this.refresh = null;
    return this;
  }

  /** Takes credentials, identity and groups from Auth, and refreshes them when they expire. */
  withAuth(provider: AuthProvider): AmplifyStorage {
    this.session = async () => storageSession(await provider.providerSession(false));
    this.refresh = async () => storageSession(await provider.providerSession(true));
    return this;
  }

  withRetry(retry: RetryPolicy): AmplifyStorage {
    this.retry = retry;
    return this;
  }

  withFileSystem(files: FileSystem): AmplifyStorage {
    this.files = files;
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
    return this.upload(path, { size: data.length, read: async (start, end) => data.subarray(start, end) }, options);
  }

  async uploadFile(path: string, source: string, options: UploadOptions = {}): Promise<UploadResult> {
    options.cancel?.check(path);
    const size = await this.files.size(source);
    return this.upload(path, { size, read: (start, end) => this.files.read(source, start, end) }, options);
  }

  async abortUpload(path: string, uploadId: string, bucket?: string): Promise<void> {
    const call = await this.prepare(path, bucket, ["write"]);
    const response = await this.request(call, REPEATABLE, (signer) => signer.abortMultipart(call.key, uploadId));
    if (response.status >= 200 && response.status < 300) return;
    const error = mapS3Error(response.status, utf8Decode(response.body), call.key);
    if (error.code !== NOT_FOUND) throw error;
  }

  private async upload(path: string, source: Source, options: UploadOptions): Promise<UploadResult> {
    checkMetadataNames(options.metadata ?? {});
    const { cancel } = options;
    const call = await stoppable(cancel, path, () => this.prepare(path, options.bucket, ["write"]));
    const total = source.size;
    const contentType = options.contentType ?? "application/octet-stream";
    const metadata = options.metadata ?? {};
    const progress = (transferredBytes: number) =>
      options.onProgress?.({ transferredBytes, totalBytes: total });
    if (total <= MIN_PART_SIZE && options.resumeUploadId === undefined) {
      const body = await source.read(0, total);
      const response = await stoppable(cancel, call.key, (signal) =>
        this.requestOk(call, { ...REPEATABLE, signal }, (signer) =>
          signer.putObject(call.key, body, contentType, metadata),
        ),
      );
      progress(total);
      return { path: call.key, etag: header(response, "etag"), size: total };
    }

    let uploadId = options.resumeUploadId;
    if (uploadId === undefined) {
      cancel?.check(call.key);
      // Never abandoned midway: that could leave an upload on S3 whose id nobody knows.
      const created = await this.requestOk(call, CREATE, (signer) =>
        signer.createMultipart(call.key, contentType, metadata),
      );
      uploadId = parseUploadId(utf8Decode(created.body));
    }
    options.onUploadId?.(uploadId);
    try {
      const etag = await this.uploadParts(call, uploadId, source, options, progress);
      return { path: call.key, etag, size: total };
    } catch (error) {
      const resumable = options.resumeUploadId !== undefined || options.onUploadId !== undefined;
      if (!resumable || cancel?.isCancelled) await this.discardUpload(call, uploadId);
      throw error;
    }
  }

  private async uploadParts(
    call: Call,
    uploadId: string,
    source: Source,
    options: UploadOptions,
    progress: (bytes: number) => void,
  ): Promise<string> {
    const { cancel } = options;
    const done =
      options.resumeUploadId === undefined
        ? new Map<number, UploadedPart>()
        : await stoppable(cancel, call.key, () => this.uploadedParts(call, uploadId));
    const ranges = partRanges(source.size);
    if (ranges.length === 0) ranges.push([0, 0]);
    const kept = ranges.map(([start, end], index) => {
      const part = done.get(index + 1);
      return part !== undefined && part.size === end - start ? part.etag : null;
    });
    let transferred = ranges.reduce((sum, [start, end], index) => sum + (kept[index] === null ? 0 : end - start), 0);
    if (transferred > 0) progress(transferred);
    const etags: string[] = [];
    for (let index = 0; index < ranges.length; index++) {
      cancel?.check(call.key);
      const known = kept[index];
      if (known !== null) {
        etags.push(known);
        continue;
      }
      const [start, end] = ranges[index];
      const partNumber = index + 1;
      const body = await source.read(start, end);
      const response = await stoppable(cancel, call.key, (signal) =>
        this.requestOk(call, { ...REPEATABLE, signal }, (signer) =>
          signer.uploadPart(call.key, partNumber, uploadId, body),
        ),
      );
      const etag = header(response, "etag");
      if (etag === null) {
        throw new AmplifyError(
          UNKNOWN,
          `part ${partNumber} came back without an ETag; the bucket CORS must expose ETag`,
        );
      }
      etags.push(etag);
      transferred += end - start;
      progress(transferred);
    }
    cancel?.check(call.key);
    return this.complete(call, uploadId, etags);
  }

  private async uploadedParts(call: Call, uploadId: string): Promise<Map<number, UploadedPart>> {
    const parts = new Map<number, UploadedPart>();
    let marker: number | null = null;
    for (;;) {
      const response = await this.requestOk(call, REPEATABLE, (signer) => signer.listParts(call.key, uploadId, marker));
      const page = parsePartsPage(utf8Decode(response.body));
      for (const part of page.parts) parts.set(part.number, part);
      if (page.nextMarker === null || (marker !== null && page.nextMarker <= marker)) return parts;
      marker = page.nextMarker;
    }
  }

  private async complete(call: Call, uploadId: string, etags: string[]): Promise<string> {
    const response = await this.requestOk(call, FINISH, (signer) =>
      signer.completeMultipart(call.key, uploadId, etags),
    );
    return parseComplete(utf8Decode(response.body), call.key);
  }

  /** Best effort: the transfer's own error matters more than a failed abort. */
  private async discardUpload(call: Call, uploadId: string): Promise<void> {
    await this.request(call, REPEATABLE, (signer) => signer.abortMultipart(call.key, uploadId)).catch(() => undefined);
  }

  async downloadData(path: string, bucket?: string): Promise<DownloadResult> {
    const call = await this.prepare(path, bucket, ["get"]);
    const response = await this.requestOk(call, LARGE, (signer) => signer.getObject(call.key));
    return { body: response.body, properties: propertiesFromHeaders(call.key, response.headers) };
  }

  /** Downloads in ranges, with progress, pause and cancel. */
  async downloadDataWith(path: string, options: DownloadOptions = {}): Promise<DownloadResult> {
    const { call, properties, size } = await this.statObject(path, options);
    const body = new Uint8Array(size);
    let at = 0;
    while (at < size) {
      const end = nextChunk(options, at, size);
      body.set(await this.chunk(call, at, end, size, properties.etag, options.cancel), at);
      at = end;
      options.onProgress?.({ transferredBytes: at, totalBytes: size });
    }
    return { body, properties };
  }

  /** Downloads to `destination`; a later call continues `destination.part` while the object is unchanged. */
  async downloadFile(path: string, destination: string, options: DownloadOptions = {}): Promise<ObjectProperties> {
    try {
      const { call, properties, size } = await this.statObject(path, options);
      let at = await this.files.resumePoint(destination, properties.etag, size);
      if (at > 0) options.onProgress?.({ transferredBytes: at, totalBytes: size });
      while (at < size) {
        const end = nextChunk(options, at, size);
        const bytes = await this.chunk(call, at, end, size, properties.etag, options.cancel);
        await this.files.append(destination, bytes);
        at = end;
        options.onProgress?.({ transferredBytes: at, totalBytes: size });
      }
      options.cancel?.check(call.key);
      await this.files.finish(destination);
      return properties;
    } catch (error) {
      if (options.cancel?.isCancelled) await this.files.discard(destination).catch(() => undefined);
      throw error;
    }
  }

  private async statObject(path: string, options: DownloadOptions) {
    const call = await stoppable(options.cancel, path, () => this.prepare(path, options.bucket, ["get"]));
    const properties = await stoppable(options.cancel, call.key, () => this.head(call));
    return { call, properties, size: objectSize(properties) };
  }

  private async chunk(
    call: Call,
    start: number,
    end: number,
    size: number,
    etag: string | null,
    cancel: CancelToken | undefined,
  ): Promise<Uint8Array> {
    const length = end - start;
    const response = await stoppable(cancel, call.key, (signal) =>
      this.requestOk(call, { retry: "idempotent", timeoutMs: deadlineMs(this.requestTimeoutMs, length), signal }, (signer) =>
        signer.getRange(call.key, start, end, etag),
      ),
    );
    if ((response.status !== 206 && length !== size) || response.body.length !== length) {
      throw new AmplifyError(UNKNOWN, `S3 did not answer the asked range of ${call.key}`);
    }
    return response.body;
  }

  async copy(source: string, destination: string, options: CopyOptions = {}): Promise<CopyResult> {
    const { cancel } = options;
    const from = await stoppable(cancel, source, () => this.prepare(source, options.sourceBucket, ["get"]));
    const to = await stoppable(cancel, destination, () =>
      this.prepare(destination, options.destinationBucket, ["write"]),
    );
    const head = await stoppable(cancel, from.key, () =>
      this.requestOk(from, REPEATABLE, (signer) => signer.headObject(from.key)),
    );
    const size = objectSize(propertiesFromHeaders(from.key, head.headers));
    const origin = copySource(from.config.bucketName, from.key);
    let etag: string;
    if (size <= MAX_COPY_SIZE) {
      const response = await stoppable(cancel, to.key, (signal) =>
        this.requestOk(to, { ...FINISH, signal }, (signer) => signer.copyObject(to.key, origin)),
      );
      etag = parseCopy(utf8Decode(response.body), to.key);
      options.onProgress?.({ transferredBytes: size, totalBytes: size });
    } else {
      etag = await this.copyParts(to, origin, head, size, options);
    }
    return { path: to.key, etag, size };
  }

  private async copyParts(
    to: Call,
    origin: string,
    head: S3Response,
    size: number,
    options: CopyOptions,
  ): Promise<string> {
    const { cancel } = options;
    const properties = propertiesFromHeaders(to.key, head.headers);
    const contentType = properties.contentType ?? "application/octet-stream";
    const carried = head.headers.filter(([name]) => CARRIED_HEADERS.includes(name.toLowerCase()));
    cancel?.check(to.key);
    const created = await this.requestOk(to, CREATE, (signer) => {
      const request = signer.createMultipart(to.key, contentType, properties.metadata);
      return { ...request, headers: [...request.headers, ...carried] };
    });
    const uploadId = parseUploadId(utf8Decode(created.body));
    try {
      const etags: string[] = [];
      const ranges = partRanges(size, COPY_PART_SIZE);
      for (let index = 0; index < ranges.length; index++) {
        const [start, end] = ranges[index];
        const response = await stoppable(cancel, to.key, (signal) =>
          this.requestOk(to, { ...FINISH, signal }, (signer) =>
            signer.uploadPartCopy(to.key, index + 1, uploadId, origin, start, end, properties.etag),
          ),
        );
        etags.push(parseCopy(utf8Decode(response.body), to.key));
        options.onProgress?.({ transferredBytes: end, totalBytes: size });
      }
      cancel?.check(to.key);
      return await this.complete(to, uploadId, etags);
    } catch (error) {
      await this.discardUpload(to, uploadId);
      throw error;
    }
  }

  /** Amplify documents getProperties under list, but S3 itself needs s3:GetObject for HEAD. */
  async getProperties(path: string, bucket?: string): Promise<ObjectProperties> {
    const call = await this.prepare(path, bucket, ["list", "get"]);
    return this.head(call);
  }

  private async head(call: Call): Promise<ObjectProperties> {
    const response = await this.requestOk(call, REPEATABLE, (signer) => signer.headObject(call.key));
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
    await this.requestOk(call, REPEATABLE, (signer) => signer.deleteObject(call.key));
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
      const current = token;
      const response = await this.requestOk(call, REPEATABLE, (signer) =>
        signer.listObjects(call.key, delimiter, pageSize, current),
      );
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

  private async currentSession(refresh = false): Promise<StorageSession> {
    if (!this.session) {
      throw new AmplifyError(NO_CREDENTIALS, "storage has no session provider; call withSession");
    }
    return refresh && this.refresh ? this.refresh() : this.session();
  }

  private async prepare(path: string, bucket: string | undefined, actions: Permission[]): Promise<Call> {
    const config = bucketConfig(this.outputs, bucket);
    let session = await this.currentSession();
    if (isExpired(session, this.clock())) session = await this.currentSession(true);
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
      const session = await this.currentSession(true);
      now = this.clock();
      ensureFresh(session.credentials, now);
      checkAny(call.config, session, call.key, call.actions);
      call.session = session;
    }
    return { signer: new S3Signer(call.config, call.session.credentials, now), now };
  }

  private async transmit(request: S3Request, timeoutMs: number): Promise<S3Response> {
    const controller = new AbortController();
    const abort = () => controller.abort();
    request.signal?.addEventListener("abort", abort);
    try {
      return await withTimeout(this.send({ ...request, signal: controller.signal }), timeoutMs);
    } catch (thrown) {
      controller.abort();
      // A runtime error can quote the presigned URL, whose query carries the session token.
      const error = toAmplifyError(thrown);
      error.message = redactUrls(error.message);
      if (error.stack !== undefined) error.stack = redactUrls(error.stack);
      throw error;
    } finally {
      request.signal?.removeEventListener("abort", abort);
    }
  }

  private async request(call: Call, plan: Plan, build: (signer: S3Signer) => S3Request): Promise<S3Response> {
    let last: S3Response | null = null;
    const attempt = async () => {
      if (plan.signal?.aborted) throw new AmplifyError(CORE_CODES.hostError, "the request was abandoned");
      const { signer } = await this.signer(call);
      const request = build(signer);
      const timeoutMs = plan.timeoutMs ?? deadlineMs(this.requestTimeoutMs, request.body?.length ?? 0);
      const response = await this.transmit({ ...request, signal: plan.signal }, timeoutMs);
      let status = response.status;
      if (plan.errorsInBody && status >= 200 && status < 300) {
        const body = utf8Decode(response.body);
        if (body.includes("<Error>")) status = body.includes("SlowDown") ? 503 : 500;
      }
      last = { ...response, status };
      const ok = status >= 200 && status < 300;
      return { status, ok, headers: response.headers, text: ok ? "" : utf8Decode(response.body) };
    };
    await sendWithRetry(this.retry, plan.retry, attempt);
    return last as unknown as S3Response;
  }

  private async requestOk(call: Call, plan: Plan, build: (signer: S3Signer) => S3Request): Promise<S3Response> {
    const response = await this.request(call, plan, build);
    if (response.status >= 200 && response.status < 300) return response;
    throw mapS3Error(response.status, utf8Decode(response.body), call.key);
  }
}

function stoppable<T>(
  token: CancelToken | undefined,
  key: string,
  work: (signal?: AbortSignal) => Promise<T>,
): Promise<T> {
  return token === undefined ? work(undefined) : token.race(key, work);
}

function storageSession(session: ProviderSession): StorageSession {
  if (session.credentials === null) {
    throw session.credentialsError ?? new AmplifyError(NO_CREDENTIALS, "the session has no AWS credentials");
  }
  return {
    credentials: session.credentials,
    identityId: session.identityId,
    authenticated: session.idToken !== null,
    groups: session.groups,
  };
}

function nextChunk(options: DownloadOptions, at: number, size: number): number {
  return Math.min(size, at + Math.max(1, options.chunkSize ?? DEFAULT_CHUNK_SIZE));
}

function objectSize(properties: ObjectProperties): number {
  if (properties.size === null) throw new AmplifyError(UNKNOWN, `S3 told no size for ${properties.path}`);
  return properties.size;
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
