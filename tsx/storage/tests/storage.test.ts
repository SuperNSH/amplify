import "./node-crypto";
import "../../core/tests/fake-nsh";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "bun:test";
import { fromConfig } from "../../core/config";
import { AmplifyError } from "../../core/error";
import type { BucketConfig, Permission, S3Request, S3Response, StorageSession } from "../index";

const {
  AmplifyStorage,
  CancelToken,
  CANCELED,
  CREDENTIALS_EXPIRED,
  FILE_ERROR,
  INVALID_PATH,
  MIN_PART_SIZE,
  NO_IDENTITY_ID,
  NOT_FOUND,
  PAUSED,
  REQUEST_EXPIRES_SECONDS,
  S3Signer,
  UNAUTHORIZED,
  UNKNOWN,
  URL_EXPIRED,
  bucket,
  checkAccess,
  locations,
  mapS3Error,
  parseListPage,
  redactUrls,
  resolvePath,
  storageOutputs,
  urlExpiry,
} = await import("../index");
const { NO_RETRY } = await import("../../core/retry");

const FIXTURE = readFileSync(new URL("../../../fixtures/amplify_outputs.json", import.meta.url), "utf8");
const NOW = 1_700_000_000_000;
const ME = "us-east-1:11111111-1111-4111-8111-111111111111";
const OTHER = "us-east-1:22222222-2222-4222-8222-222222222222";
// 2013-05-24T00:00:00Z, the date of AWS's published SigV4 examples.
const T0 = 1_369_353_600_000;
// Shared with the Rust test presigned_get_matches_the_parity_vector.
const PARITY_SIGNATURE = "762f4fcbacec730d460b0e337f554e569e4fe98643baefad7af1276fe3084e7f";
const CREATED =
  '<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>b</Bucket><Key>k</Key><UploadId>up-1</UploadId></InitiateMultipartUploadResult>';
const COMPLETED =
  '<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Key>k</Key><ETag>"final"</ETag></CompleteMultipartUploadResult>';

function session(expirationUnixMs: number | null = NOW + 3_600_000, groups: string[] = []): StorageSession {
  return {
    credentials: {
      accessKeyId: "AKIDEXAMPLE",
      secretAccessKey: "synthetic-secret",
      sessionToken: "synthetic-token",
      expirationUnixMs,
    },
    identityId: ME,
    authenticated: true,
    groups,
  };
}

const guest: StorageSession = { ...session(null), identityId: ME, authenticated: false };

type Answer = S3Response | Error;

function answer(status: number, headers: [string, string][] = [], body = ""): S3Response {
  return { status, headers, body: new TextEncoder().encode(body) };
}

function stubbed(outputs = FIXTURE, clock: () => number = () => NOW) {
  const sent: S3Request[] = [];
  const answers: Answer[] = [];
  const storage = AmplifyStorage.fromOutputs(fromConfig(outputs))
    .withRetry(NO_RETRY)
    .withClock(clock)
    .withTransport(async (request) => {
      sent.push(request);
      const next = answers.shift();
      if (next === undefined) throw new Error("a canned answer for every request");
      if (next instanceof Error) throw next;
      return next;
    });
  return { storage, sent, answers };
}

function param(url: string, name: string): string {
  return new URL(url).searchParams.get(name) ?? "";
}

/** A clock that moves past REQUEST_EXPIRES_SECONDS on every read. */
function slowClock(): () => number {
  let ticks = 0;
  return () => NOW + ++ticks * (REQUEST_EXPIRES_SECONDS + 60) * 1000;
}

async function rejection(run: Promise<unknown>): Promise<AmplifyError> {
  try {
    await run;
  } catch (error) {
    return error as AmplifyError;
  }
  throw new Error("expected a rejection");
}

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return (error as AmplifyError).code;
  }
  throw new Error("expected a throw");
}

const media = (): BucketConfig => bucket(storageOutputs(fromConfig(FIXTURE)));

describe("signing", () => {
  test("a presigned GET matches the Rust parity vector byte for byte", () => {
    const signer = new S3Signer(
      { name: "media", bucketName: "examplebucket", awsRegion: "us-east-1", paths: {} },
      { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
      T0,
    );
    expect(signer.presignGet("test.txt", 86400)).toBe(
      "https://examplebucket.s3.us-east-1.amazonaws.com/test.txt" +
        "?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
        "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
        "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host" +
        `&X-Amz-Signature=${PARITY_SIGNATURE}`,
    );
  });

  test("url lifetimes are bounded by S3 and by the credentials", () => {
    const credentials = session(null).credentials;
    expect(urlExpiry(900, credentials, T0)).toBe(900);
    expect(codeOf(() => urlExpiry(0, credentials, T0))).toBe("core/invalid-argument");
    expect(codeOf(() => urlExpiry(7 * 24 * 3600 + 1, credentials, T0))).toBe("core/invalid-argument");
    expect(urlExpiry(900, { ...credentials, expirationUnixMs: T0 + 120_000 }, T0)).toBe(120);
    expect(codeOf(() => urlExpiry(900, { ...credentials, expirationUnixMs: T0 + 500 }, T0))).toBe(CREDENTIALS_EXPIRED);
  });

  test("S3 errors map to stable codes; RequestExpired is its own", () => {
    const body = (code: string) => `<Error><Code>${code}</Code><Message>m</Message></Error>`;
    const cases: [number, string, string, string | null][] = [
      [404, "", NOT_FOUND, null],
      [403, body("AccessDenied"), UNAUTHORIZED, "AccessDenied"],
      [400, body("ExpiredToken"), CREDENTIALS_EXPIRED, "ExpiredToken"],
      [403, body("RequestExpired"), URL_EXPIRED, "RequestExpired"],
      [500, body("InternalError"), UNKNOWN, "InternalError"],
    ];
    for (const [status, text, code, native] of cases) {
      const error = mapS3Error(status, text, "public/a");
      expect([error.code, error.nativeCode]).toEqual([code, native]);
    }
  });

  test("redaction strips URL queries and bare SigV4 parameters", () => {
    const url = "https://b.s3.us-east-1.amazonaws.com/a.txt?X-Amz-Security-Token=tok&X-Amz-Signature=sig";
    expect(redactUrls(`fetch GET ${url} is not granted ("${url}")`)).toBe(
      'fetch GET https://b.s3.us-east-1.amazonaws.com/a.txt?<redacted> is not granted ("https://b.s3.us-east-1.amazonaws.com/a.txt?<redacted>")',
    );
    expect(redactUrls("bad X-Amz-Security-Token=tok&x=1 here")).toBe("bad <redacted> here");
    expect(redactUrls("offline")).toBe("offline");
  });

  test("a truncated list page without a token is a parse error", () => {
    const body = "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>";
    expect(codeOf(() => parseListPage(body))).toBe("core/parse-error");
  });
});

describe("paths", () => {
  test("entity ids are substituted and bad paths are coded errors", () => {
    expect(resolvePath("private/{entity_id}/a.png", ME)).toBe(`private/${ME}/a.png`);
    expect(codeOf(() => resolvePath("", null))).toBe(INVALID_PATH);
    expect(codeOf(() => resolvePath("/public/a", null))).toBe(INVALID_PATH);
    expect(codeOf(() => resolvePath("public/../private/x", null))).toBe(INVALID_PATH);
    expect(codeOf(() => resolvePath("private/{entity_id}/a", null))).toBe(NO_IDENTITY_ID);
  });

  test("guests read public, owners reach only their own entity, the most specific path wins", () => {
    const b = media();
    checkAccess(b, guest, "public/cat.jpg", "get");
    expect(codeOf(() => checkAccess(b, guest, "public/cat.jpg", "write"))).toBe(UNAUTHORIZED);
    expect(codeOf(() => checkAccess(b, guest, `private/${ME}/a`, "get"))).toBe(UNAUTHORIZED);
    for (const action of ["get", "list", "write", "delete"] as Permission[]) {
      checkAccess(b, session(), `private/${ME}/a.txt`, action);
    }
    expect(codeOf(() => checkAccess(b, session(), `private/${OTHER}/a.txt`, "get"))).toBe(UNAUTHORIZED);
    checkAccess(b, session(null, ["admin"]), "admin/reports/q1.pdf", "get");
    expect(codeOf(() => checkAccess(b, session(null, ["admin"]), "admin/reports/q1.pdf", "delete"))).toBe(UNAUTHORIZED);
    expect(locations(b, guest)).toEqual([{ bucket: "media", prefix: "public/", permissions: ["get", "list"] }]);
  });
});

describe("AmplifyStorage", () => {
  test("small uploads are one PUT with no forbidden or auth headers", async () => {
    const { storage, sent, answers } = stubbed();
    storage.withSession(async () => session());
    answers.push(answer(200, [["ETag", '"e1"']]));
    const result = await storage.uploadData("private/{entity_id}/a.txt", new TextEncoder().encode("hello"), {
      contentType: "text/plain",
    });
    expect(result).toEqual({ path: `private/${ME}/a.txt`, etag: '"e1"', size: 5 });
    expect(sent[0].method).toBe("PUT");
    expect(param(sent[0].url, "X-Amz-Date")).toBe("20231114T221320Z");
    expect(sent[0].headers).toEqual([["Content-Type", "text/plain"]]);
  });

  test("every multipart request, the abort included, is signed when it is sent", async () => {
    const { storage, sent, answers } = stubbed(FIXTURE, slowClock());
    storage.withSession(async () => session(null));
    answers.push(
      answer(200, [], CREATED),
      answer(200, [["etag", '"p1"']]),
      answer(500, [], "<Error><Code>InternalError</Code></Error>"),
      answer(204),
    );
    const error = await rejection(storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE * 2)));
    expect(error.nativeCode).toBe("InternalError");
    expect(sent.map((r) => r.method)).toEqual(["POST", "PUT", "PUT", "DELETE"]);
    const dates = sent.map((r) => param(r.url, "X-Amz-Date"));
    for (let i = 1; i < dates.length; i++) expect(dates[i] > dates[i - 1]).toBe(true);
    expect(param(sent[3].url, "uploadId")).toBe("up-1");
  });

  test("every list page is signed when it is sent", async () => {
    const { storage, sent, answers } = stubbed(FIXTURE, slowClock());
    storage.withSession(async () => session(null));
    const page = (key: string, token: string | null) =>
      `<ListBucketResult><Contents><Key>${key}</Key><Size>1</Size></Contents>${
        token ? `<IsTruncated>true</IsTruncated><NextContinuationToken>${token}</NextContinuationToken>` : ""
      }</ListBucketResult>`;
    answers.push(answer(200, [], page("public/a", "t2")), answer(200, [], page("public/b", null)));
    const output = await storage.list("public/", { listAll: true });
    expect(output.items.map((i) => i.path)).toEqual(["public/a", "public/b"]);
    expect(param(sent[1].url, "continuation-token")).toBe("t2");
    expect(param(sent[0].url, "X-Amz-Date")).not.toBe(param(sent[1].url, "X-Amz-Date"));
  });

  test("credentials that expire mid-upload are fetched again", async () => {
    let now = NOW;
    const { storage, sent, answers } = stubbed(FIXTURE, () => now);
    let asked = 0;
    storage.withSession(async () => {
      asked++;
      const fresh = session(NOW + 600_000 * asked);
      fresh.credentials.accessKeyId = `AKIDSESSION${asked}`;
      return fresh;
    });
    answers.push(answer(200, [], CREATED), answer(200, [["etag", '"p1"']]), answer(200, [["etag", '"p2"']]), answer(200, [], COMPLETED));
    // The first credentials expire after part 1 is sent.
    await storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE * 2), {
      onProgress: () => {
        now = NOW + 700_000;
      },
    });
    expect(asked).toBe(2);
    const keys = sent.map((r) => param(r.url, "X-Amz-Credential").split("/")[0]);
    expect(keys).toEqual(["AKIDSESSION1", "AKIDSESSION1", "AKIDSESSION2", "AKIDSESSION2"]);
  });

  test("a part without an ETag fails and aborts", async () => {
    const { storage, sent, answers } = stubbed();
    storage.withSession(async () => session());
    answers.push(answer(200, [], CREATED), answer(200), answer(204));
    const error = await rejection(storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE + 1)));
    expect(error.code).toBe(UNKNOWN);
    expect(sent.at(-1)?.method).toBe("DELETE");
  });

  test("getProperties follows list as Amplify documents and still takes get", async () => {
    const rules = JSON.stringify({
      version: "1.4",
      storage: {
        aws_region: "us-east-1",
        bucket_name: "b-0001",
        buckets: [
          {
            name: "b",
            bucket_name: "b-0001",
            aws_region: "us-east-1",
            paths: {
              "listed/*": { authenticated: ["list"] },
              "fetched/*": { authenticated: ["get"] },
              "dropbox/*": { authenticated: ["write"] },
            },
          },
        ],
      },
    });
    const { storage, sent, answers } = stubbed(rules);
    storage.withSession(async () => session(null));
    answers.push(answer(200, [["Content-Length", "3"]]), answer(200, [["Content-Length", "4"]]));
    expect((await storage.getProperties("listed/a")).size).toBe(3);
    expect((await storage.getProperties("fetched/a")).size).toBe(4);
    expect((await rejection(storage.getProperties("dropbox/a"))).code).toBe(UNAUTHORIZED);
    expect((await rejection(storage.downloadData("listed/a"))).code).toBe(UNAUTHORIZED);
    expect(sent.map((r) => r.method)).toEqual(["HEAD", "HEAD"]);
  });

  test("transport errors never carry the presigned query", async () => {
    const { storage, answers } = stubbed();
    storage.withSession(async () => session());
    answers.push(
      new Error(
        "fetch DELETE https://amplify-demo-media-bucket-0001.s3.us-east-1.amazonaws.com/public/a?X-Amz-Security-Token=synthetic-token&X-Amz-Signature=abc is not granted",
      ),
    );
    const error = await rejection(storage.remove("public/a"));
    expect(error.code).toBe("core/access-denied");
    for (const text of [error.message, error.stack ?? ""]) {
      expect(text).not.toContain("synthetic-token");
      expect(text).not.toContain("X-Amz-Signature");
    }
    expect(error.message).toContain("/public/a?<redacted> is not granted");
  });

  test("an expired presigned request is its own code", async () => {
    const { storage, answers } = stubbed();
    storage.withSession(async () => session());
    answers.push(answer(403, [], "<Error><Code>RequestExpired</Code></Error>"));
    expect((await rejection(storage.remove("public/a"))).code).toBe(URL_EXPIRED);
  });

  test("getUrl is clamped to the credentials and signed at the current instant", async () => {
    const { storage, sent } = stubbed();
    storage.withSession(async () => session(NOW + 120_000));
    const result = await storage.getUrl("public/a.txt");
    expect(param(result.url, "X-Amz-Expires")).toBe("120");
    expect(result.expiresAtUnixMs).toBe(NOW + 120_000);
    expect(sent).toEqual([]);
  });

  test("expired credentials and denied paths fail before any request", async () => {
    const { storage, sent } = stubbed();
    storage.withSession(async () => session(NOW));
    expect((await rejection(storage.remove("public/a"))).code).toBe(CREDENTIALS_EXPIRED);
    storage.withSession(async () => session());
    expect((await rejection(storage.uploadData("admin/users.csv", new Uint8Array(1)))).code).toBe(UNAUTHORIZED);
    expect(sent).toEqual([]);
  });
});

function bucketWithPaths(paths: Record<string, Record<string, string[]>>): BucketConfig {
  const text = JSON.stringify({
    version: "1.5",
    storage: {
      aws_region: "us-east-1",
      bucket_name: "b",
      buckets: [{ name: "media", bucket_name: "b", aws_region: "us-east-1", paths }],
    },
  });
  return bucket(storageOutputs(fromConfig(text)));
}

function allowed(config: BucketConfig, who: StorageSession, key: string, action: Permission): boolean {
  try {
    checkAccess(config, who, key, action);
    return true;
  } catch {
    return false;
  }
}

describe("Gen 2 rules as Amplify writes them", () => {
  test("owners write their protected prefix, others only read it, guests reach neither", () => {
    const b = media();
    const mine = `protected/${ME}/a.txt`;
    const theirs = `protected/${OTHER}/a.txt`;
    for (const action of ["get", "list", "write", "delete"] as Permission[]) {
      checkAccess(b, session(), mine, action);
    }
    checkAccess(b, session(), theirs, "get");
    expect(codeOf(() => checkAccess(b, session(), theirs, "write"))).toBe(UNAUTHORIZED);
    expect(allowed(b, guest, mine, "get")).toBe(false);
    expect(allowed(b, guest, mine, "write")).toBe(false);
  });

  test("a hand-written owner pattern grants exactly what the backend shape does", () => {
    const hand = bucketWithPaths({
      "protected/{entity_id}/*": { authenticated: ["get", "list"], entityidentity: ["get", "list", "write", "delete"] },
    });
    const real = bucketWithPaths({
      "protected/*": { authenticated: ["get", "list"] },
      "protected/${cognito-identity.amazonaws.com:sub}/*": { entityidentity: ["get", "list", "write", "delete"] },
    });
    expect(hand.paths).toEqual(real.paths);
    const keys = [`protected/${ME}/a.txt`, `protected/${OTHER}/a.txt`, "protected/x"];
    const who = [session(), { ...session(null), authenticated: false }, { ...session(), identityId: null }, session(null, ["admin"])];
    const actions: Permission[] = ["get", "list", "write", "delete"];
    for (const s of who) {
      for (const key of keys) {
        for (const action of actions) {
          expect(allowed(hand, s, key, action)).toBe(allowed(real, s, key, action));
        }
      }
    }
  });

  test("a role rule on an owner pattern lands on the parent prefix", () => {
    const config = bucketWithPaths({ "media/{entity_id}/*": { authenticated: ["get"], entityidentity: ["get"] } });
    expect(Object.keys(config.paths).sort()).toEqual(["media/*", "media/{entity_id}/*"]);
    expect(config.paths["media/*"]).toEqual({ authenticated: ["get"] });
  });

  test("sub-second lifetimes truncate to whole seconds", () => {
    expect(urlExpiry(1.5, session(null).credentials, T0)).toBe(1);
  });

  test("S3 clock and expiry answers on AccessDenied are url-expired; other denials are not", () => {
    const body = (code: string, message: string) => `<Error><Code>${code}</Code><Message>${message}</Message></Error>`;
    for (const [code, message] of [
      ["AccessDenied", "Request has expired"],
      ["AccessDenied", "Request is not yet valid"],
      ["RequestTimeTooSkewed", "The difference between the request time and the current time is too large."],
    ]) {
      const error = mapS3Error(403, body(code, message), "public/a");
      expect([error.code, error.nativeCode]).toEqual([URL_EXPIRED, code]);
    }
    expect(mapS3Error(403, body("AccessDenied", "Access Denied"), "public/a").code).toBe(UNAUTHORIZED);
  });

  test("the signer does not print its credentials", () => {
    const signer = new S3Signer(
      { name: "media", bucketName: "b", awsRegion: "us-east-1", paths: {} },
      session().credentials,
      T0,
    );
    const printed = JSON.stringify(signer);
    expect(printed).not.toContain("synthetic-secret");
    expect(printed).not.toContain("synthetic-token");
  });
});

describe("keys are data", () => {
  test("a path or role named __proto__ never reaches the prototype", () => {
    const paths = JSON.parse('{"__proto__":{"guest":["write"]},"p/*":{"constructor":["get"]}}');
    expect(() => bucketWithPaths(paths)).not.toThrow();
    expect(({} as Record<string, unknown>).guest).toBeUndefined();
  });
});

describe("deadlines, aborts and metadata", () => {
  function hangingStorage(hang: (request: S3Request) => boolean, answers: S3Response[] = []): AmplifyStorage {
    return AmplifyStorage.fromOutputs(fromConfig(FIXTURE))
      .withRetry(NO_RETRY)
      .withClock(() => NOW)
      .withSession(async () => session())
      .withRequestTimeout(20)
      .withTransport((request) => {
        if (hang(request)) return new Promise<S3Response>(() => {});
        const next = answers.shift();
        if (next === undefined) throw new Error("a canned answer for every request");
        return Promise.resolve(next);
      });
  }

  test("a request with no answer times out, for a single put, a list and a multipart create", async () => {
    const put = await rejection(hangingStorage(() => true).uploadData("public/a", new Uint8Array(1)));
    expect(put.code).toBe("core/timeout");
    const list = await rejection(hangingStorage((r) => r.method === "GET").list("public/"));
    expect(list.code).toBe("core/timeout");
    const create = await rejection(
      hangingStorage((r) => r.method === "POST").uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE + 1)),
    );
    expect(create.code).toBe("core/timeout");
  });

  test("completing a multipart upload gets the long deadline", async () => {
    // The request timeout is 20 ms; S3 answers the complete call only after 120 ms.
    const answers: S3Response[] = [
      answer(200, [], CREATED),
      answer(200, [['etag', '"p1"']]),
      answer(200, [['etag', '"p2"']]),
      answer(200, [], COMPLETED),
    ];
    const storage = AmplifyStorage.fromOutputs(fromConfig(FIXTURE))
      .withClock(() => NOW)
      .withSession(async () => session())
      .withRequestTimeout(20)
      .withTransport(async (request) => {
        if (request.method === "POST" && request.url.includes("uploadId=")) {
          await new Promise((resolve) => setTimeout(resolve, 120));
        }
        const next = answers.shift();
        if (next === undefined) throw new Error("a canned answer for every request");
        return next;
      });
    const result = await storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE * 2));
    expect(result.etag).toBe('"final"');
  });

  test("a deadline past a JavaScript timer's reach is capped, not fired at once", async () => {
    // A timer past 2^31 - 1 ms fires after 1 ms, so each 5 ms answer would time out.
    const answers: S3Response[] = [
      answer(200, [], CREATED),
      answer(200, [['etag', '"p1"']]),
      answer(200, [['etag', '"p2"']]),
      answer(200, [], COMPLETED),
    ];
    const storage = AmplifyStorage.fromOutputs(fromConfig(FIXTURE))
      .withClock(() => NOW)
      .withSession(async () => session())
      .withRequestTimeout(2 ** 40)
      .withTransport(async () => {
        await new Promise((resolve) => setTimeout(resolve, 5));
        const next = answers.shift();
        if (next === undefined) throw new Error("a canned answer for every request");
        return next;
      });
    const result = await storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE * 2));
    expect(result.etag).toBe('"final"');
  });

  test("a hung abort does not hide the part's error", async () => {
    const storage = hangingStorage((r) => r.method === "DELETE", [
      answer(200, [], CREATED),
      answer(500, [], "<Error><Code>InternalError</Code></Error>"),
    ]);
    const error = await rejection(storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE + 1)));
    expect([error.code, error.nativeCode]).toEqual([UNKNOWN, "InternalError"]);
  });

  test("a failed abort does not mask the part's error", async () => {
    const { storage, answers } = stubbed();
    storage.withSession(async () => session());
    answers.push(
      answer(200, [], CREATED),
      answer(200, [['etag', '"p1"']]),
      answer(500, [], "<Error><Code>InternalError</Code></Error>"),
      answer(403, [], "<Error><Code>AccessDenied</Code></Error>"),
    );
    const error = await rejection(storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE * 2)));
    expect([error.code, error.nativeCode]).toEqual([UNKNOWN, "InternalError"]);
  });

  test("metadata keys that differ only by case are refused before any request", async () => {
    const { storage, sent } = stubbed();
    storage.withSession(async () => session());
    const error = await rejection(
      storage.uploadData("public/a", new Uint8Array(1), { metadata: { Owner: "a", owner: "b" } }),
    );
    expect(error.code).toBe("core/invalid-argument");
    expect(sent).toEqual([]);
  });
});

function memoryFiles(initial: Record<string, Uint8Array> = {}) {
  const files = new Map(Object.entries(initial));
  const etags = new Map<string, string | null>();
  return {
    files,
    size: async (path: string) => {
      const found = files.get(path);
      if (found === undefined) throw Object.assign(new Error("missing"), { code: FILE_ERROR });
      return found.length;
    },
    read: async (path: string, start: number, end: number) => files.get(path)!.slice(start, end),
    resumePoint: async (destination: string, etag: string | null) => {
      const partial = `${destination}.part`;
      if (etags.get(destination) !== etag || !files.has(partial)) files.set(partial, new Uint8Array());
      etags.set(destination, etag);
      return files.get(partial)!.length;
    },
    append: async (destination: string, bytes: Uint8Array) => {
      const partial = `${destination}.part`;
      files.set(partial, new Uint8Array([...files.get(partial)!, ...bytes]));
    },
    finish: async (destination: string) => {
      files.set(destination, files.get(`${destination}.part`)!);
      files.delete(`${destination}.part`);
    },
    discard: async (destination: string) => {
      files.delete(`${destination}.part`);
    },
  };
}

const bytesOf = (text: string) => new TextEncoder().encode(text);
const textOf = (bytes: Uint8Array | undefined) => new TextDecoder().decode(bytes);
const headerOf = (request: S3Request, name: string) => request.headers.find(([key]) => key === name)?.[1];
const HEAD = () => answer(200, [["Content-Length", "10"], ["ETag", '"v1"']]);
const range = (text: string) => answer(206, [], text);

describe("file transfers", () => {
  function transfers() {
    const made = stubbed();
    const files = memoryFiles({ "/in": bytesOf("hello") });
    made.storage.withSession(async () => session()).withFileSystem(files);
    return { ...made, files };
  }

  test("uploadFile sends the file's bytes", async () => {
    const { storage, sent, answers } = transfers();
    answers.push(answer(200, [["etag", '"e"']]));
    expect((await storage.uploadFile("public/a", "/in")).size).toBe(5);
    expect(textOf(sent[0].body!)).toBe("hello");
  });

  test("downloadFile writes the ranges and resumes after a failure", async () => {
    const { storage, sent, answers, files } = transfers();
    const options = { chunkSize: 4 };
    answers.push(HEAD(), range("0123"), new Error("offline"));
    await rejection(storage.downloadFile("public/a", "/out", options));
    expect(textOf(files.files.get("/out.part"))).toBe("0123");
    expect(files.files.has("/out")).toBe(false);

    const progress: number[] = [];
    answers.push(HEAD(), range("4567"), range("89"));
    await storage.downloadFile("public/a", "/out", { ...options, onProgress: (p) => progress.push(p.transferredBytes) });
    expect(textOf(files.files.get("/out"))).toBe("0123456789");
    expect(progress).toEqual([4, 8, 10]);
    expect(sent.slice(-2).map((r) => headerOf(r, "Range"))).toEqual(["bytes=4-7", "bytes=8-9"]);
    expect(headerOf(sent.at(-1)!, "If-Match")).toBe('"v1"');
  });

  test("a cancelled download discards the partial file, a paused one keeps it", async () => {
    for (const [stop, code, kept] of [
      ["cancel", CANCELED, false],
      ["pause", PAUSED, true],
    ] as const) {
      const { storage, answers, files } = transfers();
      const token = new CancelToken();
      answers.push(HEAD(), range("0123"));
      const error = await rejection(
        storage.downloadFile("public/a", "/out", { chunkSize: 4, cancel: token, onProgress: () => token[stop]() }),
      );
      expect(error.code).toBe(code);
      expect(files.files.has("/out.part")).toBe(kept);
    }
  });

  test("cancel stops a request that is never answered", async () => {
    let signal: AbortSignal | undefined;
    const storage = AmplifyStorage.fromOutputs(fromConfig(FIXTURE))
      .withClock(() => NOW)
      .withSession(async () => session())
      .withTransport((request) => {
        signal = request.signal;
        return new Promise(() => {});
      });
    const token = new CancelToken();
    const pending = rejection(storage.uploadData("public/a", new Uint8Array(1), { cancel: token }));
    await new Promise((resolve) => setTimeout(resolve, 5));
    token.cancel();
    expect((await pending).code).toBe(CANCELED);
    expect(signal?.aborted).toBe(true);
  });

  test("a resumed upload sends only the missing parts", async () => {
    const { storage, sent, answers } = transfers();
    const parts = `<ListPartsResult><IsTruncated>false</IsTruncated><Part><PartNumber>1</PartNumber><ETag>"p1"</ETag><Size>${MIN_PART_SIZE}</Size></Part></ListPartsResult>`;
    answers.push(answer(200, [], parts), answer(200, [["etag", '"p2"']]), answer(200, [], COMPLETED));
    await storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE * 2), { resumeUploadId: "up-1" });
    expect(sent.map((r) => r.method)).toEqual(["GET", "PUT", "POST"]);
    expect(param(sent[1].url, "partNumber")).toBe("2");
  });

  test("an upload whose id the caller holds is kept after a failure", async () => {
    const { storage, sent, answers } = transfers();
    answers.push(answer(200, [], CREATED), answer(403, [], "<Error><Code>AccessDenied</Code></Error>"));
    let id = "";
    await rejection(
      storage.uploadData("public/big.bin", new Uint8Array(MIN_PART_SIZE + 1), { onUploadId: (made) => (id = made) }),
    );
    expect(id).toBe("up-1");
    expect(sent.map((r) => r.method)).toEqual(["POST", "PUT"]);
    answers.push(answer(204));
    await storage.abortUpload("public/big.bin", id);
    expect(sent.at(-1)?.method).toBe("DELETE");
  });

  test("copy signs the source header", async () => {
    const { storage, sent, answers } = transfers();
    answers.push(HEAD(), answer(200, [], "<CopyObjectResult><ETag>&quot;c&quot;</ETag></CopyObjectResult>"));
    const result = await storage.copy("public/a b", "public/c");
    expect(result).toEqual({ path: "public/c", etag: '"c"', size: 10 });
    expect(headerOf(sent[1], "x-amz-copy-source")).toEndWith("/public/a%20b");
    expect(param(sent[1].url, "X-Amz-SignedHeaders")).toBe("host;x-amz-copy-source");
  });

  test("a server error is retried", async () => {
    const { storage, sent, answers } = transfers();
    storage.withRetry({ maxAttempts: 2, baseDelayMs: 0, maxDelayMs: 0 });
    answers.push(answer(500, [], "<Error><Code>InternalError</Code></Error>"), answer(204));
    await storage.remove("public/a");
    expect(sent.length).toBe(2);
  });

  test("China regions use their partition domain", () => {
    const signer = new S3Signer(
      { name: "media", bucketName: "b", awsRegion: "cn-north-1", paths: {} },
      session().credentials,
      T0,
    );
    expect(signer.presignGet("a", 60)).toStartWith("https://b.s3.cn-north-1.amazonaws.com.cn/a?");
  });

  test("withAuth takes groups from the session and reports a credential failure", async () => {
    const { storage, answers } = stubbed();
    const credentials = session(null).credentials;
    let failing = false;
    const rules = storage.withAuth({
      providerSession: async () => ({
        accessToken: "a",
        idToken: "i",
        credentials: failing ? null : credentials,
        identityId: ME,
        groups: ["admin"],
        credentialsError: failing ? new (await import("../../core/error")).AmplifyError("auth/not-authorized", "no") : null,
      }),
    });
    answers.push(answer(200, [["Content-Length", "1"]]));
    await rules.getProperties("admin/reports/q1.pdf");
    failing = true;
    expect((await rejection(storage.remove("public/a"))).code).toBe("auth/not-authorized");
  });
});
