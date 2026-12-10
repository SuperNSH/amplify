import "./node-crypto";
import { hostChannel } from "./fake-nsh";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "bun:test";

const { AmplifyError, CORE_CODES, fromHostCode, fromTransportMessage, isStableCode, toAmplifyError } = await import(
  "../error"
);
const { redactSecrets, redactText, redactUrl } = await import("../redact");
const { canonicalRequest, signRequest, toHeaders } = await import("../sigv4");
const { headerRecord, send, withTimeout } = await import("../transport");
const { fromValue } = await import("../config");
const { NativeHost } = await import("../host");
const { EventBus } = await import("../bus");

const PRESIGNED =
  "https://user:pw@bucket.s3.us-east-1.amazonaws.com/photos/a.jpg?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIAEXAMPLE%2F20240305%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Security-Token=live-session-token&X-Amz-Signature=deadbeef#frag";
const SECRETS = ["live-session-token", "deadbeef", "ASIAEXAMPLE", "pw@", "frag"];
const CREDS = {
  accessKeyId: "AKIDEXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
  sessionToken: null,
  expirationUnixMs: null,
};
const UNIX_MS = 1_440_938_160_000; // 20150830T123600Z

function request(url: string, headers: [string, string][] = [], service = "service") {
  return { method: "GET", url, region: "us-east-1", service, headers, payload: "", unixMs: UNIX_MS };
}

describe("redaction", () => {
  test("a URL keeps scheme, host and path only", () => {
    expect(redactUrl(PRESIGNED)).toBe("https://bucket.s3.us-east-1.amazonaws.com/photos/a.jpg?[redacted]");
    expect(redactUrl("https://h.test")).toBe("https://h.test");
    expect(redactUrl("not a url?x=1")).toBe("not a url?[redacted]");
  });

  test("URLs inside text lose their secrets", () => {
    const text = redactText(
      `fetch GET ${PRESIGNED} is not granted: add \`bucket.s3.us-east-1.amazonaws.com\` to capabilities.network`,
    );
    for (const secret of SECRETS) expect(text).not.toContain(secret);
    expect(
      text.startsWith("fetch GET https://bucket.s3.us-east-1.amazonaws.com/photos/a.jpg?[redacted] is not granted"),
    ).toBe(true);
    expect(text.endsWith("to capabilities.network")).toBe(true);
    expect(redactText(text)).toBe(text);
  });

  test("a stray credential parameter is masked", () => {
    expect(redactText("bad query X-Amz-Signature=abc123&x-amz-security-token=tok other")).toBe(
      "bad query X-Amz-Signature=[redacted]&x-amz-security-token=[redacted] other",
    );
    expect(redactText("no secrets, ünïcode")).toBe("no secrets, ünïcode");
    expect(redactText("ühttps://h.test/?a=1")).toBe("ühttps://h.test/?[redacted]");
  });

  test("redactSecrets hides what the Rust Debug impls hide", () => {
    const signed = signRequest({ ...CREDS, sessionToken: "session-secret" }, request("https://h.test/"));
    const logged = JSON.stringify(
      redactSecrets({
        credentials: { ...CREDS, sessionToken: "session-secret" },
        signed,
        headers: toHeaders(signed),
        tokens: { accessToken: "a-secret", idToken: "i-secret", expiresAtMs: 1 },
        outputs: { data: { apiKey: "da2-secret" }, custom: { token: "c-secret" } },
        request: { url: PRESIGNED, body: new Uint8Array([1, 2, 3]) },
      }),
    );
    for (const secret of ["EXAMPLEKEY", "session-secret", "a-secret", "i-secret", "da2-secret", "c-secret", "Signature=", ...SECRETS]) {
      expect(logged).not.toContain(secret);
    }
    expect(logged).toContain("AKIDEXAMPLE");
    expect(logged).toContain('"body":"[redacted]"');
    expect(redactSecrets({ chunk: new Uint8Array(3) })).toEqual({ chunk: "[3 bytes]" });
  });
});

describe("errors", () => {
  test("a refused presigned URL never reaches the message, toString or JSON", () => {
    const error = fromTransportMessage(
      `fetch PUT ${PRESIGNED} is not granted: add \`bucket.s3.us-east-1.amazonaws.com\` to capabilities.network`,
    );
    expect(error.code).toBe(CORE_CODES.accessDenied);
    for (const text of [error.message, error.toString(), JSON.stringify(error), String(error.stack)]) {
      for (const secret of SECRETS) expect(text).not.toContain(secret);
    }
    expect(fromHostCode("ERR_NSH_HOST_ERROR", `failed ${PRESIGNED}`).message).not.toContain("live-session-token");
  });

  test("the message is bare and toString carries the codes, as in Rust", () => {
    const error = fromHostCode("ERR_ACCESS_DENIED", "refused");
    expect(error.message).toBe("refused");
    expect(error.toString()).toBe("core/access-denied (ERR_ACCESS_DENIED): refused");
    expect(new AmplifyError(CORE_CODES.parseError, "bad").toString()).toBe("core/parse-error: bad");
  });

  test("toAmplifyError keeps stable codes on foreign objects and maps native ones", () => {
    expect(toAmplifyError({ code: "core/timeout", message: "slow" }).code).toBe(CORE_CODES.timeout);
    expect(toAmplifyError({ code: "auth/not-authorized", message: "no" }).nativeCode).toBe(null);
    const native = toAmplifyError({ code: "ERR_ACCESS_DENIED", message: "no" });
    expect(native.code).toBe(CORE_CODES.accessDenied);
    expect(native.nativeCode).toBe("ERR_ACCESS_DENIED");
    expect(isStableCode("corefoo/x")).toBe(false);
    expect(isStableCode("storage/x")).toBe(true);
  });

  test("a raw native code from the host channel becomes a stable one", async () => {
    const host = new NativeHost({
      call: async () => Promise.reject({ code: "ETIMEDOUT", message: "slow" }),
      post: () => {
        throw { code: "ERR_ACCESS_DENIED", message: "no" };
      },
    });
    await expect(host.call("x")).rejects.toMatchObject({ code: CORE_CODES.timeout, nativeCode: "ETIMEDOUT" });
    expect(() => host.post("x")).toThrow(expect.objectContaining({ code: CORE_CODES.accessDenied }));
    expect(hostChannel.available()).toBe(true);
  });

  test("core codes match the Rust crate", () => {
    const rust = readFileSync(new URL("../../../crates/nsh-amplify-core/src/error.rs", import.meta.url), "utf8");
    const codes = [...rust.matchAll(/pub const [A-Z_]+: &str = "([^"]+)";/g)].map((m) => m[1]).sort();
    expect(codes).toEqual(Object.values(CORE_CODES).sort());
  });
});

describe("sigv4", () => {
  test("a wire path is encoded again outside S3 but a query is not", () => {
    const lines = canonicalRequest(request("https://h.test/a%20b/?k=a%20b&k2=%E1%88%B4"), "20150830T123600Z", null).text.split("\n");
    expect(lines[1]).toBe("/a%2520b/");
    expect(lines[2]).toBe("k=a%20b&k2=%E1%88%B4");
  });

  test("S3 signs the key encoded once and unnormalized", () => {
    const path = (url: string) => canonicalRequest(request(url, [], "s3"), "20150830T123600Z", null).text.split("\n")[1];
    expect(path("https://b.s3.amazonaws.com/a%20b//c/../d%2Fe.txt?x-id=1")).toBe("/a%20b//c/../d%2Fe.txt");
    expect(path("https://b.s3.amazonaws.com/photo (1).jpg")).toBe("/photo%20%281%29.jpg");
    expect(path("https://b.s3.amazonaws.com")).toBe("/");
  });

  test("the canonical request's text stays out of JSON and logs", () => {
    const canonical = canonicalRequest(
      request("https://h.test/", [["x-api-key", "api-key-secret"]]),
      "20150830T123600Z",
      "session-secret",
    );
    expect(canonical.text).toContain("session-secret");
    const logged = JSON.stringify(canonical);
    expect(logged).not.toContain("session-secret");
    expect(logged).not.toContain("api-key-secret");
    expect(Object.keys(canonical)).not.toContain("text");
  });

  test("an empty session token is refused", () => {
    expect(() => signRequest({ ...CREDS, sessionToken: "" }, request("https://h.test/"))).toThrow(
      expect.objectContaining({ code: CORE_CODES.invalidArgument }),
    );
  });

  const SUITE = new URL("../../../crates/nsh-amplify-core/tests/aws4_testsuite/", import.meta.url);
  const VECTORS = [
    "get-header-key-duplicate/get-header-key-duplicate",
    "get-header-value-order/get-header-value-order",
    "get-header-value-trim/get-header-value-trim",
    "get-unreserved/get-unreserved",
    "get-utf8/get-utf8",
    "get-vanilla/get-vanilla",
    "get-vanilla-empty-query-key/get-vanilla-empty-query-key",
    "get-vanilla-query/get-vanilla-query",
    "get-vanilla-query-order-encoded/get-vanilla-query-order-encoded",
    "get-vanilla-query-order-key/get-vanilla-query-order-key",
    "get-vanilla-query-order-key-case/get-vanilla-query-order-key-case",
    "get-vanilla-query-order-value/get-vanilla-query-order-value",
    "get-vanilla-query-unreserved/get-vanilla-query-unreserved",
    "get-vanilla-utf8-query/get-vanilla-utf8-query",
    "get-vanilla-with-session-token/get-vanilla-with-session-token",
    "normalize-path/get-relative/get-relative",
    "normalize-path/get-relative-relative/get-relative-relative",
    "normalize-path/get-slash/get-slash",
    "normalize-path/get-slash-dot-slash/get-slash-dot-slash",
    "normalize-path/get-slash-pointless-dot/get-slash-pointless-dot",
    "normalize-path/get-slashes/get-slashes",
    "normalize-path/get-space/get-space",
    "normalize-path/get-special-character/get-special-character",
    "post-header-key-case/post-header-key-case",
    "post-header-key-sort/post-header-key-sort",
    "post-header-value-case/post-header-value-case",
    "post-sts-header-before/post-sts-header-before",
    "post-vanilla/post-vanilla",
    "post-vanilla-empty-query-value/post-vanilla-empty-query-value",
    "post-vanilla-query/post-vanilla-query",
    "post-x-www-form-urlencoded/post-x-www-form-urlencoded",
    "post-x-www-form-urlencoded-parameters/post-x-www-form-urlencoded-parameters",
  ];

  // Host, X-Amz-Date and the token come from the URL, the clock and the credentials.
  function parse(req: string) {
    const text = req.replace(/\r\n/g, "\n");
    const split = text.indexOf("\n\n");
    const head = split < 0 ? text : text.slice(0, split);
    const [requestLine, ...lines] = head.split("\n");
    const space = requestLine.indexOf(" ");
    let host = "";
    let token: string | null = null;
    const headers: [string, string][] = [];
    for (const line of lines.filter((line) => line !== "")) {
      const colon = line.indexOf(":");
      const [name, value] = [line.slice(0, colon), line.slice(colon + 1)];
      if (name.toLowerCase() === "host") host = value.trim();
      else if (name.toLowerCase() === "x-amz-security-token") token = value.trim();
      else if (name.toLowerCase() !== "x-amz-date") headers.push([name, value]);
    }
    const target = requestLine.slice(space + 1).replace(/ HTTP\/1\.1$/, "");
    return {
      method: requestLine.slice(0, space),
      url: `https://${host}${target}`,
      headers,
      token,
      body: split < 0 ? "" : text.slice(split + 2),
    };
  }

  test.each(VECTORS)("aws4_testsuite %s", (name) => {
    const read = (ext: string) => readFileSync(new URL(`${name}.${ext}`, SUITE), "utf8");
    const creq = read("creq").replace(/\r\n/g, "\n").trimEnd();
    const parsed = parse(read("req"));
    const token = creq.split("\n").find((line) => line.startsWith("x-amz-security-token:"))?.slice(21) ?? parsed.token;
    const req = { ...request(parsed.url, parsed.headers), method: parsed.method, payload: parsed.body };
    expect(canonicalRequest(req, "20150830T123600Z", token).text).toBe(creq);
    const signed = signRequest({ ...CREDS, sessionToken: token }, req);
    expect(signed.authorization).toBe(read("authz").trimEnd());
    expect(signed.host).toBe("example.amazonaws.com");
  });
});

describe("transport", () => {
  test("repeated header names fold into one comma-joined value", () => {
    expect(
      headerRecord([
        ["Accept", "a"],
        ["accept", "b"],
        ["X-Amz-Target", "t"],
      ]),
    ).toEqual({ Accept: "a, b", "X-Amz-Target": "t" });
  });

  test("a body on a SharedArrayBuffer reaches fetch as an ArrayBuffer-backed copy", async () => {
    const seen: unknown[] = [];
    const real = globalThis.fetch;
    globalThis.fetch = (async (_url: string, init: { body: unknown }) => {
      seen.push(init.body);
      return new Response("{}", { status: 200 });
    }) as unknown as typeof fetch;
    try {
      const shared = new Uint8Array(new SharedArrayBuffer(3));
      shared.set([1, 2, 3]);
      await send({ method: "POST", url: "https://h.test/", headers: [], body: shared });
      const plain = new Uint8Array([4]);
      await send({ method: "POST", url: "https://h.test/", headers: [], body: plain });
      const body = seen[0] as Uint8Array;
      expect(body.buffer instanceof ArrayBuffer).toBe(true);
      expect([...body]).toEqual([1, 2, 3]);
      expect(seen[1]).toBe(plain);
    } finally {
      globalThis.fetch = real;
    }
  });

  test("withTimeout ends a hung promise and passes a quick one", async () => {
    await expect(withTimeout(new Promise(() => undefined), 10)).rejects.toMatchObject({ code: CORE_CODES.timeout });
    expect(await withTimeout(Promise.resolve(7), 10_000)).toBe(7);
  });
});

test("an empty identity pool id is no identity pool", () => {
  const outputs = fromValue({
    version: "1",
    auth: {
      aws_region: "us-east-1",
      user_pool_id: "us-east-1_EXAMPLE01",
      user_pool_client_id: "exampleclientid0000000000",
      identity_pool_id: "",
    },
  });
  expect(outputs.auth?.identityPoolId).toBe(null);
});

describe("hub", () => {
  test("a throwing listener neither stops the sender nor the listeners after it", () => {
    const bus = new EventBus();
    const boom = new Error("listener failed");
    const reported: (() => void)[] = [];
    let second = false;
    bus.listen("auth", () => {
      throw boom;
    });
    bus.listen("auth", () => {
      second = true;
    });
    const realQueueMicrotask = globalThis.queueMicrotask;
    globalThis.queueMicrotask = (callback: () => void) => {
      reported.push(callback);
    };
    try {
      expect(() => bus.dispatch("auth", "signedIn", null)).not.toThrow();
      expect(second).toBe(true);
      expect(reported).toHaveLength(1);
      expect(() => reported[0]()).toThrow(boom);
    } finally {
      globalThis.queueMicrotask = realQueueMicrotask;
    }
  });
});
