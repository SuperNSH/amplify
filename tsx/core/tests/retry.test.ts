import "./node-crypto";
import "./fake-nsh";
import { afterEach, describe, expect, test } from "bun:test";
import type { HttpResponse } from "../transport";

const { AmplifyError } = await import("../error");
const { correctClock, isRetryable, retryDelayMs, sendWithRetry } = await import("../retry");
const { clockOffsetMs, sendWithin, setClockOffsetMs } = await import("../transport");
const { fromValue } = await import("../config");
const { awsDomain } = await import("../partition");

const FAST = { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 2 };

function reply(status: number, text = "", headers: [string, string][] = []): HttpResponse {
  return { status, ok: status < 300, headers, text };
}

async function run(retry: "idempotent" | "throttled", replies: (number | string)[]) {
  let calls = 0;
  const outcome = await sendWithRetry(FAST, retry, async () => {
    const next = replies[Math.min(calls, replies.length - 1)]!;
    calls += 1;
    if (typeof next === "string") throw new AmplifyError(next, "failed");
    return reply(next);
  }).then(
    (response) => response.status,
    (error) => error.code,
  );
  return [calls, outcome];
}

afterEach(() => setClockOffsetMs(0));

describe("retry", () => {
  test("an idempotent request is retried until it answers", async () => {
    expect(await run("idempotent", ["core/network", 503, 200])).toEqual([3, 200]);
    expect(await run("idempotent", [500])).toEqual([3, 500]);
    expect(await run("idempotent", [403])).toEqual([1, 403]);
    expect(await run("idempotent", ["core/access-denied"])).toEqual([1, "core/access-denied"]);
  });

  test("another request is only retried when it was throttled", async () => {
    expect(await run("throttled", [429, 200])).toEqual([2, 200]);
    expect(await run("throttled", [500])).toEqual([1, 500]);
    expect(await run("throttled", ["core/network"])).toEqual([1, "core/network"]);
    expect(isRetryable(400, '{"__type":"TooManyRequestsException"}', "throttled")).toBe(true);
    expect(isRetryable(400, '{"__type":"LimitExceededException"}', "idempotent")).toBe(false);
  });

  test("delays grow and stay under the cap", () => {
    const policy = { maxAttempts: 3, baseDelayMs: 200, maxDelayMs: 5000 };
    expect(retryDelayMs(policy, 1, 0)).toBe(100);
    expect(retryDelayMs(policy, 2, 1)).toBe(400);
    expect(retryDelayMs(policy, 40, 1)).toBe(5000);
  });

  test("a skew error sets the clock from the server once", () => {
    const server = Date.parse("2024-03-05T01:02:03Z");
    const skewed = reply(403, "<Code>RequestTimeTooSkewed</Code><ServerTime>2024-03-05T01:02:03Z</ServerTime>");
    expect(correctClock(skewed, server - 3_600_000)).toBe(true);
    expect(clockOffsetMs()).toBe(3_600_000);
    expect(correctClock(skewed, server - 3_600_000)).toBe(false);
    expect(correctClock(reply(403, "AccessDenied"), 0)).toBe(false);
  });

  test("a deadline aborts the request it gave up on", async () => {
    let signal: AbortSignal | undefined;
    const hung = sendWithin(
      (request) => {
        signal = request.signal;
        return new Promise(() => undefined);
      },
      { method: "GET", url: "https://example.test/", headers: [] },
      5,
    );
    await expect(hung).rejects.toMatchObject({ code: "core/timeout" });
    expect(signal?.aborted).toBe(true);
  });
});

describe("outputs", () => {
  test("oauth, password policy and groups are read", () => {
    const { auth } = fromValue({
      version: "1.4",
      auth: {
        aws_region: "us-east-1",
        user_pool_id: "us-east-1_A",
        user_pool_client_id: "c",
        password_policy: { min_length: 8, require_numbers: true },
        oauth: {
          domain: "example.auth.us-east-1.amazoncognito.com",
          identity_providers: ["GOOGLE"],
          scopes: ["openid"],
          redirect_sign_in_uri: ["myapp://signin"],
          redirect_sign_out_uri: ["myapp://signout"],
          response_type: "code",
        },
        groups: [{ ADMINS: { precedence: 0 } }, { USERS: { precedence: 1 } }],
      },
    });
    expect(auth?.passwordPolicy).toMatchObject({ minLength: 8, requireNumbers: true, requireSymbols: false });
    expect(auth?.oauth?.identityProviders).toEqual(["GOOGLE"]);
    expect(auth?.groups).toEqual(["ADMINS", "USERS"]);
  });

  test("China regions use their own domain", () => {
    expect(awsDomain("cn-north-1")).toBe("amazonaws.com.cn");
    expect(awsDomain("eu-west-1")).toBe("amazonaws.com");
  });
});
