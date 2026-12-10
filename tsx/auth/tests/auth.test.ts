import "../../core/tests/node-crypto";
import { device, resetDevice } from "../../core/tests/fake-nsh";
import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, test } from "bun:test";
import type { AmplifyError } from "../../core/error";
import type { HttpRequest, HttpResponse } from "../../core/transport";

const { AmplifyApp } = await import("../../core/app");
const { fromValue } = await import("../../core/config");
const { base64Encode, utf8 } = await import("../../core/bytes");
const { AUTH_CODES, Auth, MemoryStore, SrpClient, StorageStore, awsDomain, sessionKey, guestIdentityKey, userPoolProvider } =
  await import("../index");
const { authenticationResult, userPoolsRequest } = await import("../wire");
const { decodeSession } = await import("../store");

const POOL_ID = "us-east-1_EXAMPLE01";
const CLIENT_ID = "exampleclientid0000000000";
const IDENTITY_POOL = "us-east-1:00000000-0000-4000-8000-000000000000";
const NOW = 1_709_600_523_000;
const INITIATE = "AWSCognitoIdentityProviderService.InitiateAuth";
const RESPOND = "AWSCognitoIdentityProviderService.RespondToAuthChallenge";
const GET_ID = "AWSCognitoIdentityService.GetId";
const GET_CREDENTIALS = "AWSCognitoIdentityService.GetCredentialsForIdentity";

type Step = ((body: Record<string, unknown>) => [number, unknown]) | "hang";

class Scripted {
  readonly steps: [string, Step][] = [];
  readonly seen: string[] = [];

  expect(target: string, step: Step): void {
    this.steps.push([target, step]);
  }

  async send(request: HttpRequest): Promise<HttpResponse> {
    const target = request.headers.find(([name]) => name === "X-Amz-Target")?.[1] ?? "";
    this.seen.push(target);
    const next = this.steps.shift();
    if (next === undefined) throw new Error(`no step left for ${target}`);
    expect(target).toBe(next[0]);
    if (next[1] === "hang") return new Promise(() => undefined);
    const [status, reply] = next[1](JSON.parse(request.body as string));
    // One network turn, so concurrent callers interleave.
    await new Promise((resolve) => setTimeout(resolve, 0));
    return { status, ok: status < 300, headers: [], text: JSON.stringify(reply) };
  }
}

/** A key-value store that can be told to refuse writes or removals. */
class Device extends MemoryStore {
  refuseSet = false;
  refuseRemove = false;

  override async set(key: string, value: string): Promise<void> {
    if (this.refuseSet) throw new Error("full");
    return super.set(key, value);
  }

  override async remove(key: string): Promise<void> {
    if (this.refuseRemove) throw new Error("blocked");
    return super.remove(key);
  }
}

const fixed = {
  fill(bytes: Uint8Array) {
    for (let at = 0; at < bytes.length; at++) bytes[at] = (at * 37 + 5) & 0xff;
  },
};

function fakeJwt(claims: Record<string, unknown>): string {
  return `eyJhbGciOiJub25lIn0.${base64Encode(utf8(JSON.stringify(claims)), true)}.c2ln`;
}

function tokens(refresh: string | null = "refresh-1") {
  return {
    AuthenticationResult: {
      AccessToken: fakeJwt({ sub: "sub-1", username: "alice", token_use: "access" }),
      IdToken: fakeJwt({ sub: "sub-1", token_use: "id" }),
      ExpiresIn: 3600,
      ...(refresh === null ? {} : { RefreshToken: refresh }),
    },
  };
}

function credentialsReply(withExpiration = true) {
  return {
    IdentityId: "us-east-1:identity",
    Credentials: {
      AccessKeyId: "ASIAEXAMPLE",
      SecretKey: "secret-for-tests",
      SessionToken: "session-for-tests",
      ...(withExpiration ? { Expiration: NOW / 1000 + 3600 } : {}),
    },
  };
}

// The fake server does not check the claim: these tests are about state, not SRP math.
function expectSrp(net: Scripted): void {
  net.expect(INITIATE, () => [
    200,
    {
      ChallengeName: "PASSWORD_VERIFIER",
      ChallengeParameters: {
        SALT: "abcdef0123456789",
        SRP_B: "1234567890abcdef",
        SECRET_BLOCK: base64Encode(utf8("opaque secret block")),
        USER_ID_FOR_SRP: "srp-user-id",
      },
    },
  ]);
  net.expect(RESPOND, () => [200, tokens()]);
}

function harness(identityPool = false, guests = false, store = new Device()) {
  const auth: Record<string, unknown> = {
    aws_region: "us-east-1",
    user_pool_id: POOL_ID,
    user_pool_client_id: CLIENT_ID,
    unauthenticated_identities_enabled: guests,
  };
  if (identityPool) auth.identity_pool_id = IDENTITY_POOL;
  const app = new AmplifyApp(fromValue({ version: "1.5", auth }));
  const events: string[] = [];
  app.events.listen("auth", (event) => events.push(event.event));
  const net = new Scripted();
  const clock = { now: NOW };
  const client = new Auth(app, { store, transport: net, random: fixed, clock: () => clock.now });
  return { auth: client, net, store, events, clock };
}

async function signedIn(identityPool = false) {
  const h = harness(identityPool);
  expectSrp(h.net);
  await h.auth.signIn("alice", "Passw0rd!");
  return h;
}

async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    return (error as AmplifyError).code;
  }
  throw new Error("expected a failure");
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

beforeEach(resetDevice);

describe("auth state", () => {
  test("concurrent refreshes share one request", async () => {
    const h = await signedIn();
    h.net.expect(INITIATE, () => [200, tokens("refresh-2")]);
    h.clock.now = NOW + 3_600_000 - 5 * 60 * 1000;
    const [a, b, c] = await Promise.all([
      h.auth.fetchAuthSession(true),
      h.auth.fetchAuthSession(true),
      h.auth.fetchAuthSession(false),
    ]);
    expect(b.tokens).toEqual(a.tokens);
    expect(c.tokens).toEqual(a.tokens);
    expect(h.net.seen).toEqual([INITIATE, RESPOND, INITIATE]);
    expect(h.events).toEqual(["signedIn", "tokenRefresh"]);
  });

  test("sign-out releases callers stuck on a hung refresh, and the next refresh runs", async () => {
    const h = await signedIn();
    h.net.expect(INITIATE, "hang");
    const hung = h.auth.fetchAuthSession(true);
    const follower = h.auth.fetchAuthSession(true);
    await tick();
    await h.auth.signOut();
    expect(await codeOf(hung)).toBe(AUTH_CODES.noCurrentUser);
    expect(await codeOf(follower)).toBe(AUTH_CODES.noCurrentUser);

    expectSrp(h.net);
    await h.auth.signIn("alice", "Passw0rd!");
    h.net.expect(INITIATE, () => [200, tokens(null)]);
    await h.auth.fetchAuthSession(true);
    expect(h.net.steps).toEqual([]);
  });

  test("signing out during a sign-in discards it", async () => {
    const h = harness();
    expectSrp(h.net);
    const signingIn = h.auth.signIn("alice", "Passw0rd!");
    await tick();
    await h.auth.signOut();
    expect(await codeOf(signingIn)).toBe(AUTH_CODES.noCurrentUser);
    expect(h.auth.currentUser.get()).toBe(null);
    expect(await h.store.get(sessionKey(CLIENT_ID))).toBe(null);
    expect(h.events).toEqual([]);
  });

  test("a second concurrent sign-in is refused", async () => {
    const h = harness();
    expectSrp(h.net);
    const first = h.auth.signIn("alice", "Passw0rd!");
    await tick();
    expect(await codeOf(h.auth.signIn("bob", "Passw0rd!"))).toBe(AUTH_CODES.alreadySignedIn);
    await first;
    expect(h.events).toEqual(["signedIn"]);
  });

  test("a refused write fails the sign-in", async () => {
    const h = harness();
    h.store.refuseSet = true;
    expectSrp(h.net);
    expect(await codeOf(h.auth.signIn("alice", "Passw0rd!"))).toBe(AUTH_CODES.storeFailed);
    expect(h.auth.currentUser.get()).toBe(null);
    expect(h.events).toEqual([]);
  });

  test("sign-out tombstones a refused removal and reports a total failure", async () => {
    const h = await signedIn();
    h.store.refuseRemove = true;
    await h.auth.signOut();
    const next = harness(false, false, h.store);
    await next.auth.authStateReady();
    expect(next.auth.currentUser.get()).toBe(null);

    h.store.refuseRemove = false;
    const again = await signedIn();
    again.store.refuseRemove = true;
    again.store.refuseSet = true;
    expect(await codeOf(again.auth.signOut())).toBe(AUTH_CODES.storeFailed);
    expect(again.auth.currentUser.get()).toBe(null);
    expect(again.events).toEqual(["signedIn", "signedOut"]);
  });

  test("a deleted app client on refresh signs the user out", async () => {
    const h = await signedIn();
    h.net.expect(INITIATE, () => [400, { __type: "ResourceNotFoundException" }]);
    expect(await codeOf(h.auth.fetchAuthSession(true))).toBe(AUTH_CODES.resourceNotFound);
    expect(h.auth.currentUser.get()).toBe(null);
  });

  test("a challenge on refresh is unsupported and keeps the user", async () => {
    const h = await signedIn();
    h.net.expect(INITIATE, () => [200, { ChallengeName: "SMS_MFA", Session: "s" }]);
    expect(await codeOf(h.auth.fetchAuthSession(true))).toBe(AUTH_CODES.unsupportedChallenge);
    expect(h.auth.currentUser.get()).not.toBe(null);
  });

  test("parallel guest calls mint one identity", async () => {
    const h = harness(true, true);
    h.net.expect(GET_ID, () => [200, { IdentityId: "us-east-1:identity" }]);
    h.net.expect(GET_CREDENTIALS, () => [200, credentialsReply()]);
    const [a, b] = await Promise.all([h.auth.fetchAuthSession(), h.auth.fetchAuthSession()]);
    expect(a.identityId).toBe("us-east-1:identity");
    expect(b.identityId).toBe(a.identityId);
    expect(h.net.seen).toEqual([GET_ID, GET_CREDENTIALS]);
  });

  test("credentials without an expiration are an invalid response", async () => {
    const h = harness(true, true);
    await h.store.set(guestIdentityKey(CLIENT_ID), "us-east-1:identity");
    h.net.expect(GET_CREDENTIALS, () => [200, credentialsReply(false)]);
    expect(await codeOf(h.auth.fetchAuthSession())).toBe(AUTH_CODES.invalidResponse);
  });

  test("a refresh keeps an identity id written while it ran", async () => {
    const h = await signedIn(true);
    h.net.expect(GET_ID, () => [200, { IdentityId: "us-east-1:identity" }]);
    h.net.expect(INITIATE, () => [200, tokens("refresh-2")]);
    h.net.expect(GET_CREDENTIALS, () => [200, credentialsReply()]);
    await Promise.all([h.auth.fetchAuthSession(false), h.auth.fetchAuthSession(true)]);
    const stored = decodeSession((await h.store.get(sessionKey(CLIENT_ID))) as string);
    expect(stored?.refreshToken).toBe("refresh-2");
    expect(stored?.identityId).toBe("us-east-1:identity");
  });
});

describe("the engine store", () => {
  test("refused writes and removals are store failures", async () => {
    const store = new StorageStore();
    await store.set("k", "v");
    expect(device.items.get("k")).toBe("v");
    device.refuseSet = true;
    expect(await codeOf(store.set("k", "w"))).toBe(AUTH_CODES.storeFailed);
    device.refuseRemove = true;
    expect(await codeOf(store.remove("k"))).toBe(AUTH_CODES.storeFailed);
    device.refuseRemove = false;
    device.dropRemove = true;
    expect(await codeOf(store.remove("k"))).toBe(AUTH_CODES.storeFailed);
    device.dropRemove = false;
    await store.remove("k");
    expect(await store.get("k")).toBe(null);
  });
});

describe("wire", () => {
  test("China regions use their partition domain", () => {
    expect(userPoolsRequest("cn-north-1", "InitiateAuth", {}).url).toBe("https://cognito-idp.cn-north-1.amazonaws.com.cn/");
    expect(userPoolProvider("cn-north-1", "cn-north-1_X")).toBe("cognito-idp.cn-north-1.amazonaws.com.cn/cn-north-1_X");
    expect(awsDomain("us-east-1")).toBe("amazonaws.com");
  });

  test("a lifetime past one day and an empty refresh token are refused", () => {
    const result = (fields: Record<string, unknown>) =>
      authenticationResult({ AuthenticationResult: { AccessToken: "a", IdToken: "i", ...fields } });
    expect(() => result({ ExpiresIn: 86_401 })).toThrow(expect.objectContaining({ code: AUTH_CODES.invalidResponse }));
    expect(result({ ExpiresIn: 60, RefreshToken: "" }).refreshToken).toBe(null);
  });

  test("an all-zero SRP private key is degenerate", () => {
    expect(() => SrpClient.withPrivateKey(POOL_ID, new Uint8Array(128))).toThrow(
      expect.objectContaining({ code: AUTH_CODES.invalidArgument }),
    );
  });

  test("auth codes match the Rust crate", () => {
    const rust = readFileSync(new URL("../../../crates/nsh-amplify-auth/src/error.rs", import.meta.url), "utf8");
    const codes = [...rust.matchAll(/pub const [A-Z_]+: &str = "([^"]+)";/g)].map((m) => m[1]).sort();
    expect(codes).toEqual(Object.values(AUTH_CODES).sort());
  });
});
