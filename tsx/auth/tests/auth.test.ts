import "../../core/tests/node-crypto";
import { browser, device, keychain, resetDevice } from "../../core/tests/fake-nsh";
import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, test } from "bun:test";
import type { AmplifyError } from "../../core/error";
import type { HttpRequest, HttpResponse } from "../../core/transport";

const { AmplifyApp } = await import("../../core/app");
const { fromValue } = await import("../../core/config");
const { base64Encode, utf8 } = await import("../../core/bytes");
const { AUTH_CODES, Auth, EngineStore, MemoryStore, SrpClient, TOKEN_REFRESH_MARGIN_MS, awsDomain, sessionKey, guestIdentityKey, userPoolProvider, wireError } =
  await import("../index");
const { authenticationResult, userPoolsRequest } = await import("../wire");
const { decodeSession, signedInMarker } = await import("../store");
const { HostStore, SecureStore } = await import("../index");
const { NO_RETRY } = await import("../../core/retry");
const { sha256 } = await import("../../core/crypto");
const { concat, base64Decode, toHex } = await import("../../core/bytes");
const { hmacSha256 } = await import("../../core/crypto");
const srp = await import("../srp");

const POOL_ID = "us-east-1_EXAMPLE01";
const CLIENT_ID = "exampleclientid0000000000";
const IDENTITY_POOL = "us-east-1:00000000-0000-4000-8000-000000000000";
const NOW = 1_709_600_523_000;
const INITIATE = "AWSCognitoIdentityProviderService.InitiateAuth";
const REFRESH = "AWSCognitoIdentityProviderService.GetTokensFromRefreshToken";
const RESPOND = "AWSCognitoIdentityProviderService.RespondToAuthChallenge";
const GET_ID = "AWSCognitoIdentityService.GetId";
const GET_CREDENTIALS = "AWSCognitoIdentityService.GetCredentialsForIdentity";
const IDP = "AWSCognitoIdentityProviderService";
const REVOKE = `${IDP}.RevokeToken`;
const OLD_RECORD =
  '{"v":1,"username":"alice","userId":"sub-1","accessToken":"access-old","idToken":"id-old","refreshToken":"refresh-old","expiresAtMs":1709604123000,"identityId":null}';
const OAUTH = {
  oauth: {
    domain: "example.auth.us-east-1.amazoncognito.com",
    identity_providers: ["GOOGLE"],
    scopes: ["openid", "email"],
    redirect_sign_in_uri: ["myapp://signin/"],
    redirect_sign_out_uri: ["myapp://signout/"],
    response_type: "code",
  },
};
const TOKEN_URL = `https://${OAUTH.oauth.domain}/oauth2/token`;

type Step = ((body: Record<string, unknown>) => [number, unknown]) | "hang";

class Scripted {
  readonly steps: [string, Step][] = [];
  readonly seen: string[] = [];

  expect(target: string, step: Step): void {
    this.steps.push([target, step]);
  }

  async send(request: HttpRequest): Promise<HttpResponse> {
    const target = request.headers.find(([name]) => name === "X-Amz-Target")?.[1] ?? request.url;
    this.seen.push(target);
    const next = this.steps.shift();
    if (next === undefined) throw new Error(`no step left for ${target}`);
    expect(target).toBe(next[0]);
    if (next[1] === "hang") return new Promise(() => undefined);
    const body = request.body as string;
    const [status, reply] = next[1](body.startsWith("{") ? JSON.parse(body) : Object.fromEntries(new URLSearchParams(body)));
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
function expectSrp(net: Scripted, respond: unknown = tokens()): void {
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
  net.expect(RESPOND, () => [200, respond]);
}

function harness(
  identityPool = false,
  guests = false,
  store = new Device(),
  secure: Device | null = null,
  extra: Record<string, unknown> = {},
) {
  const auth: Record<string, unknown> = {
    ...extra,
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
  const client = new Auth(app, {
    store,
    secure,
    transport: net,
    random: fixed,
    clock: () => clock.now,
    retry: NO_RETRY,
  });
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
    h.net.expect(REFRESH, () => [200, tokens("refresh-2")]);
    h.clock.now = NOW + 3_600_000 - TOKEN_REFRESH_MARGIN_MS;
    const [a, b, c] = await Promise.all([
      h.auth.fetchAuthSession(true),
      h.auth.fetchAuthSession(true),
      h.auth.fetchAuthSession(false),
    ]);
    expect(b.tokens).toEqual(a.tokens);
    expect(c.tokens).toEqual(a.tokens);
    expect(h.net.seen).toEqual([INITIATE, RESPOND, REFRESH]);
    expect(h.events).toEqual(["signedIn", "tokenRefresh"]);
  });

  test("sign-out releases callers stuck on a hung refresh, and the next refresh runs", async () => {
    const h = await signedIn();
    h.net.expect(REFRESH, "hang");
    const hung = h.auth.fetchAuthSession(true);
    const follower = h.auth.fetchAuthSession(true);
    await tick();
    await h.auth.signOut();
    expect(await codeOf(hung)).toBe(AUTH_CODES.noCurrentUser);
    expect(await codeOf(follower)).toBe(AUTH_CODES.noCurrentUser);

    expectSrp(h.net);
    await h.auth.signIn("alice", "Passw0rd!");
    h.net.expect(REFRESH, () => [200, tokens(null)]);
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
    again.net.expect(REVOKE, () => [200, {}]);
    expect(await codeOf(again.auth.signOut())).toBe(AUTH_CODES.storeFailed);
    expect(again.auth.currentUser.get()).toBe(null);
    expect(again.events).toEqual(["signedIn", "signedOut"]);
  });

  test("a deleted app client on refresh signs the user out", async () => {
    const h = await signedIn();
    h.net.expect(REFRESH, () => [400, { __type: "ResourceNotFoundException" }]);
    expect(await codeOf(h.auth.fetchAuthSession(true))).toBe(AUTH_CODES.resourceNotFound);
    expect(h.auth.currentUser.get()).toBe(null);
  });

  test("a refresh reply without tokens is an invalid response and keeps the user", async () => {
    const h = await signedIn();
    h.net.expect(REFRESH, () => [200, {}]);
    expect(await codeOf(h.auth.fetchAuthSession(true))).toBe(AUTH_CODES.invalidResponse);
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
    h.net.expect(REFRESH, () => [200, tokens("refresh-2")]);
    h.net.expect(GET_CREDENTIALS, () => [200, credentialsReply()]);
    await Promise.all([h.auth.fetchAuthSession(false), h.auth.fetchAuthSession(true)]);
    const stored = decodeSession((await h.store.get(sessionKey(CLIENT_ID))) as string);
    expect(stored?.refreshToken).toBe("refresh-2");
    expect(stored?.identityId).toBe("us-east-1:identity");
  });

  test("a rotated refresh token is the one the next refresh sends", async () => {
    const h = await signedIn();
    h.net.expect(REFRESH, (body) => {
      expect(body).toEqual({ ClientId: CLIENT_ID, RefreshToken: "refresh-1" });
      return [200, tokens("refresh-2")];
    });
    await h.auth.fetchAuthSession(true);
    h.net.expect(REFRESH, (body) => {
      expect(body).toEqual({ ClientId: CLIENT_ID, RefreshToken: "refresh-2" });
      return [200, tokens(null)];
    });
    await h.auth.fetchAuthSession(true);
    expect(h.net.steps).toEqual([]);
  });

  test("a reused refresh token signs the user out", async () => {
    const h = await signedIn();
    h.net.expect(REFRESH, () => [400, { __type: "RefreshTokenReuseException" }]);
    expect(await codeOf(h.auth.fetchAuthSession(true))).toBe(AUTH_CODES.notAuthorized);
    expect(h.auth.currentUser.get()).toBe(null);
  });

  test("a five-minute token is not refreshed on every call", async () => {
    const h = harness();
    const reply = tokens();
    reply.AuthenticationResult.ExpiresIn = 300;
    expectSrp(h.net, reply);
    await h.auth.signIn("alice", "Passw0rd!");
    h.clock.now = NOW + 1_000;
    await h.auth.fetchAuthSession();
    h.clock.now = NOW + 2_000;
    await h.auth.fetchAuthSession();
    expect(h.net.seen).toEqual([INITIATE, RESPOND]);
  });

  test("the auth object does not print its tokens or secrets", async () => {
    // A MemoryStore would print its own map, session record included; keep the data out of the store's fields.
    const data = new Map<string, string>();
    const store = {
      get: async (key: string) => data.get(key) ?? null,
      set: async (key: string, value: string) => {
        data.set(key, value);
      },
      remove: async (key: string) => {
        data.delete(key);
      },
    };
    const h = harness(true, false, store as unknown as Device);
    expectSrp(h.net);
    await h.auth.signIn("alice", "Passw0rd!");
    h.net.expect(GET_ID, () => [200, { IdentityId: "us-east-1:identity" }]);
    h.net.expect(GET_CREDENTIALS, () => [200, credentialsReply()]);
    const session = await h.auth.fetchAuthSession();
    const access = session.tokens?.accessToken;
    expect(typeof access).toBe("string");
    for (const printed of [JSON.stringify(Object.assign({}, h.auth)), Bun.inspect(h.auth)]) {
      expect(printed).not.toContain(access as string);
      expect(printed).not.toContain("refresh-1");
      expect(printed).not.toContain("secret-for-tests");
    }
  });
});

describe("the engine store", () => {
  test("refused writes and removals are store failures", async () => {
    const store = new EngineStore();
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

  test("a reused refresh token maps like a revoked one", () => {
    expect(wireError(400, "RefreshTokenReuseException").code).toBe(AUTH_CODES.notAuthorized);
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

function pendingSignIn(reply: unknown) {
  const h = harness();
  expectSrp(h.net, reply);
  return h;
}

const signedInReply = tokens();
const key = sessionKey(CLIENT_ID);

async function restored(plain: Device, secure: Device) {
  const h = harness(false, false, plain, secure);
  await h.auth.authStateReady();
  return h;
}

describe("the secure store", () => {
  test("a session stored by the old version moves to the secure store", async () => {
    const plain = new Device();
    const secure = new Device();
    await plain.set(key, OLD_RECORD);
    const h = await restored(plain, secure);
    expect(h.auth.currentUser.get()).toEqual({ username: "alice", userId: "sub-1" });
    expect(decodeSession((await secure.get(key)) as string)?.refreshToken).toBe("refresh-old");
    expect(await plain.get(key)).toBe(signedInMarker("alice", "sub-1"));
    expect(h.net.seen).toEqual([]);

    const next = await restored(plain, secure);
    next.net.expect(REFRESH, (body) => {
      expect(body.RefreshToken).toBe("refresh-old");
      return [200, tokens(null)];
    });
    await next.auth.fetchAuthSession(true);
    expect(await plain.get(key)).toBe(signedInMarker("alice", "sub-1"));
  });

  test("a secure store that refuses the write keeps the old record and the user", async () => {
    const plain = new Device();
    const secure = new Device();
    secure.refuseSet = true;
    await plain.set(key, OLD_RECORD);
    const h = await restored(plain, secure);
    expect(h.auth.currentUser.get()?.username).toBe("alice");
    expect(await plain.get(key)).toBe(OLD_RECORD);
    h.net.expect(REFRESH, () => [200, tokens("refresh-2")]);
    await h.auth.fetchAuthSession(true);
    expect(decodeSession((await plain.get(key)) as string)?.refreshToken).toBe("refresh-2");
  });

  test("a locked secure store keeps the user and a later call reads it", async () => {
    const plain = new Device();
    await plain.set(key, signedInMarker("alice", "sub-1"));
    keychain.available = true;
    keychain.locked = true;
    keychain.items.set(key, OLD_RECORD);
    const h = harness(false, false, plain, new SecureStore() as unknown as Device);
    expect(await codeOf(h.auth.authStateReady())).toBe(AUTH_CODES.storeFailed);
    expect(h.auth.currentUser.get()?.username).toBe("alice");
    keychain.locked = false;
    expect((await h.auth.fetchAuthSession()).tokens?.accessToken).toBe("access-old");
  });

  test("a new sign-in never writes tokens to the plain store", async () => {
    const secure = new Device();
    const h = harness(false, false, new Device(), secure);
    expectSrp(h.net);
    await h.auth.signIn("alice", "Passw0rd!");
    expect(await h.store.get(key)).toBe(signedInMarker("alice", "sub-1"));
    expect(await secure.get(key)).toContain("refresh-1");
  });

  test("the default store uses the platform's secret store", async () => {
    keychain.available = true;
    device.items.set(key, OLD_RECORD);
    const app = new AmplifyApp(
      fromValue({ version: "1.5", auth: { aws_region: "us-east-1", user_pool_id: POOL_ID, user_pool_client_id: CLIENT_ID } }),
    );
    const client = new Auth(app, { clock: () => NOW });
    await client.authStateReady();
    expect(client.currentUser.get()?.username).toBe("alice");
    expect(keychain.items.get(key)).toContain("refresh-old");
    expect(device.items.get(key)).toBe(signedInMarker("alice", "sub-1"));
  });

  test("without a secret store the session stays in engine storage", async () => {
    device.items.set(key, OLD_RECORD);
    const app = new AmplifyApp(
      fromValue({ version: "1.5", auth: { aws_region: "us-east-1", user_pool_id: POOL_ID, user_pool_client_id: CLIENT_ID } }),
    );
    const client = new Auth(app, { clock: () => NOW });
    await client.authStateReady();
    expect(client.currentUser.get()?.username).toBe("alice");
    expect(device.items.get(key)).toBe(OLD_RECORD);
  });

  test("the host store speaks the secure storage protocol", async () => {
    const items = new Map<string, string>();
    const names: string[] = [];
    const store = new HostStore({
      call: async (name: string, args: unknown) => {
        const { key: at, value } = args as { key: string; value?: string };
        names.push(name);
        if (name === "secureStorage.write") items.set(at, value as string);
        if (name === "secureStorage.delete") items.delete(at);
        return name === "secureStorage.read" ? { value: items.get(at) ?? null } : null;
      },
    } as never);
    await store.set("k", "v");
    expect(await store.get("k")).toBe("v");
    await store.remove("k");
    expect(await store.get("k")).toBe(null);
    expect(names).toEqual([
      "secureStorage.write",
      "secureStorage.read",
      "secureStorage.delete",
      "secureStorage.read",
    ]);
  });
});

describe("sign-out", () => {
  test("revokes the token kept in the secure store after a restart", async () => {
    const plain = new Device();
    const secure = new Device();
    await secure.set(key, OLD_RECORD);
    await plain.set(key, signedInMarker("alice", "sub-1"));
    const h = harness(false, false, plain, secure);
    h.net.expect(REVOKE, (body) => {
      expect(body).toEqual({ ClientId: CLIENT_ID, Token: "refresh-old" });
      return [200, {}];
    });
    await h.auth.signOut();
    expect(await secure.get(key)).toBe(null);
    expect(await plain.get(key)).toBe(null);
    expect(h.net.steps).toEqual([]);
  });

  test("a failed revocation still signs out", async () => {
    const h = await signedIn();
    h.net.expect(REVOKE, () => [400, { __type: "InternalErrorException" }]);
    await h.auth.signOut();
    expect(h.auth.currentUser.get()).toBe(null);
    expect(h.events).toEqual(["signedIn", "signedOut", "tokenRevoke_failure"]);
  });

  test("a global sign-out sends the access token, then revokes", async () => {
    const h = await signedIn();
    h.net.expect(`${IDP}.GlobalSignOut`, (body) => {
      expect(String(body.AccessToken).startsWith("eyJ")).toBe(true);
      return [200, {}];
    });
    h.net.expect(REVOKE, () => [200, {}]);
    await h.auth.signOut({ global: true });
    expect(h.net.steps).toEqual([]);
  });
});

describe("the session", () => {
  test("a failing identity pool keeps the tokens", async () => {
    const h = await signedIn(true);
    h.net.expect(GET_ID, () => [400, { __type: "NotAuthorizedException" }]);
    const session = await h.auth.fetchAuthSession();
    expect(session.tokens).not.toBe(null);
    expect(session.credentials).toBe(null);
    expect(session.credentialsError?.code).toBe(AUTH_CODES.notAuthorized);
    expect(h.auth.currentUser.get()).not.toBe(null);
  });

  test("groups come from the ID token", async () => {
    const reply = tokens();
    reply.AuthenticationResult.IdToken = fakeJwt({ sub: "sub-1", "cognito:groups": ["admin", "staff"] });
    const h = pendingSignIn(reply);
    await h.auth.signIn("alice", "Passw0rd!");
    expect((await h.auth.providerSession()).groups).toEqual(["admin", "staff"]);
  });
});

describe("sign-in challenges", () => {
  test("an SMS code finishes the sign-in after a wrong try", async () => {
    const h = pendingSignIn({
      ChallengeName: "SMS_MFA",
      Session: "s1",
      ChallengeParameters: { CODE_DELIVERY_DESTINATION: "+*******1234" },
    });
    expect(await codeOf(h.auth.signIn("alice", "Passw0rd!"))).toBe(AUTH_CODES.challengeRequired);
    expect(h.auth.pendingChallenge()).toEqual({ type: "smsCode", destination: "+*******1234" });
    h.net.expect(RESPOND, () => [400, { __type: "CodeMismatchException" }]);
    expect(await codeOf(h.auth.confirmSignIn("000000"))).toBe(AUTH_CODES.codeMismatch);
    h.net.expect(RESPOND, (body) => {
      expect(body.Session).toBe("s1");
      expect(body.ChallengeResponses).toEqual({ USERNAME: "srp-user-id", SMS_MFA_CODE: "123456" });
      return [200, signedInReply];
    });
    await h.auth.confirmSignIn("123456");
    expect(h.auth.currentUser.get()?.username).toBe("alice");
    expect(h.auth.pendingChallenge()).toBe(null);
  });

  test("a new password is sent with the required attributes", async () => {
    const h = pendingSignIn({
      ChallengeName: "NEW_PASSWORD_REQUIRED",
      Session: "s1",
      ChallengeParameters: { requiredAttributes: '["userAttributes.name"]' },
    });
    expect(await codeOf(h.auth.confirmSignIn("x"))).toBe(AUTH_CODES.noPendingSignIn);
    await codeOf(h.auth.signIn("alice", "Passw0rd!"));
    expect(h.auth.pendingChallenge()).toEqual({ type: "newPasswordRequired", requiredAttributes: ["name"] });
    h.net.expect(RESPOND, (body) => {
      expect(body.ChallengeResponses).toEqual({
        USERNAME: "srp-user-id",
        NEW_PASSWORD: "N3w-password",
        "userAttributes.name": "Alice",
      });
      return [200, signedInReply];
    });
    await h.auth.confirmSignIn("N3w-password", { userAttributes: { name: "Alice" } });
  });

  test("TOTP setup runs inside the sign-in", async () => {
    const h = pendingSignIn({
      ChallengeName: "MFA_SETUP",
      Session: "s1",
      ChallengeParameters: { MFAS_CAN_SETUP: '["SOFTWARE_TOKEN_MFA"]' },
    });
    h.net.expect(`${IDP}.AssociateSoftwareToken`, () => [200, { SecretCode: "SECRET", Session: "s2" }]);
    await codeOf(h.auth.signIn("alice", "Passw0rd!"));
    expect(h.auth.pendingChallenge()).toEqual({ type: "totpSetup", secret: "SECRET" });
    h.net.expect(`${IDP}.VerifySoftwareToken`, (body) => {
      expect(body).toEqual({ Session: "s2", UserCode: "123456" });
      return [200, { Status: "SUCCESS", Session: "s3" }];
    });
    h.net.expect(RESPOND, (body) => {
      expect(body.ChallengeName).toBe("MFA_SETUP");
      expect(body.Session).toBe("s3");
      return [200, signedInReply];
    });
    await h.auth.confirmSignIn("123456");
    expect(h.net.steps).toEqual([]);
  });

  test("a remembered device answers device SRP", async () => {
    const bytes = (length: number) => {
      const out = new Uint8Array(length);
      fixed.fill(out);
      return out;
    };
    const password = base64Encode(bytes(40));
    const salt = BigInt(`0x${toHex(bytes(16))}`);
    const x = srp.hashHex(srp.padHex(salt) + toHex(sha256(utf8(`group-1device-1:${password}`))));
    const verifier = srp.modPow(srp.G, x, srp.N);
    const b = 0x1234567890abcdefn;
    const bigB = (srp.hashPadded(srp.N, srp.G) * verifier + srp.modPow(srp.G, b, srp.N)) % srp.N;

    const first = tokens();
    Object.assign(first.AuthenticationResult, {
      NewDeviceMetadata: { DeviceKey: "device-1", DeviceGroupKey: "group-1" },
    });
    const h = pendingSignIn(first);
    h.net.expect(`${IDP}.ConfirmDevice`, (body) => {
      const config = body.DeviceSecretVerifierConfig as { PasswordVerifier: string };
      expect(config.PasswordVerifier).toBe(base64Encode(srp.bytesOf(verifier)));
      return [200, {}];
    });
    await h.auth.signIn("alice", "Passw0rd!");
    h.net.expect(REVOKE, () => [200, {}]);
    await h.auth.signOut();

    let bigA = 0n;
    const block = base64Encode(utf8("device block"));
    expectSrp(h.net, { ChallengeName: "DEVICE_SRP_AUTH", Session: "s1" });
    h.net.expect(RESPOND, (body) => {
      const responses = body.ChallengeResponses as Record<string, string>;
      expect(responses.DEVICE_KEY).toBe("device-1");
      bigA = BigInt(`0x${responses.SRP_A}`);
      return [
        200,
        {
          ChallengeName: "DEVICE_PASSWORD_VERIFIER",
          ChallengeParameters: { SALT: salt.toString(16), SRP_B: bigB.toString(16), SECRET_BLOCK: block },
        },
      ];
    });
    h.net.expect(RESPOND, (body) => {
      const responses = body.ChallengeResponses as Record<string, string>;
      const u = srp.hashPadded(bigA, bigB);
      const s = srp.modPow((bigA * srp.modPow(verifier, u, srp.N)) % srp.N, b, srp.N);
      const hmacKey = srp.hkdf(srp.bytesOf(s), srp.bytesOf(u));
      const message = concat(
        utf8("group-1"),
        utf8("device-1"),
        base64Decode(block) as Uint8Array,
        utf8(responses.TIMESTAMP),
      );
      expect(responses.PASSWORD_CLAIM_SIGNATURE).toBe(base64Encode(hmacSha256(hmacKey, message)));
      return [200, signedInReply];
    });
    await h.auth.signIn("alice", "Passw0rd!");
    expect(h.net.steps).toEqual([]);
  });
});

describe("account calls", () => {
  test("send the documented fields", async () => {
    const h = harness();
    h.net.expect(`${IDP}.SignUp`, (body) => {
      expect(body.UserAttributes).toEqual([{ Name: "email", Value: "a@example.com" }]);
      return [200, { UserConfirmed: false, UserSub: "sub-9", CodeDeliveryDetails: { DeliveryMedium: "EMAIL" } }];
    });
    expect(await h.auth.signUp("alice", "Passw0rd!", { email: "a@example.com" })).toEqual({
      userConfirmed: false,
      userId: "sub-9",
      delivery: { destination: null, medium: "EMAIL", attribute: null },
    });
    h.net.expect(`${IDP}.ConfirmSignUp`, (body) => {
      expect(body).toEqual({ ClientId: CLIENT_ID, Username: "alice", ConfirmationCode: "1" });
      return [200, {}];
    });
    await h.auth.confirmSignUp("alice", "1");
    h.net.expect(`${IDP}.ForgotPassword`, () => [200, { CodeDeliveryDetails: { Destination: "a***" } }]);
    expect((await h.auth.resetPassword("alice")).destination).toBe("a***");
    h.net.expect(`${IDP}.ConfirmForgotPassword`, (body) => {
      expect(body.Password).toBe("N3w-password");
      return [200, {}];
    });
    await h.auth.confirmResetPassword("alice", "1", "N3w-password");
    expect(await codeOf(h.auth.fetchUserAttributes())).toBe(AUTH_CODES.noCurrentUser);

    expectSrp(h.net);
    await h.auth.signIn("alice", "Passw0rd!");
    h.net.expect(`${IDP}.GetUser`, (body) => {
      expect(String(body.AccessToken).startsWith("eyJ")).toBe(true);
      return [200, { UserAttributes: [{ Name: "email", Value: "a@example.com" }] }];
    });
    expect(await h.auth.fetchUserAttributes()).toEqual({ email: "a@example.com" });
    h.net.expect(`${IDP}.ChangePassword`, (body) => {
      expect(body.PreviousPassword).toBe("old");
      expect(body.ProposedPassword).toBe("new");
      return [200, {}];
    });
    await h.auth.updatePassword("old", "new");
    h.net.expect(`${IDP}.SetUserMFAPreference`, (body) => {
      expect(body.SoftwareTokenMfaSettings).toEqual({ Enabled: true, PreferredMfa: true });
      return [200, {}];
    });
    await h.auth.updateMfaPreference({ enabled: ["TOTP"], preferred: "TOTP" });
    h.net.expect(`${IDP}.DeleteUser`, () => [200, {}]);
    await h.auth.deleteUser();
    expect(h.auth.currentUser.get()).toBe(null);
    expect(h.net.steps).toEqual([]);
  });
});

describe("hosted UI", () => {
  const idToken = (nonce: string) =>
    fakeJwt({
      sub: "sub-1",
      token_use: "id",
      aud: CLIENT_ID,
      iss: `https://cognito-idp.us-east-1.amazonaws.com/${POOL_ID}`,
      exp: NOW / 1000 + 3600,
      nonce,
    });
  const grant = (nonce: string) => ({
    access_token: fakeJwt({ sub: "sub-1", username: "alice" }),
    id_token: idToken(nonce),
    refresh_token: "refresh-oauth",
    expires_in: 3600,
  });
  const hosted = () => harness(false, false, new Device(), null, OAUTH);

  test("checks state and nonce and uses PKCE", async () => {
    const h = hosted();
    const url = new URL(await h.auth.authorizeUrl({ provider: "GOOGLE" }));
    expect(url.searchParams.get("identity_provider")).toBe("Google");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    const state = url.searchParams.get("state") as string;
    const nonce = url.searchParams.get("nonce") as string;

    expect(await codeOf(h.auth.handleRedirect("myapp://signin/?code=abc&state=forged"))).toBe(
      AUTH_CODES.oauthStateMismatch,
    );
    expect(h.net.seen).toEqual([]);

    h.net.expect(TOKEN_URL, (body) => {
      expect(body.grant_type).toBe("authorization_code");
      expect(base64Encode(sha256(utf8(body.code_verifier as string)), true)).toBe(
        url.searchParams.get("code_challenge") as string,
      );
      return [200, grant(nonce)];
    });
    const link = `myapp://signin/?code=abc&state=${state}`;
    expect((await h.auth.handleRedirect(link)).username).toBe("alice");

    h.net.expect(REVOKE, () => [200, {}]);
    await h.auth.signOut();
    expect(browser.opened.at(-1)).toStartWith(`https://${OAUTH.oauth.domain}/logout?`);
    expect(await codeOf(h.auth.handleRedirect(link))).toBe(AUTH_CODES.noPendingSignIn);
  });

  test("a token with another nonce signs no one in", async () => {
    const h = hosted();
    const url = new URL(await h.auth.authorizeUrl());
    h.net.expect(TOKEN_URL, () => [200, grant("another")]);
    const link = `myapp://signin/?code=abc&state=${url.searchParams.get("state")}`;
    expect(await codeOf(h.auth.handleRedirect(link))).toBe(AUTH_CODES.oauthFailed);
    expect(h.auth.currentUser.get()).toBe(null);
  });

  test("the redirect that arrives over the URL scheme finishes signInWithRedirect", async () => {
    const h = hosted();
    const signingIn = h.auth.signInWithRedirect();
    for (let i = 0; i < 20 && browser.opened.length === 0; i++) await tick();
    const url = new URL(browser.opened[0]);
    h.net.expect(TOKEN_URL, () => [200, grant(url.searchParams.get("nonce") as string)]);
    for (const listener of browser.listeners) {
      listener({ url: `myapp://signin/?code=abc&state=${url.searchParams.get("state")}` });
    }
    expect((await signingIn)?.username).toBe("alice");
    expect(browser.listeners.size).toBe(0);
  });

  test("a second hosted sign-in replaces the first", async () => {
    const h = hosted();
    const first = codeOf(h.auth.signInWithRedirect());
    for (let i = 0; i < 20 && browser.opened.length === 0; i++) await tick();
    const second = h.auth.signInWithRedirect();
    for (let i = 0; i < 20 && browser.opened.length === 1; i++) await tick();
    expect(browser.listeners.size).toBe(1);
    expect(await first).toBe(AUTH_CODES.oauthFailed);
    const url = new URL(browser.opened[1]);
    h.net.expect(TOKEN_URL, () => [200, grant(url.searchParams.get("nonce") as string)]);
    for (const listener of browser.listeners) {
      listener({ url: `myapp://signin/?code=abc&state=${url.searchParams.get("state")}` });
    }
    expect((await second)?.username).toBe("alice");
    expect(h.net.steps).toEqual([]);
    expect(browser.listeners.size).toBe(0);
  });
});

describe("retries", () => {
  test("a throttled sign-up is retried", async () => {
    const h = harness();
    const app = new AmplifyApp(
      fromValue({ version: "1.5", auth: { aws_region: "us-east-1", user_pool_id: POOL_ID, user_pool_client_id: CLIENT_ID } }),
    );
    const client = new Auth(app, {
      store: h.store,
      transport: h.net,
      retry: { maxAttempts: 2, baseDelayMs: 0, maxDelayMs: 0 },
    });
    h.net.expect(`${IDP}.ConfirmSignUp`, () => [400, { __type: "TooManyRequestsException" }]);
    h.net.expect(`${IDP}.ConfirmSignUp`, () => [200, {}]);
    await client.confirmSignUp("alice", "1");
    expect(h.net.steps).toEqual([]);
  });
});
