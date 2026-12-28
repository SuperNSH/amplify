import {
  AmplifyApp,
  AmplifyError,
  CORE_CODES,
  fromValue,
  type HttpRequest,
  type HttpResponse,
  nowUnixMs,
  toAmplifyError,
  withTimeout,
} from "nsh-amplify/core";
import { Auth, EngineStore, SecureStore, sessionKey } from "nsh-amplify/auth";
import { AmplifyStorage, type S3Request, type S3Response } from "nsh-amplify/storage";

const CLIENT_ID = "exampleclientiddevicecheck";
const POOL_ID = "us-east-1_EXAMPLE01";
const KEY = sessionKey(CLIENT_ID);

const outputs = {
  version: "1.4",
  auth: {
    aws_region: "us-east-1",
    user_pool_id: POOL_ID,
    user_pool_client_id: CLIENT_ID,
    identity_pool_id: "us-east-1:00000000-0000-4000-8000-000000000000",
  },
  storage: {
    aws_region: "us-east-1",
    bucket_name: "amplify-device-check",
    buckets: [
      {
        name: "main",
        bucket_name: "amplify-device-check",
        aws_region: "us-east-1",
        paths: { "admin/*": { groupsadmin: ["get", "write"] } },
      },
    ],
  },
};

function expect(condition: boolean, what: string): void {
  if (!condition) throw new AmplifyError(CORE_CODES.invalidArgument, what);
}

function base64Url(text: string): string {
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function jwt(claims: Record<string, unknown>): string {
  return `eyJhbGciOiJub25lIn0.${base64Url(JSON.stringify(claims))}.c2ln`;
}

const accessToken = () => jwt({ sub: "sub-1", username: "alice", token_use: "access" });
const idToken = () => jwt({ sub: "sub-1", token_use: "id", "cognito:groups": ["admin"] });

class FakeCognito {
  revoked: string[] = [];

  async send(request: HttpRequest): Promise<HttpResponse> {
    const target = request.headers.find(([name]) => name === "X-Amz-Target")?.[1] ?? "";
    const body = JSON.parse(String(request.body)) as Record<string, string>;
    const reply = (value: unknown) => ({ status: 200, ok: true, headers: [], text: JSON.stringify(value) });
    switch (target.split(".").pop()) {
      case "GetTokensFromRefreshToken":
        return reply({
          AuthenticationResult: {
            AccessToken: accessToken(),
            IdToken: idToken(),
            ExpiresIn: 3600,
            RefreshToken: "refresh-new",
          },
        });
      case "GetId":
        return reply({ IdentityId: "us-east-1:identity" });
      case "GetCredentialsForIdentity":
        return reply({
          IdentityId: "us-east-1:identity",
          Credentials: {
            AccessKeyId: "ASIAFAKEFAKEFAKE0000",
            SecretKey: "fake-secret-key",
            SessionToken: "fake-session-token",
            Expiration: nowUnixMs() / 1000 + 3600,
          },
        });
      case "RevokeToken":
        this.revoked.push(body.Token);
        return reply({});
      default:
        throw new AmplifyError(CORE_CODES.invalidArgument, `the fake has no answer for ${target}`);
    }
  }
}

const objects = new Map<string, Uint8Array>();

async function fakeS3(request: S3Request): Promise<S3Response> {
  const key = request.url.split("?")[0];
  if (request.method === "PUT") {
    objects.set(key, request.body ?? new Uint8Array());
    return { status: 200, headers: [["etag", '"e"']], body: new Uint8Array() };
  }
  const found = objects.get(key);
  return { status: found === undefined ? 404 : 200, headers: [], body: found ?? new Uint8Array() };
}

async function signedInStorage(auth: Auth): Promise<void> {
  const storage = AmplifyStorage.fromOutputs(fromValue(outputs)).withAuth(auth).withTransport(fakeS3);
  const bytes = new Uint8Array([1, 2, 3]);
  await storage.uploadData("admin/device.bin", bytes);
  const back = await storage.downloadData("admin/device.bin");
  expect(back.body.join() === bytes.join(), "the downloaded bytes differ");
}

/**
 * Phase 1 seeds the record an older version stored and signs in from it. Phase 2, a later launch,
 * finds the user in the secure store, refreshes, uses storage and signs out.
 */
export async function deviceCheck(passed: (line: string) => void): Promise<1 | 2> {
  const engine = new EngineStore();
  const secure = new SecureStore();
  const cognito = new FakeCognito();
  const app = new AmplifyApp(fromValue(outputs));
  const open = async () => {
    const auth = new Auth(app, { transport: cognito });
    await withTimeout(auth.authStateReady(), 60_000);
    return auth;
  };

  expect(await secure.available(), "this platform has no secure store");
  const probe = `${KEY}.probe`;
  try {
    await secure.set(probe, "probe");
    expect((await secure.get(probe)) === "probe", "the value read back differs");
    await secure.remove(probe);
  } catch (thrown) {
    throw new AmplifyError(CORE_CODES.invalidArgument, `secure store round trip: ${toAmplifyError(thrown).toString()}`);
  }
  const stored = await engine.get(KEY);
  if (stored === null || stored === "") {
    await engine.set(
      KEY,
      JSON.stringify({
        v: 1,
        username: "alice",
        userId: "sub-1",
        accessToken: accessToken(),
        idToken: idToken(),
        refreshToken: "refresh-old",
        expiresAtMs: nowUnixMs() + 3_600_000,
        identityId: null,
      }),
    );
    const auth = await open();
    expect(auth.currentUser()?.username === "alice", "the old session did not sign in");
    expect(!(await engine.get(KEY))?.includes("refresh-old"), "the token is still in engine storage");
    expect((await secure.get(KEY))?.includes("refresh-old") === true, "the secure store lacks the token");
    passed("an older session moved to the secure store");
    await signedInStorage(auth);
    passed("signed-in storage");
    return 1;
  }

  expect(!stored.includes("refresh-"), "engine storage holds a token");
  const auth = await open();
  expect(auth.currentUser()?.username === "alice", "the user did not survive the restart");
  passed("the sign-in survived the restart");
  await auth.fetchAuthSession(true);
  expect((await secure.get(KEY))?.includes("refresh-new") === true, "the rotated token was not stored");
  await signedInStorage(auth);
  passed("refresh and signed-in storage");
  await auth.signOut();
  expect(cognito.revoked.join() === "refresh-new", "the token was not revoked");
  expect((await secure.get(KEY)) === null, "the secure store kept the session");
  expect((await engine.get(KEY)) === null, "engine storage kept the session");
  passed("sign-out");
  return 2;
}
