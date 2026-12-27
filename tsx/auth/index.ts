import { signal } from "nsh";

import type { AmplifyApp } from "../core/app";
import type { AuthOutputs } from "../core/config";
import { AmplifyError, CORE_CODES, toAmplifyError } from "../core/error";
import { type Retry, type RetryPolicy, DEFAULT_RETRY, sendWithRetry } from "../core/retry";
import type { ProviderSession, SessionProvider } from "../core/session";
import type { AwsCredentials } from "../core/sigv4";
import { type HttpRequest, type HttpResponse, nowUnixMs, send, withTimeout } from "../core/transport";
import { base64Encode } from "../core/bytes";
import { AccountOps, type MfaType, requireText } from "./account";
import { AUTH_CODES, isSessionLost, wireError } from "./error";
import { type RandomSource, SystemRandom } from "./random";
import {
  type Browser,
  codeChallenge,
  form,
  isWeb,
  logoutUrl,
  NshBrowser,
  PENDING_LIFETIME_MS,
  pickRedirect,
  providerName,
  REDIRECT_TIMEOUT_MS,
  redirectParams,
  type SignInWithRedirectOptions,
} from "./redirect";
import { deviceVerifier, SrpClient } from "./srp";
import {
  decodeDevice,
  decodeSession,
  type Device,
  deviceKey,
  encodeDevice,
  encodeSession,
  EngineStore,
  guestIdentityKey,
  type KeyValueStore,
  readMarker,
  redirectKey,
  SecureStore,
  sessionKey,
  signedInMarker,
  type StoredSession,
  storeFailed,
} from "./store";
import {
  authenticationResult,
  identityRequest,
  jwtClaims,
  missing,
  requiredString,
  userPoolProvider,
  userPoolsRequest,
  type WireTokens,
} from "./wire";

export type { CodeDelivery, MfaPreference, MfaType, SignUpResult } from "./account";
export { AUTH_CODES, isSessionLost, wireError } from "./error";
export { type Browser, NshBrowser, REDIRECT_TIMEOUT_MS, type SignInWithRedirectOptions } from "./redirect";
export { type RandomSource, SystemRandom } from "./random";
export { cognitoTimestamp, padHex, type PasswordClaim, poolName, SrpClient } from "./srp";
export { EngineStore, guestIdentityKey, HostStore, type KeyValueStore, MemoryStore, SecureStore, sessionKey } from "./store";
export { awsDomain, userPoolProvider } from "./wire";

export const HUB_CHANNEL = "auth";
/** How close to expiry AWS credentials are fetched again. */
export const REFRESH_MARGIN_MS = 5 * 60 * 1000;
/** How close to expiry the user's tokens are refreshed; Cognito allows lifetimes of 5 minutes. */
export const TOKEN_REFRESH_MARGIN_MS = 60 * 1000;
/** How long one Cognito call through {@link FetchTransport} may take before `core/timeout`. */
export const REQUEST_TIMEOUT_MS = 30_000;

/** Every promise it returns must settle: Auth shares one refresh between callers. */
export interface Transport {
  send(request: HttpRequest): Promise<HttpResponse>;
}

/** The engine's `fetch`, bounded by {@link REQUEST_TIMEOUT_MS}. */
export class FetchTransport implements Transport {
  send(request: HttpRequest): Promise<HttpResponse> {
    return withTimeout(send(request), REQUEST_TIMEOUT_MS);
  }
}

/** What Auth reads from the outside world; tests swap each for a deterministic one. */
export interface AuthEnv {
  store: KeyValueStore;
  secure: KeyValueStore | null;
  transport: Transport;
  random: RandomSource;
  clock: () => number;
  browser: Browser;
  retry: RetryPolicy;
}

export type SignInChallenge =
  | { type: "newPasswordRequired"; requiredAttributes: string[] }
  | { type: "smsCode"; destination: string | null }
  | { type: "emailCode"; destination: string | null }
  | { type: "totpCode" }
  | { type: "mfaSelection"; options: MfaType[] }
  | { type: "mfaSetupSelection"; options: MfaType[] }
  | { type: "totpSetup"; secret: string }
  | { type: "emailSetup" };

export interface ConfirmSignInOptions {
  userAttributes?: Record<string, string>;
  deviceName?: string;
}

interface Pending {
  epoch: number;
  name: string;
  username: string;
  session: string | null;
  challenge: SignInChallenge;
}

const MFA_CHALLENGES: Record<MfaType, string> = { SMS: "SMS_MFA", TOTP: "SOFTWARE_TOKEN_MFA", EMAIL: "EMAIL_OTP" };

const IDEMPOTENT_ACTIONS = [
  ".GetId",
  ".GetCredentialsForIdentity",
  ".GetTokensFromRefreshToken",
  ".GetUser",
  ".RevokeToken",
];

const RETRYABLE_ANSWERS: string[] = [
  AUTH_CODES.codeMismatch,
  AUTH_CODES.invalidPassword,
  AUTH_CODES.invalidParameter,
  AUTH_CODES.invalidArgument,
  AUTH_CODES.tooManyRequests,
  CORE_CODES.network,
  CORE_CODES.timeout,
];

const REVOKE_TIMEOUT_MS = 10_000;

export interface AuthUser {
  username: string;
  userId: string;
}

export interface AuthTokens {
  accessToken: string;
  idToken: string;
  expiresAtMs: number;
}

export interface AuthSession {
  tokens: AuthTokens | null;
  credentials: AwsCredentials | null;
  identityId: string | null;
  userSub: string | null;
  groups: string[];
  credentialsError: AmplifyError | null;
}

interface CachedCredentials {
  userId: string | null;
  identityId: string;
  credentials: AwsCredentials;
}

export class Auth extends AccountOps implements SessionProvider {
  /** The signed-in user: bindings that read it re-run on sign-in and sign-out. */
  readonly currentUser = signal<AuthUser | null>(null);

  private readonly app: AmplifyApp;
  private readonly config: AuthOutputs;
  private readonly env: AuthEnv;
  #session: StoredSession | null = null;
  /** Every sign-in and sign-out advances it: a call begun in an older epoch must not write its result. */
  private epoch = 0;
  #credentials: CachedCredentials | null = null;
  private signingIn = false;
  private replaceRedirectWait: (() => void) | null = null;
  private refreshing: Flight<StoredSession> | null = null;
  private identifying: (Flight<CachedCredentials> & { userId: string | null }) | null = null;
  /** Session-record writes run one after another, so the device ends in the order memory did. */
  private writes: Promise<unknown> = Promise.resolve();
  private loading: Promise<void> | null = null;
  private marked = false;
  private pending: Pending | null = null;

  constructor(app: AmplifyApp, env: Partial<AuthEnv> = {}) {
    super();
    if (app.outputs.auth === null) {
      throw new AmplifyError(AUTH_CODES.notConfigured, "amplify_outputs has no auth section");
    }
    this.app = app;
    this.config = app.outputs.auth;
    const store = env.store ?? new EngineStore();
    this.env = {
      store,
      secure: env.secure !== undefined ? env.secure : store instanceof EngineStore ? new SecureStore() : null,
      transport: env.transport ?? new FetchTransport(),
      random: env.random ?? new SystemRandom(),
      clock: env.clock ?? nowUnixMs,
      browser: env.browser ?? new NshBrowser(),
      retry: env.retry ?? DEFAULT_RETRY,
    };
    this.authStateReady().catch(() => undefined);
  }

  /** Resolves once the stored session, if any, is back; a locked secure store rejects and the next call retries. */
  authStateReady(): Promise<void> {
    this.loading ??= this.restore().catch((error) => {
      this.loading = null;
      throw error;
    });
    return this.loading;
  }

  private async restore(): Promise<void> {
    const epoch = this.epoch;
    if (this.env.secure instanceof SecureStore && !(await this.env.secure.available())) this.env.secure = null;
    const key = sessionKey(this.config.userPoolClientId);
    const text = await this.env.store.get(key);
    let session = text === null ? null : decodeSession(text);
    const secure = this.env.secure;
    if (secure !== null) {
      const marker = text !== null && session === null ? readMarker(text) : null;
      if (session !== null) {
        const legacy = session;
        await this.serial(() => this.migrate(key, legacy));
      } else if (marker !== null) {
        this.marked = true;
        this.currentUser.set(marker);
        const record = await secure.get(key);
        session = record === null ? null : decodeSession(record);
        if (session === null && this.epoch === epoch) {
          await this.env.store.remove(key).catch(() => undefined);
          this.hub("signedOut", null);
        }
      }
    }
    if (this.epoch !== epoch) return;
    this.marked = false;
    this.#session = session;
    this.currentUser.set(session && userOf(session));
  }

  private async migrate(key: string, session: StoredSession): Promise<void> {
    const secure = this.env.secure;
    if (secure === null) return;
    const record = encodeSession(session);
    try {
      await secure.set(key, record);
      if ((await secure.get(key)) !== record) return;
      await this.env.store.set(key, signedInMarker(session.username, session.userId));
    } catch {
      return;
    }
  }

  private get vault(): KeyValueStore {
    return this.env.secure ?? this.env.store;
  }

  private async persist(key: string, session: StoredSession, fresh: boolean): Promise<void> {
    const record = encodeSession(session);
    if (this.env.secure === null) return this.env.store.set(key, record);
    try {
      await this.env.secure.set(key, record);
    } catch (error) {
      const old = fresh ? null : await this.env.store.get(key);
      if (old === null || decodeSession(old)?.userId !== session.userId) throw error;
      return this.env.store.set(key, record);
    }
    await this.env.store.set(key, signedInMarker(session.username, session.userId));
  }

  /** One sign-in at a time; a sign-out while it runs discards its result. */
  async signIn(username: string, password: string): Promise<AuthUser> {
    requireText(username, "username");
    requireText(password, "password");
    await this.authStateReady();
    return this.exclusively(() => {
      this.pending = null;
      return this.passwordSignIn(this.epoch, username, password);
    });
  }

  pendingChallenge(): SignInChallenge | null {
    return this.pending?.challenge ?? null;
  }

  async confirmSignIn(answer: string, options: ConfirmSignInOptions = {}): Promise<AuthUser> {
    requireText(answer, "answer");
    await this.authStateReady();
    return this.exclusively(async () => {
      const epoch = this.epoch;
      const pending = this.pending;
      this.pending = null;
      if (pending === null || pending.epoch !== epoch) {
        throw new AmplifyError(AUTH_CODES.noPendingSignIn, "no sign-in is waiting for an answer; call signIn first");
      }
      try {
        return await this.answer(pending, answer, options);
      } catch (thrown) {
        const { code } = toAmplifyError(thrown);
        if (this.pending === null && this.epoch === epoch && RETRYABLE_ANSWERS.includes(code)) this.pending = pending;
        throw thrown;
      }
    });
  }

  private requireSignedOut(): void {
    if (this.#session !== null) {
      throw new AmplifyError(AUTH_CODES.alreadySignedIn, "a user is signed in; sign out first");
    }
  }

  private async exclusively<T>(work: () => Promise<T>): Promise<T> {
    this.requireSignedOut();
    if (this.signingIn) throw new AmplifyError(AUTH_CODES.alreadySignedIn, "a sign-in is already in flight");
    this.signingIn = true;
    try {
      return await work();
    } finally {
      this.signingIn = false;
    }
  }

  private async passwordSignIn(epoch: number, username: string, password: string): Promise<AuthUser> {
    const forgotten: { key: string | null } = { key: null };
    try {
      return await this.srpSignIn(epoch, username, password, true, forgotten);
    } catch (thrown) {
      if (forgotten.key === null || toAmplifyError(thrown).code !== AUTH_CODES.resourceNotFound) throw thrown;
      await this.vault.remove(forgotten.key).catch(() => undefined);
      return this.srpSignIn(epoch, username, password, false, forgotten);
    }
  }

  private async srpSignIn(
    epoch: number,
    username: string,
    password: string,
    useDevice: boolean,
    used: { key: string | null },
  ): Promise<AuthUser> {
    const srp = SrpClient.create(this.config.userPoolId, this.env.random);
    const clientId = this.config.userPoolClientId;
    // Amplify v6 sends no CHALLENGE_NAME in AuthParameters; Cognito infers SRP_A.
    const reply = await this.userPools("InitiateAuth", {
      AuthFlow: "USER_SRP_AUTH",
      ClientId: clientId,
      AuthParameters: { USERNAME: username, SRP_A: srp.srpA() },
    });
    const challenge = reply.ChallengeName;
    if (typeof challenge !== "string") throw missing("ChallengeName");
    if (challenge !== "PASSWORD_VERIFIER") throw unsupported(challenge);
    const params = reply.ChallengeParameters;
    if (params === null || typeof params !== "object") throw missing("ChallengeParameters");
    const userIdForSrp = requiredString(params, "USER_ID_FOR_SRP");
    const claim = srp.passwordClaim(
      userIdForSrp,
      password,
      requiredString(params, "SALT"),
      requiredString(params, "SRP_B"),
      requiredString(params, "SECRET_BLOCK"),
      this.env.clock(),
    );
    const device = useDevice ? await this.storedDevice(userIdForSrp) : null;
    const responses: Record<string, string> = {
      USERNAME: userIdForSrp,
      PASSWORD_CLAIM_SECRET_BLOCK: claim.secretBlock,
      TIMESTAMP: claim.timestamp,
      PASSWORD_CLAIM_SIGNATURE: claim.signature,
    };
    if (device !== null) {
      responses.DEVICE_KEY = device.key;
      used.key = deviceKey(clientId, userIdForSrp);
    }
    const session = typeof reply.Session === "string" ? reply.Session : null;
    const next = await this.respond("PASSWORD_VERIFIER", responses, session);
    return this.advance(epoch, userIdForSrp, next, undefined);
  }

  private respond(name: string, responses: Record<string, string>, session: string | null): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {
      ChallengeName: name,
      ClientId: this.config.userPoolClientId,
      ChallengeResponses: responses,
    };
    if (session !== null) body.Session = session;
    return this.userPools("RespondToAuthChallenge", body);
  }

  private async storedDevice(user: string): Promise<Device | null> {
    const text = await this.vault.get(deviceKey(this.config.userPoolClientId, user)).catch(() => null);
    return text === null ? null : decodeDevice(text);
  }

  private async advance(
    epoch: number,
    username: string,
    reply: Record<string, unknown>,
    deviceName: string | undefined,
  ): Promise<AuthUser> {
    for (;;) {
      const name = reply.ChallengeName;
      if (typeof name !== "string") return this.finish(epoch, username, reply, deviceName);
      const session = typeof reply.Session === "string" ? reply.Session : null;
      const params = (reply.ChallengeParameters ?? {}) as Record<string, unknown>;
      if (name === "DEVICE_SRP_AUTH") {
        reply = await this.deviceSignIn(username, session);
        continue;
      }
      const destination =
        typeof params.CODE_DELIVERY_DESTINATION === "string" ? params.CODE_DELIVERY_DESTINATION : null;
      let challenge: SignInChallenge;
      if (name === "NEW_PASSWORD_REQUIRED") {
        const requiredAttributes = jsonStrings(params, "requiredAttributes").map((item) =>
          item.replace(/^userAttributes\./, ""),
        );
        challenge = { type: "newPasswordRequired", requiredAttributes };
      } else if (name === "SMS_MFA" || name === "SMS_OTP") {
        challenge = { type: "smsCode", destination };
      } else if (name === "EMAIL_OTP") {
        challenge = { type: "emailCode", destination };
      } else if (name === "SOFTWARE_TOKEN_MFA") {
        challenge = { type: "totpCode" };
      } else if (name === "SELECT_MFA_TYPE") {
        challenge = { type: "mfaSelection", options: mfaTypes(params, "MFAS_CAN_CHOOSE") };
      } else if (name === "MFA_SETUP") {
        const options = mfaTypes(params, "MFAS_CAN_SETUP").filter((kind) => kind !== "SMS");
        if (options.length === 0) throw unsupported(name);
        if (options.length === 1 && options[0] === "TOTP") return this.startTotpSetup(epoch, username, session);
        challenge = options.length === 1 ? { type: "emailSetup" } : { type: "mfaSetupSelection", options };
      } else {
        throw unsupported(name);
      }
      throw this.pause({ epoch, name, username, session, challenge });
    }
  }

  private pause(pending: Pending): AmplifyError {
    this.pending = pending;
    return new AmplifyError(
      AUTH_CODES.challengeRequired,
      `the sign-in needs an answer to ${pending.challenge.type}; call confirmSignIn`,
    );
  }

  private async startTotpSetup(epoch: number, username: string, session: string | null): Promise<never> {
    const reply = await this.userPools("AssociateSoftwareToken", { Session: session });
    const secret = requiredString(reply, "SecretCode");
    throw this.pause({
      epoch,
      name: "MFA_SETUP",
      username,
      session: requiredString(reply, "Session"),
      challenge: { type: "totpSetup", secret },
    });
  }

  private async answer(pending: Pending, answer: string, options: ConfirmSignInOptions): Promise<AuthUser> {
    const { epoch, username, challenge } = pending;
    let { name, session } = pending;
    const responses: Record<string, string> = { USERNAME: username };
    switch (challenge.type) {
      case "newPasswordRequired":
        responses.NEW_PASSWORD = answer;
        for (const [attribute, value] of Object.entries(options.userAttributes ?? {})) {
          responses[`userAttributes.${attribute}`] = value;
        }
        break;
      case "smsCode":
        responses[name === "SMS_OTP" ? "SMS_OTP_CODE" : "SMS_MFA_CODE"] = answer;
        break;
      case "emailCode":
        responses.EMAIL_OTP_CODE = answer;
        break;
      case "totpCode":
        responses.SOFTWARE_TOKEN_MFA_CODE = answer;
        break;
      case "mfaSelection":
        responses.ANSWER = MFA_CHALLENGES[choose(challenge.options, answer)];
        break;
      case "mfaSetupSelection":
        if (choose(challenge.options, answer) === "TOTP") return this.startTotpSetup(epoch, username, session);
        throw this.pause({ ...pending, challenge: { type: "emailSetup" } });
      case "totpSetup": {
        const reply = await this.userPools("VerifySoftwareToken", { Session: session, UserCode: answer });
        if (reply.Status !== "SUCCESS") throw new AmplifyError(AUTH_CODES.codeMismatch, "the code is wrong");
        name = "MFA_SETUP";
        session = requiredString(reply, "Session");
        break;
      }
      case "emailSetup":
        responses.EMAIL = answer;
        break;
    }
    const reply = await this.respond(name, responses, session);
    return this.advance(epoch, username, reply, options.deviceName);
  }

  private async deviceSignIn(username: string, session: string | null): Promise<Record<string, unknown>> {
    const device = await this.storedDevice(username);
    if (device === null) throw unsupported("DEVICE_SRP_AUTH");
    const srp = SrpClient.forDeviceGroup(device.groupKey, this.env.random);
    const reply = await this.respond(
      "DEVICE_SRP_AUTH",
      { USERNAME: username, DEVICE_KEY: device.key, SRP_A: srp.srpA() },
      session,
    );
    const params = reply.ChallengeParameters;
    if (params === null || typeof params !== "object") throw missing("ChallengeParameters");
    const claim = srp.passwordClaim(
      device.key,
      device.password,
      requiredString(params, "SALT"),
      requiredString(params, "SRP_B"),
      requiredString(params, "SECRET_BLOCK"),
      this.env.clock(),
    );
    return this.respond(
      "DEVICE_PASSWORD_VERIFIER",
      {
        USERNAME: username,
        DEVICE_KEY: device.key,
        PASSWORD_CLAIM_SECRET_BLOCK: claim.secretBlock,
        TIMESTAMP: claim.timestamp,
        PASSWORD_CLAIM_SIGNATURE: claim.signature,
      },
      typeof reply.Session === "string" ? reply.Session : null,
    );
  }

  private async finish(
    epoch: number,
    username: string,
    reply: Record<string, unknown>,
    deviceName: string | undefined,
  ): Promise<AuthUser> {
    const tokens = authenticationResult(reply);
    if (tokens.refreshToken === null) throw missing("RefreshToken");
    const claims = jwtClaims(tokens.accessToken) ?? {};
    if (typeof claims.sub !== "string") throw missing("sub claim in the access token");
    const known = (await this.storedDevice(username))?.key;
    const confirmed = await this.confirmDevice(username, reply, tokens.accessToken, deviceName);
    const session: StoredSession = {
      username: typeof claims.username === "string" ? claims.username : username,
      userId: claims.sub,
      accessToken: tokens.accessToken,
      idToken: tokens.idToken,
      refreshToken: tokens.refreshToken,
      expiresAtMs: expiry(this.env.clock(), tokens.expiresInSecs),
      identityId: null,
    };
    const device = confirmed ?? known;
    if (device !== undefined) session.deviceKey = device;
    return this.startSession(epoch, session);
  }

  private async startSession(epoch: number, session: StoredSession): Promise<AuthUser> {
    const user = userOf(session);
    await this.beginSession(epoch, session);
    this.#credentials = null;
    this.pending = null;
    this.currentUser.set(user);
    this.hub("signedIn", { username: user.username, userId: user.userId });
    return user;
  }

  private async confirmDevice(
    username: string,
    reply: Record<string, unknown>,
    accessToken: string,
    deviceName: string | undefined,
  ): Promise<string | undefined> {
    const metadata = (reply.AuthenticationResult as { NewDeviceMetadata?: Record<string, unknown> } | undefined)
      ?.NewDeviceMetadata;
    if (metadata === undefined) return undefined;
    try {
      const key = requiredString(metadata, "DeviceKey");
      const groupKey = requiredString(metadata, "DeviceGroupKey");
      const secret = new Uint8Array(40);
      const salt = new Uint8Array(16);
      this.env.random.fill(secret);
      this.env.random.fill(salt);
      const password = base64Encode(secret);
      const verifier = deviceVerifier(groupKey, key, password, salt);
      const body: Record<string, unknown> = {
        AccessToken: accessToken,
        DeviceKey: key,
        DeviceSecretVerifierConfig: { PasswordVerifier: verifier.verifier, Salt: verifier.salt },
      };
      if (deviceName !== undefined) body.DeviceName = deviceName;
      await this.userPools("ConfirmDevice", body);
      await this.vault.set(deviceKey(this.config.userPoolClientId, username), encodeDevice({ key, groupKey, password }));
      return key;
    } catch {
      return undefined;
    }
  }

  async authorizeUrl(options: SignInWithRedirectOptions = {}): Promise<string> {
    await this.authStateReady();
    this.requireSignedOut();
    const oauth = this.oauth();
    const redirectUri = options.redirectUri ?? pickRedirect(oauth.redirectSignInUri, isWeb());
    const verifier = this.randomToken();
    const state = this.randomToken();
    const nonce = this.randomToken();
    const query: [string, string][] = [
      ["response_type", "code"],
      ["client_id", this.config.userPoolClientId],
      ["redirect_uri", redirectUri],
      ["scope", (options.scopes ?? oauth.scopes).join(" ")],
      ["state", state],
      ["nonce", nonce],
      ["code_challenge", codeChallenge(verifier)],
      ["code_challenge_method", "S256"],
    ];
    if (options.provider !== undefined) query.push(["identity_provider", providerName(options.provider)]);
    const pending = { state, nonce, verifier, redirectUri, createdAtMs: this.env.clock() };
    await this.vault.set(redirectKey(this.config.userPoolClientId), JSON.stringify(pending));
    return `https://${oauth.domain}/oauth2/authorize?${form(query)}`;
  }

  /** Opens the hosted UI. Resolves the user once the app's URL scheme gets the redirect, or null
   * for an http(s) redirect, where the page that loads calls `handleRedirect`. */
  async signInWithRedirect(options: SignInWithRedirectOptions = {}): Promise<AuthUser | null> {
    this.replaceRedirectWait?.();
    let replaced = false;
    let handling = 0;
    let stop: () => void = () => undefined;
    let giveUp: () => void = () => undefined;
    const newer = new Promise<never>((_, reject) => {
      giveUp = () => reject(oauthFailed("a newer sign-in replaced this one"));
    });
    newer.catch(() => undefined);
    const replace = () => {
      replaced = true;
      stop();
      if (handling === 0) giveUp();
    };
    this.replaceRedirectWait = replace;
    const url = await this.authorizeUrl(options);
    if (replaced) return newer;
    const redirectUri = options.redirectUri ?? pickRedirect(this.oauth().redirectSignInUri, isWeb());
    const colon = redirectUri.indexOf(":");
    if (colon < 0) throw oauthFailed("the redirect URI has no scheme");
    const scheme = redirectUri.slice(0, colon);
    if (scheme === "http" || scheme === "https") {
      if (!(await this.env.browser.open(url))) throw oauthFailed("no browser could be opened");
      return null;
    }
    const arrived = new Promise<AuthUser>((resolve, reject) => {
      stop = this.env.browser.onRedirect((link) => {
        if (replaced || !link.startsWith(`${scheme}:`)) return;
        handling += 1;
        this.handleRedirect(link).then(resolve, (thrown) => {
          handling -= 1;
          if (toAmplifyError(thrown).code !== AUTH_CODES.oauthStateMismatch) reject(thrown);
          else if (replaced && handling === 0) giveUp();
        });
      });
    });
    arrived.catch(() => undefined);
    try {
      if (!(await this.env.browser.open(url))) throw oauthFailed("no browser could be opened");
      return await withTimeout(Promise.race([arrived, newer]), options.timeoutMs ?? REDIRECT_TIMEOUT_MS);
    } finally {
      stop();
    }
  }

  async handleRedirect(url: string): Promise<AuthUser> {
    await this.authStateReady();
    this.requireSignedOut();
    const epoch = this.epoch;
    const oauth = this.oauth();
    const key = redirectKey(this.config.userPoolClientId);
    const stored = await this.vault.get(key);
    const pending = stored === null ? null : (JSON.parse(stored) as Record<string, unknown>);
    if (pending === null) {
      throw new AmplifyError(AUTH_CODES.noPendingSignIn, "no sign-in is waiting for a redirect");
    }
    const redirectUri = requiredString(pending, "redirectUri");
    const params = redirectParams(url, redirectUri);
    if (params === null) throw oauthFailed("the link is not the redirect URI");
    if (params.get("state") !== requiredString(pending, "state")) {
      throw new AmplifyError(AUTH_CODES.oauthStateMismatch, "the redirect's state does not match this sign-in");
    }
    await this.vault.remove(key);
    const created = typeof pending.createdAtMs === "number" ? pending.createdAtMs : 0;
    if (this.env.clock() - created > PENDING_LIFETIME_MS) throw oauthFailed("the sign-in took too long; start again");
    const error = params.get("error");
    if (error !== undefined) {
      throw oauthFailed(`the provider answered ${error.replace(/[^A-Za-z0-9_]/g, "").slice(0, 60)}`);
    }
    const code = params.get("code");
    if (code === undefined) throw oauthFailed("the redirect carries no code");
    const request: HttpRequest = {
      method: "POST",
      url: `https://${oauth.domain}/oauth2/token`,
      headers: [["Content-Type", "application/x-www-form-urlencoded"]],
      body: form([
        ["grant_type", "authorization_code"],
        ["client_id", this.config.userPoolClientId],
        ["code", code],
        ["redirect_uri", redirectUri],
        ["code_verifier", requiredString(pending, "verifier")],
      ]),
    };
    const response = await sendWithRetry(this.env.retry, "throttled", () => this.env.transport.send(request));
    if (!response.ok) throw oauthFailed(`the token endpoint refused the code (HTTP ${response.status})`);
    const reply = jsonObject(response.text);
    if (reply === null) throw new AmplifyError(AUTH_CODES.invalidResponse, "the token reply is not a JSON object");
    const accessToken = requiredString(reply, "access_token");
    const idToken = requiredString(reply, "id_token");
    const refreshToken = requiredString(reply, "refresh_token");
    const expiresIn = reply.expires_in;
    if (typeof expiresIn !== "number" || !Number.isInteger(expiresIn) || expiresIn <= 0 || expiresIn > 86_400) {
      throw missing("expires_in");
    }
    this.checkIdToken(jwtClaims(idToken), requiredString(pending, "nonce"));
    const access = jwtClaims(accessToken) ?? {};
    const userId = requiredString(access, "sub");
    return this.startSession(epoch, {
      username: typeof access.username === "string" ? access.username : userId,
      userId,
      accessToken,
      idToken,
      refreshToken,
      expiresAtMs: expiry(this.env.clock(), expiresIn),
      identityId: null,
      oauth: true,
    });
  }

  private checkIdToken(claims: Record<string, unknown> | null, nonce: string): void {
    const { awsRegion, userPoolId, userPoolClientId } = this.config;
    const valid =
      claims !== null &&
      claims.nonce === nonce &&
      claims.aud === userPoolClientId &&
      claims.iss === `https://${userPoolProvider(awsRegion, userPoolId)}` &&
      claims.token_use === "id" &&
      typeof claims.exp === "number" &&
      claims.exp > this.env.clock() / 1000;
    if (!valid) throw oauthFailed("the ID token does not belong to this sign-in");
  }

  private oauth() {
    const oauth = this.config.oauth;
    if (oauth === null) {
      throw new AmplifyError(AUTH_CODES.notConfigured, "amplify_outputs has no auth.oauth section");
    }
    return oauth;
  }

  private randomToken(): string {
    const bytes = new Uint8Array(32);
    this.env.random.fill(bytes);
    return base64Encode(bytes, true);
  }

  async rememberDevice(): Promise<void> {
    const { device } = await this.currentDevice();
    await this.userCall("UpdateDeviceStatus", { DeviceKey: device.key, DeviceRememberedStatus: "remembered" });
  }

  async forgetDevice(): Promise<void> {
    const { key, device } = await this.currentDevice();
    await this.userCall("ForgetDevice", { DeviceKey: device.key });
    await this.vault.remove(key);
  }

  private async currentDevice(): Promise<{ key: string; device: Device }> {
    await this.authStateReady();
    const session = this.#session;
    if (session === null) throw noCurrentUser();
    const key = deviceKey(this.config.userPoolClientId, session.username);
    const text = await this.vault.get(key);
    const device = text === null ? null : decodeDevice(text);
    if (device === null) throw new AmplifyError(AUTH_CODES.resourceNotFound, "no device is tracked for this user");
    return { key, device };
  }

  async deleteUser(): Promise<void> {
    await this.authStateReady();
    const username = this.#session?.username;
    await this.userCall("DeleteUser", {});
    if (username !== undefined) {
      await this.vault.remove(deviceKey(this.config.userPoolClientId, username)).catch(() => undefined);
    }
    await this.signOutLocally(false);
  }

  protected publicCall(action: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.userPools(action, { ...body, ClientId: this.config.userPoolClientId });
  }

  protected async userCall(action: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.userPools(action, { ...body, AccessToken: await this.accessToken() });
  }

  private userPools(action: string, body: unknown): Promise<Record<string, unknown>> {
    return this.call(userPoolsRequest(this.config.awsRegion, action, body));
  }

  private async accessToken(): Promise<string> {
    await this.authStateReady();
    const session = this.#session;
    if (session === null) throw noCurrentUser();
    return this.due(session) ? (await this.refresh(false)).accessToken : session.accessToken;
  }

  /** Signs out on this device and abandons any call in flight, then revokes the refresh token; an error
   * means the device may still hold the record or a global sign-out failed. The guest identity id stays. */
  async signOut(options: { global?: boolean } = {}): Promise<void> {
    await this.authStateReady().catch(() => undefined);
    let failure: unknown = null;
    if (options.global === true) {
      try {
        const accessToken = await this.accessToken();
        await this.userPools("GlobalSignOut", { AccessToken: accessToken });
      } catch (thrown) {
        failure = thrown;
      }
    }
    await this.signOutLocally(true);
    if (failure !== null) throw failure;
  }

  private async signOutLocally(revoke: boolean): Promise<void> {
    this.epoch += 1;
    const session = this.#session;
    const hadSession = session !== null || this.marked;
    this.#session = null;
    this.marked = false;
    this.pending = null;
    this.loading = Promise.resolve();
    const abandoned = new AmplifyError(AUTH_CODES.noCurrentUser, "signed out while the call ran");
    this.refreshing?.abandon(abandoned);
    this.identifying?.abandon(abandoned);
    this.refreshing = null;
    this.identifying = null;
    this.#credentials = null;
    this.currentUser.set(null);
    const key = sessionKey(this.config.userPoolClientId);
    let token = session?.refreshToken;
    let failure: AmplifyError | null = null;
    await this.serial(async () => {
      try {
        await this.env.store.remove(key);
      } catch {
        // An empty record restores as no session, so it stands in for a refused removal.
        await this.env.store.set(key, "");
      }
      const secure = this.env.secure;
      if (secure === null) return;
      if (token === undefined && hadSession) {
        const record = await secure.get(key).catch(() => null);
        token = record === null ? undefined : decodeSession(record)?.refreshToken;
      }
      await secure.remove(key);
    }).catch(() => {
      failure = storeFailed("the device still holds the signed-out session");
    });
    if (hadSession) this.hub("signedOut", null);
    if (revoke && token !== undefined) await this.revoke(token);
    if (session?.oauth) {
      const url = logoutUrl(this.config);
      if (url !== null) await this.env.browser.open(url).catch(() => false);
    }
    if (failure !== null) throw failure;
  }

  private async revoke(token: string): Promise<void> {
    try {
      const body = { ClientId: this.config.userPoolClientId, Token: token };
      await withTimeout(this.userPools("RevokeToken", body), REVOKE_TIMEOUT_MS);
    } catch (thrown) {
      this.hub("tokenRevoke_failure", { code: toAmplifyError(thrown).code });
    }
  }

  /** Tokens (refreshed when due or forced) and, with an identity pool, AWS credentials. A failing
   * identity pool keeps the tokens and reports `credentialsError`. */
  async fetchAuthSession(forceRefresh = false): Promise<AuthSession> {
    await this.authStateReady();
    let session = this.#session;
    if (session !== null && (forceRefresh || this.due(session))) session = await this.refresh(forceRefresh);
    let identity: CachedCredentials | null = null;
    let credentialsError: AmplifyError | null = null;
    try {
      identity = await this.credentialsFor(session, forceRefresh);
    } catch (thrown) {
      if (session === null) throw thrown;
      credentialsError = toAmplifyError(thrown);
    }
    return {
      tokens: session && {
        accessToken: session.accessToken,
        idToken: session.idToken,
        expiresAtMs: session.expiresAtMs,
      },
      credentials: identity?.credentials ?? null,
      identityId: identity?.identityId ?? null,
      userSub: session?.userId ?? null,
      groups: session === null ? [] : groupsOf(session.idToken),
      credentialsError,
    };
  }

  async providerSession(forceRefresh = false): Promise<ProviderSession> {
    const session = await this.fetchAuthSession(forceRefresh);
    return {
      accessToken: session.tokens?.accessToken ?? null,
      idToken: session.tokens?.idToken ?? null,
      credentials: session.credentials,
      identityId: session.identityId,
      groups: session.groups,
      credentialsError: session.credentialsError,
    };
  }

  /** One refresh at a time: callers that arrive while it runs share its outcome. */
  private refresh(force: boolean): Promise<StoredSession> {
    if (this.refreshing === null) {
      const flight = startFlight(this.refreshOnce(force), () => {
        if (this.refreshing === flight) this.refreshing = null;
      });
      this.refreshing = flight;
    }
    return this.refreshing.promise;
  }

  private async refreshOnce(force: boolean): Promise<StoredSession> {
    const epoch = this.epoch;
    const current = this.#session;
    if (current === null) throw new AmplifyError(AUTH_CODES.noCurrentUser, "no user is signed in");
    // A refresh that ended just before this one began already did the work.
    if (!force && !this.due(current)) return current;
    let tokens: WireTokens;
    try {
      const body: Record<string, unknown> = {
        ClientId: this.config.userPoolClientId,
        RefreshToken: current.refreshToken,
      };
      if (current.deviceKey !== undefined) body.DeviceKey = current.deviceKey;
      const reply = await this.userPools("GetTokensFromRefreshToken", body);
      tokens = authenticationResult(reply);
    } catch (thrown) {
      const error = toAmplifyError(thrown);
      this.hub("tokenRefresh_failure", { code: error.code });
      if (isSessionLost(error.code) && this.epoch === epoch) {
        // Detached first, so the sign-out does not abandon this flight: its callers get this error.
        this.refreshing = null;
        // The refresh error is the answer; a store failure here would only mask it.
        await this.signOutLocally(false).catch(() => undefined);
      }
      throw error;
    }
    const expiresAtMs = expiry(this.env.clock(), tokens.expiresInSecs);
    const next = await this.updateSession(epoch, (session) => ({
      ...session,
      accessToken: tokens.accessToken,
      idToken: tokens.idToken,
      refreshToken: tokens.refreshToken ?? session.refreshToken,
      expiresAtMs,
    }));
    this.hub("tokenRefresh", null);
    return next;
  }

  private async credentialsFor(session: StoredSession | null, force: boolean): Promise<CachedCredentials | null> {
    const poolId = this.config.identityPoolId;
    if (poolId === null) return null;
    if (session === null && !this.config.unauthenticatedIdentitiesEnabled) return null;
    const userId = session?.userId ?? null;
    const cached = this.#credentials;
    if (!force && cached !== null && cached.userId === userId) {
      const expires = cached.credentials.expirationUnixMs;
      if (typeof expires === "number" && this.env.clock() < expires - REFRESH_MARGIN_MS) return cached;
    }
    // One GetId at a time: parallel first calls would each mint an identity.
    const inFlight = this.identifying;
    if (inFlight !== null && inFlight.userId === userId) return inFlight.promise;
    const flight = startFlight(this.fetchCredentials(poolId, session), () => {
      if (this.identifying?.promise === flight.promise) this.identifying = null;
    });
    this.identifying = { ...flight, userId };
    return flight.promise;
  }

  private async fetchCredentials(poolId: string, session: StoredSession | null): Promise<CachedCredentials> {
    const epoch = this.epoch;
    // Guests send no Logins key at all; an empty map is a different (failing) request.
    const provider = userPoolProvider(this.config.awsRegion, this.config.userPoolId);
    const withLogins = (body: Record<string, unknown>) => {
      if (session !== null) body.Logins = { [provider]: session.idToken };
      return body;
    };
    const colon = poolId.indexOf(":");
    const region = colon < 0 ? this.config.awsRegion : poolId.slice(0, colon);
    const signedIn = session !== null;
    let identityId =
      session !== null ? session.identityId : await this.env.store.get(guestIdentityKey(this.config.userPoolClientId));
    if (identityId === null) {
      const reply = await this.call(identityRequest(region, "GetId", withLogins({ IdentityPoolId: poolId })));
      identityId = requiredString(reply, "IdentityId");
      await this.rememberIdentity(epoch, signedIn, identityId);
    }
    let reply: Record<string, unknown>;
    try {
      reply = await this.call(
        identityRequest(region, "GetCredentialsForIdentity", withLogins({ IdentityId: identityId })),
      );
    } catch (thrown) {
      const error = toAmplifyError(thrown);
      if (error.code === AUTH_CODES.resourceNotFound) await this.rememberIdentity(epoch, signedIn, null);
      throw error;
    }
    const creds = reply.Credentials;
    if (creds === null || typeof creds !== "object") throw missing("Credentials");
    const raw = creds as Record<string, unknown>;
    // Without an expiry the cache could never tell the credentials went stale.
    const expiration = raw.Expiration;
    if (typeof expiration !== "number" || !Number.isFinite(expiration) || expiration <= 0) {
      throw missing("Credentials.Expiration");
    }
    const fresh: CachedCredentials = {
      userId: session?.userId ?? null,
      identityId: typeof reply.IdentityId === "string" ? reply.IdentityId : identityId,
      credentials: {
        accessKeyId: requiredString(raw, "AccessKeyId"),
        secretAccessKey: requiredString(raw, "SecretKey"),
        sessionToken: typeof raw.SessionToken === "string" && raw.SessionToken !== "" ? raw.SessionToken : null,
        expirationUnixMs: Math.trunc(expiration * 1000),
      },
    };
    if (this.epoch === epoch) this.#credentials = fresh;
    return fresh;
  }

  // Best effort: losing the id only costs a fresh identity on the next call.
  private async rememberIdentity(epoch: number, signedIn: boolean, identityId: string | null): Promise<void> {
    if (signedIn) {
      await this.updateSession(epoch, (session) => ({ ...session, identityId })).catch(() => undefined);
      return;
    }
    const key = guestIdentityKey(this.config.userPoolClientId);
    const write = identityId === null ? this.env.store.remove(key) : this.env.store.set(key, identityId);
    await write.catch(() => undefined);
  }

  private async call(request: HttpRequest): Promise<Record<string, unknown>> {
    const target = request.headers.find(([name]) => name === "X-Amz-Target")?.[1] ?? "";
    const retry: Retry = IDEMPOTENT_ACTIONS.some((action) => target.endsWith(action)) ? "idempotent" : "throttled";
    const response = await sendWithRetry(this.env.retry, retry, () => this.env.transport.send(request));
    let parsed: unknown;
    try {
      parsed = JSON.parse(response.text);
    } catch {
      parsed = undefined;
    }
    if (!response.ok) {
      const bodyType = (parsed as { __type?: unknown } | undefined)?.__type;
      const header = response.headers.find(([name]) => name.toLowerCase() === "x-amzn-errortype")?.[1] ?? null;
      throw wireError(response.status, typeof bodyType === "string" ? bodyType : header);
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      if (response.text.trim() === "") return {};
      throw new AmplifyError(AUTH_CODES.invalidResponse, "the reply is not a JSON object");
    }
    return parsed as Record<string, unknown>;
  }

  private due(session: StoredSession): boolean {
    return this.env.clock() >= session.expiresAtMs - TOKEN_REFRESH_MARGIN_MS;
  }

  private serial<T>(work: () => Promise<T>): Promise<T> {
    const run = this.writes.then(work, work);
    this.writes = run.catch(() => undefined);
    return run;
  }

  /** Stores a new session unless a sign-out ran since `epoch`. A refused write
   * fails the sign-in: a session only in memory would vanish on the next launch. */
  private beginSession(epoch: number, session: StoredSession): Promise<void> {
    return this.serial(async () => {
      const changed = () => new AmplifyError(AUTH_CODES.noCurrentUser, "signed out while the sign-in ran");
      if (this.epoch !== epoch) throw changed();
      const key = sessionKey(this.config.userPoolClientId);
      const discard = async () => {
        await this.env.store.remove(key).catch(() => undefined);
        await this.env.secure?.remove(key).catch(() => undefined);
      };
      try {
        await this.persist(key, session, true);
      } catch (thrown) {
        // An older record must not come back on the next launch in this user's place.
        await discard();
        throw thrown instanceof AmplifyError ? thrown : storeFailed("the device refused to store the session");
      }
      if (this.epoch !== epoch) {
        await discard();
        throw changed();
      }
      this.epoch += 1;
      this.#session = session;
    });
  }

  /** Rewrites the current session unless a sign-in or sign-out ran since `epoch`. */
  private updateSession(epoch: number, next: (session: StoredSession) => StoredSession): Promise<StoredSession> {
    return this.serial(async () => {
      const changed = () => new AmplifyError(AUTH_CODES.noCurrentUser, "the session changed while the call ran");
      if (this.epoch !== epoch || this.#session === null) throw changed();
      const updated = next(this.#session);
      // Memory moves on even if the device refuses the write: failing here would discard
      // tokens Cognito has already issued.
      await this.persist(sessionKey(this.config.userPoolClientId), updated, false).catch(() => undefined);
      if (this.epoch !== epoch) throw changed();
      this.#session = updated;
      return updated;
    });
  }

  private hub(event: string, payload: unknown): void {
    this.app.events.dispatch(HUB_CHANNEL, event, payload);
  }
}

/** Shared work that callers await together; `abandon` releases them all at once
 * (a sign-out), whatever the work itself is still waiting for. */
interface Flight<T> {
  promise: Promise<T>;
  abandon(error: AmplifyError): void;
}

function startFlight<T>(work: Promise<T>, done: () => void): Flight<T> {
  let abandon: (error: AmplifyError) => void = () => undefined;
  const abandoned = new Promise<never>((_, reject) => {
    abandon = reject;
  });
  return { promise: Promise.race([work, abandoned]).finally(done), abandon };
}

function userOf(session: StoredSession): AuthUser {
  return { username: session.username, userId: session.userId };
}

function expiry(nowMs: number, expiresInSecs: number): number {
  return nowMs + expiresInSecs * 1000;
}

function unsupported(challenge: string): AmplifyError {
  return new AmplifyError(
    AUTH_CODES.unsupportedChallenge,
    `Cognito asked for the ${challenge} challenge, which this client does not answer`,
  );
}

function noCurrentUser(): AmplifyError {
  return new AmplifyError(AUTH_CODES.noCurrentUser, "no user is signed in");
}

function oauthFailed(message: string): AmplifyError {
  return new AmplifyError(AUTH_CODES.oauthFailed, message);
}

function jsonObject(text: string): Record<string, unknown> | null {
  try {
    const value = JSON.parse(text);
    return value !== null && typeof value === "object" && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

function jsonStrings(params: Record<string, unknown>, name: string): string[] {
  const text = params[name];
  if (typeof text !== "string") return [];
  try {
    const value = JSON.parse(text);
    return Array.isArray(value) ? value.filter((item) => typeof item === "string") : [];
  } catch {
    return [];
  }
}

function mfaTypes(params: Record<string, unknown>, name: string): MfaType[] {
  const kinds = Object.keys(MFA_CHALLENGES) as MfaType[];
  return jsonStrings(params, name).flatMap((item) => kinds.filter((kind) => MFA_CHALLENGES[kind] === item));
}

function choose(options: MfaType[], answer: string): MfaType {
  const found = options.find((kind) => kind === answer.toUpperCase() || MFA_CHALLENGES[kind] === answer);
  if (found === undefined) {
    throw new AmplifyError(AUTH_CODES.invalidArgument, "answer with one of the offered MFA types");
  }
  return found;
}

function groupsOf(idToken: string): string[] {
  const groups = jwtClaims(idToken)?.["cognito:groups"];
  return Array.isArray(groups) ? groups.filter((item) => typeof item === "string") : [];
}
