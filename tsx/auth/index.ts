import { signal } from "nsh";

import type { AmplifyApp } from "../core/app";
import type { AuthOutputs } from "../core/config";
import { AmplifyError, toAmplifyError } from "../core/error";
import type { AwsCredentials } from "../core/sigv4";
import { type HttpRequest, type HttpResponse, nowUnixMs, send, withTimeout } from "../core/transport";
import { AUTH_CODES, isSessionLost, wireError } from "./error";
import { type RandomSource, SystemRandom } from "./random";
import { SrpClient } from "./srp";
import {
  decodeSession,
  encodeSession,
  guestIdentityKey,
  type KeyValueStore,
  sessionKey,
  StorageStore,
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

export { AUTH_CODES, isSessionLost, wireError } from "./error";
export { type RandomSource, SystemRandom } from "./random";
export { cognitoTimestamp, padHex, type PasswordClaim, poolName, SrpClient } from "./srp";
export { guestIdentityKey, type KeyValueStore, MemoryStore, sessionKey, StorageStore } from "./store";
export { awsDomain, userPoolProvider } from "./wire";

export const HUB_CHANNEL = "auth";
export const REFRESH_MARGIN_MS = 5 * 60 * 1000;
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
  transport: Transport;
  random: RandomSource;
  clock: () => number;
}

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
}

interface CachedCredentials {
  userId: string | null;
  identityId: string;
  credentials: AwsCredentials;
}

export class Auth {
  /** The signed-in user: bindings that read it re-run on sign-in and sign-out. */
  readonly currentUser = signal<AuthUser | null>(null);

  private readonly app: AmplifyApp;
  private readonly config: AuthOutputs;
  private readonly env: AuthEnv;
  private session: StoredSession | null = null;
  /** Every sign-in and sign-out advances it: a call begun in an older epoch must not write its result. */
  private epoch = 0;
  private credentials: CachedCredentials | null = null;
  private signingIn = false;
  private refreshing: Flight<StoredSession> | null = null;
  private identifying: (Flight<CachedCredentials> & { userId: string | null }) | null = null;
  /** Session-record writes run one after another, so the device ends in the order memory did. */
  private writes: Promise<unknown> = Promise.resolve();
  private readonly ready: Promise<void>;

  constructor(app: AmplifyApp, env: Partial<AuthEnv> = {}) {
    if (app.outputs.auth === null) {
      throw new AmplifyError(AUTH_CODES.notConfigured, "amplify_outputs has no auth section");
    }
    this.app = app;
    this.config = app.outputs.auth;
    this.env = {
      store: env.store ?? new StorageStore(),
      transport: env.transport ?? new FetchTransport(),
      random: env.random ?? new SystemRandom(),
      clock: env.clock ?? nowUnixMs,
    };
    this.ready = this.restore();
  }

  /** Resolves once the stored session, if any, is back. */
  authStateReady(): Promise<void> {
    return this.ready;
  }

  private async restore(): Promise<void> {
    const text = await this.env.store.get(sessionKey(this.config.userPoolClientId));
    this.session = text === null ? null : decodeSession(text);
    this.currentUser.set(this.session && userOf(this.session));
  }

  /** One sign-in at a time; a sign-out while it runs discards its result. */
  async signIn(username: string, password: string): Promise<AuthUser> {
    requireText(username, "username");
    requireText(password, "password");
    await this.ready;
    if (this.session !== null) {
      throw new AmplifyError(AUTH_CODES.alreadySignedIn, "a user is signed in; sign out first");
    }
    if (this.signingIn) throw new AmplifyError(AUTH_CODES.alreadySignedIn, "a sign-in is already in flight");
    this.signingIn = true;
    try {
      return await this.signInOnce(this.epoch, username, password);
    } finally {
      this.signingIn = false;
    }
  }

  private async signInOnce(epoch: number, username: string, password: string): Promise<AuthUser> {
    const srp = SrpClient.create(this.config.userPoolId, this.env.random);
    const clientId = this.config.userPoolClientId;
    // Amplify v6 sends no CHALLENGE_NAME in AuthParameters; Cognito infers SRP_A.
    const reply = await this.call(
      userPoolsRequest(this.config.awsRegion, "InitiateAuth", {
        AuthFlow: "USER_SRP_AUTH",
        ClientId: clientId,
        AuthParameters: { USERNAME: username, SRP_A: srp.srpA() },
      }),
    );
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
    const body: Record<string, unknown> = {
      ChallengeName: "PASSWORD_VERIFIER",
      ClientId: clientId,
      ChallengeResponses: {
        USERNAME: userIdForSrp,
        PASSWORD_CLAIM_SECRET_BLOCK: claim.secretBlock,
        TIMESTAMP: claim.timestamp,
        PASSWORD_CLAIM_SIGNATURE: claim.signature,
      },
    };
    if (typeof reply.Session === "string") body.Session = reply.Session;
    const answer = await this.call(userPoolsRequest(this.config.awsRegion, "RespondToAuthChallenge", body));
    if (typeof answer.ChallengeName === "string") throw unsupported(answer.ChallengeName);
    const tokens = authenticationResult(answer);
    if (tokens.refreshToken === null) throw missing("RefreshToken");
    const claims = jwtClaims(tokens.accessToken) ?? {};
    if (typeof claims.sub !== "string") throw missing("sub claim in the access token");
    const session: StoredSession = {
      username: typeof claims.username === "string" ? claims.username : userIdForSrp,
      userId: claims.sub,
      accessToken: tokens.accessToken,
      idToken: tokens.idToken,
      refreshToken: tokens.refreshToken,
      expiresAtMs: expiry(this.env.clock(), tokens.expiresInSecs),
      identityId: null,
    };
    const user = userOf(session);
    await this.beginSession(epoch, session);
    this.credentials = null;
    this.currentUser.set(user);
    this.hub("signedIn", { username: user.username, userId: user.userId });
    return user;
  }

  /** Forgets the session on this device and abandons any sign-in or refresh in flight.
   * The app is signed out even when this throws, which says the device may still
   * hold the record. The guest identity id stays for the next guest. */
  async signOut(): Promise<void> {
    await this.ready;
    this.epoch += 1;
    const hadSession = this.session !== null;
    this.session = null;
    const abandoned = new AmplifyError(AUTH_CODES.noCurrentUser, "signed out while the call ran");
    this.refreshing?.abandon(abandoned);
    this.identifying?.abandon(abandoned);
    this.refreshing = null;
    this.identifying = null;
    this.credentials = null;
    this.currentUser.set(null);
    const key = sessionKey(this.config.userPoolClientId);
    let failure: AmplifyError | null = null;
    await this.serial(async () => {
      try {
        await this.env.store.remove(key);
      } catch {
        // An empty record restores as no session, so it stands in for a refused removal.
        await this.env.store.set(key, "");
      }
    }).catch(() => {
      failure = storeFailed("the device still holds the signed-out session");
    });
    if (hadSession) this.hub("signedOut", null);
    if (failure !== null) throw failure;
  }

  /** Tokens (refreshed when due or forced) and, with an identity pool, AWS credentials. */
  async fetchAuthSession(forceRefresh = false): Promise<AuthSession> {
    await this.ready;
    let session = this.session;
    if (session !== null && (forceRefresh || this.due(session))) session = await this.refresh(forceRefresh);
    const identity = await this.credentialsFor(session, forceRefresh);
    return {
      tokens: session && {
        accessToken: session.accessToken,
        idToken: session.idToken,
        expiresAtMs: session.expiresAtMs,
      },
      credentials: identity?.credentials ?? null,
      identityId: identity?.identityId ?? null,
      userSub: session?.userId ?? null,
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
    const current = this.session;
    if (current === null) throw new AmplifyError(AUTH_CODES.noCurrentUser, "no user is signed in");
    // A refresh that ended just before this one began already did the work.
    if (!force && !this.due(current)) return current;
    let tokens: WireTokens;
    try {
      const reply = await this.call(
        userPoolsRequest(this.config.awsRegion, "InitiateAuth", {
          AuthFlow: "REFRESH_TOKEN_AUTH",
          ClientId: this.config.userPoolClientId,
          AuthParameters: { REFRESH_TOKEN: current.refreshToken },
        }),
      );
      if (typeof reply.ChallengeName === "string") throw unsupported(reply.ChallengeName);
      tokens = authenticationResult(reply);
    } catch (thrown) {
      const error = toAmplifyError(thrown);
      this.hub("tokenRefresh_failure", { code: error.code });
      if (isSessionLost(error.code) && this.epoch === epoch) {
        // Detached first, so the sign-out does not abandon this flight: its callers get this error.
        this.refreshing = null;
        // The refresh error is the answer; a store failure here would only mask it.
        await this.signOut().catch(() => undefined);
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
    const cached = this.credentials;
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
    if (this.epoch === epoch) this.credentials = fresh;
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
    const response = await this.env.transport.send(request);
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
      throw new AmplifyError(AUTH_CODES.invalidResponse, "the reply is not a JSON object");
    }
    return parsed as Record<string, unknown>;
  }

  private due(session: StoredSession): boolean {
    return this.env.clock() >= session.expiresAtMs - REFRESH_MARGIN_MS;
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
      try {
        await this.env.store.set(key, encodeSession(session));
      } catch (thrown) {
        // An older record must not come back on the next launch in this user's place.
        await this.env.store.remove(key).catch(() => undefined);
        throw thrown instanceof AmplifyError ? thrown : storeFailed("the device refused to store the session");
      }
      // A sign-out during the write queued its removal behind this one.
      if (this.epoch !== epoch) throw changed();
      this.epoch += 1;
      this.session = session;
    });
  }

  /** Rewrites the current session unless a sign-in or sign-out ran since `epoch`. */
  private updateSession(epoch: number, next: (session: StoredSession) => StoredSession): Promise<StoredSession> {
    return this.serial(async () => {
      const changed = () => new AmplifyError(AUTH_CODES.noCurrentUser, "the session changed while the call ran");
      if (this.epoch !== epoch || this.session === null) throw changed();
      const updated = next(this.session);
      // Memory moves on even if the device refuses the write: the stored record
      // still holds a working refresh token, and failing would discard fresh tokens.
      await this.env.store.set(sessionKey(this.config.userPoolClientId), encodeSession(updated)).catch(() => undefined);
      if (this.epoch !== epoch) throw changed();
      this.session = updated;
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

function requireText(value: string, what: string): void {
  if (value.trim() === "") throw new AmplifyError(AUTH_CODES.invalidArgument, `${what} is empty`);
}
