use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nsh_amplify_core::{
    AmplifyApp, AmplifyError, AuthOutputs, AwsCredentials, HttpRequest, HttpResponse, now_unix_ms,
    with_timeout,
};
use nsh_core::element::create_root;
use nsh_core::prelude::{Owner, Signal, signal};
use serde_json::{Value as JsonValue, json};

use crate::error::{
    ALREADY_SIGNED_IN, INVALID_ARGUMENT, INVALID_RESPONSE, NO_CURRENT_USER, NOT_CONFIGURED,
    RESOURCE_NOT_FOUND, UNSUPPORTED_CHALLENGE, is_session_lost, wire_error,
};
use crate::flight::{Flight, Turn};
use crate::random::{RandomSource, SystemRandom};
use crate::srp::SrpClient;
use crate::store::{KeyValueStore, StoredSession, guest_identity_key, session_key, store_failed};
use crate::wire::{
    authentication_result, identity_request, jwt_claims, missing, required_string,
    user_pool_provider, user_pools_request,
};

pub const HUB_CHANNEL: &str = "auth";
pub const REFRESH_MARGIN_MS: i64 = 5 * 60 * 1000;
/// How long one Cognito call through [`FetchTransport`] may take before `core/timeout`.
pub const REQUEST_TIMEOUT_MS: u64 = 30_000;

pub type TransportFuture = Pin<Box<dyn Future<Output = Result<HttpResponse, AmplifyError>>>>;

/// Every future it returns must resolve: Auth shares one refresh between callers.
pub trait Transport: Send + Sync {
    fn send(&self, request: HttpRequest) -> TransportFuture;
}

/// The engine's `fetch`, bounded by [`REQUEST_TIMEOUT_MS`].
pub struct FetchTransport;

impl Transport for FetchTransport {
    fn send(&self, request: HttpRequest) -> TransportFuture {
        Box::pin(with_timeout(
            nsh_amplify_core::send(request),
            REQUEST_TIMEOUT_MS,
        ))
    }
}

/// What Auth reads from the outside world; tests swap each for a deterministic one.
pub struct AuthEnv {
    pub transport: Arc<dyn Transport>,
    pub random: Arc<dyn RandomSource>,
    pub clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Default for AuthEnv {
    fn default() -> Self {
        Self {
            transport: Arc::new(FetchTransport),
            random: Arc::new(SystemRandom),
            clock: Arc::new(now_unix_ms),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthUser {
    pub username: String,
    pub user_id: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuthTokens {
    pub access_token: String,
    pub id_token: String,
    pub expires_at_ms: i64,
}

impl std::fmt::Debug for AuthTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthTokens")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSession {
    pub tokens: Option<AuthTokens>,
    pub credentials: Option<AwsCredentials>,
    pub identity_id: Option<String>,
    pub user_sub: Option<String>,
}

#[derive(Clone)]
struct CachedCredentials {
    user_id: Option<String>,
    identity_id: String,
    credentials: AwsCredentials,
}

struct SignInGuard<'a>(&'a AtomicBool);

impl<'a> SignInGuard<'a> {
    fn acquire(flag: &'a AtomicBool) -> Result<Self, AmplifyError> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self(flag))
            .map_err(|_| AmplifyError::new(ALREADY_SIGNED_IN, "a sign-in is already in flight"))
    }
}

impl Drop for SignInGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The session and its epoch, which every sign-in and sign-out advances: a call
/// that began in an older epoch must not write its result.
struct SessionState {
    session: Option<StoredSession>,
    epoch: u64,
}

type CredentialsOutcome = (Option<String>, Result<CachedCredentials, AmplifyError>);

pub struct Auth {
    app: AmplifyApp,
    config: AuthOutputs,
    store: Arc<dyn KeyValueStore>,
    env: AuthEnv,
    user: Signal<Option<AuthUser>>,
    _owner: Owner,
    state: Mutex<SessionState>,
    credentials: Mutex<Option<CachedCredentials>>,
    signing_in: AtomicBool,
    refreshing: Flight<Result<StoredSession, AmplifyError>>,
    identifying: Flight<CredentialsOutcome>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("user_pool_id", &self.config.user_pool_id)
            .field("signed_in", &self.current_user().is_some())
            .finish_non_exhaustive()
    }
}

impl Auth {
    pub fn new(app: AmplifyApp, store: Arc<dyn KeyValueStore>) -> Result<Self, AmplifyError> {
        Self::with_env(app, store, AuthEnv::default())
    }

    pub fn with_env(
        app: AmplifyApp,
        store: Arc<dyn KeyValueStore>,
        env: AuthEnv,
    ) -> Result<Self, AmplifyError> {
        let config = app.outputs().auth.clone().ok_or_else(|| {
            AmplifyError::new(NOT_CONFIGURED, "amplify_outputs has no auth section")
        })?;
        let restored = store
            .get(&session_key(&config.user_pool_client_id))
            .as_deref()
            .and_then(StoredSession::decode);
        let first_user = restored.as_ref().map(user_of);
        let (_owner, user) = create_root(|| signal(first_user));
        Ok(Self {
            app,
            config,
            store,
            env,
            user,
            _owner,
            state: Mutex::new(SessionState {
                session: restored,
                epoch: 0,
            }),
            credentials: Mutex::new(None),
            signing_in: AtomicBool::new(false),
            refreshing: Flight::new(),
            identifying: Flight::new(),
        })
    }

    /// The signed-in user as a signal: bindings that read it re-run on sign-in and sign-out.
    pub fn user(&self) -> Signal<Option<AuthUser>> {
        self.user
    }

    pub fn current_user(&self) -> Option<AuthUser> {
        self.user.get()
    }

    /// One sign-in at a time; a sign-out while it runs discards its result.
    pub async fn sign_in(&self, username: &str, password: &str) -> Result<AuthUser, AmplifyError> {
        require_text(username, "username")?;
        require_text(password, "password")?;
        let already =
            || AmplifyError::new(ALREADY_SIGNED_IN, "a user is signed in; sign out first");
        if self.snapshot().is_some() {
            return Err(already());
        }
        let _guard = SignInGuard::acquire(&self.signing_in)?;
        let epoch = {
            let state = self.state.lock().expect("session lock");
            if state.session.is_some() {
                return Err(already());
            }
            state.epoch
        };
        let srp = SrpClient::new(&self.config.user_pool_id, self.env.random.as_ref())?;
        let client_id = &self.config.user_pool_client_id;
        // Amplify v6 sends no CHALLENGE_NAME in AuthParameters; Cognito infers SRP_A.
        let reply = self
            .call(user_pools_request(
                &self.config.aws_region,
                "InitiateAuth",
                &json!({
                    "AuthFlow": "USER_SRP_AUTH",
                    "ClientId": client_id,
                    "AuthParameters": { "USERNAME": username, "SRP_A": srp.srp_a() },
                }),
            ))
            .await?;
        match reply.get("ChallengeName").and_then(JsonValue::as_str) {
            Some("PASSWORD_VERIFIER") => {}
            Some(other) => return Err(unsupported(other)),
            None => return Err(missing("ChallengeName")),
        }
        let params = reply
            .get("ChallengeParameters")
            .ok_or_else(|| missing("ChallengeParameters"))?;
        let user_id_for_srp = required_string(params, "USER_ID_FOR_SRP")?;
        let claim = srp.password_claim(
            user_id_for_srp,
            password,
            required_string(params, "SALT")?,
            required_string(params, "SRP_B")?,
            required_string(params, "SECRET_BLOCK")?,
            (self.env.clock)(),
        )?;
        let mut body = json!({
            "ChallengeName": "PASSWORD_VERIFIER",
            "ClientId": client_id,
            "ChallengeResponses": {
                "USERNAME": user_id_for_srp,
                "PASSWORD_CLAIM_SECRET_BLOCK": claim.secret_block,
                "TIMESTAMP": claim.timestamp,
                "PASSWORD_CLAIM_SIGNATURE": claim.signature,
            },
        });
        if let Some(session) = reply.get("Session").filter(|s| s.is_string()) {
            body["Session"] = session.clone();
        }
        let reply = self
            .call(user_pools_request(
                &self.config.aws_region,
                "RespondToAuthChallenge",
                &body,
            ))
            .await?;
        if let Some(name) = reply.get("ChallengeName").and_then(JsonValue::as_str) {
            return Err(unsupported(name));
        }
        let tokens = authentication_result(&reply)?;
        let refresh_token = tokens
            .refresh_token
            .ok_or_else(|| missing("RefreshToken"))?;
        let claims = jwt_claims(&tokens.access_token).unwrap_or(JsonValue::Null);
        let user_id = claims
            .get("sub")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| missing("sub claim in the access token"))?;
        let username = claims
            .get("username")
            .and_then(JsonValue::as_str)
            .unwrap_or(user_id_for_srp);
        let session = StoredSession {
            username: username.to_owned(),
            user_id: user_id.to_owned(),
            access_token: tokens.access_token,
            id_token: tokens.id_token,
            refresh_token,
            expires_at_ms: expiry((self.env.clock)(), tokens.expires_in_secs),
            identity_id: None,
        };
        let user = user_of(&session);
        self.begin_session(epoch, session)?;
        *self.credentials.lock().expect("credentials lock") = None;
        self.user.set(Some(user.clone()));
        self.hub(
            "signedIn",
            json!({ "username": user.username, "userId": user.user_id }),
        );
        Ok(user)
    }

    /// Forgets the session on this device and abandons any sign-in or refresh in flight.
    /// The process is signed out even on an error, which says the device may still
    /// hold the record. The guest identity id stays for the next guest.
    pub fn sign_out(&self) -> Result<(), AmplifyError> {
        let (had_session, stored) = {
            let mut state = self.state.lock().expect("session lock");
            state.epoch += 1;
            let had_session = state.session.take().is_some();
            let key = session_key(&self.config.user_pool_client_id);
            // An empty record restores as no session, so it stands in for a refused removal.
            let stored = self
                .store
                .remove(&key)
                .or_else(|_| self.store.set(&key, String::new()));
            (had_session, stored)
        };
        self.refreshing.reset();
        self.identifying.reset();
        *self.credentials.lock().expect("credentials lock") = None;
        self.user.set(None);
        if had_session {
            self.hub("signedOut", JsonValue::Null);
        }
        stored.map_err(|_| store_failed("the device still holds the signed-out session"))
    }

    /// Tokens (refreshed when due or forced) and, with an identity pool, AWS credentials.
    pub async fn fetch_auth_session(
        &self,
        force_refresh: bool,
    ) -> Result<AuthSession, AmplifyError> {
        let mut session = self.snapshot();
        if let Some(current) = &session
            && (force_refresh || self.due(current))
        {
            session = Some(self.refresh(force_refresh).await?);
        }
        let identity = self
            .credentials_for(session.as_ref(), force_refresh)
            .await?;
        Ok(AuthSession {
            tokens: session.as_ref().map(|s| AuthTokens {
                access_token: s.access_token.clone(),
                id_token: s.id_token.clone(),
                expires_at_ms: s.expires_at_ms,
            }),
            user_sub: session.as_ref().map(|s| s.user_id.clone()),
            identity_id: identity.as_ref().map(|c| c.identity_id.clone()),
            credentials: identity.map(|c| c.credentials),
        })
    }

    /// One refresh at a time: callers that arrive while it runs share its outcome.
    async fn refresh(&self, force: bool) -> Result<StoredSession, AmplifyError> {
        loop {
            match self.refreshing.join() {
                Turn::Lead(leader) => {
                    let epoch = self.snapshot_and_epoch().1;
                    let outcome = self.refresh_once(force).await;
                    leader.land(outcome.clone());
                    // After landing, so the sign-out does not abandon this flight: its
                    // followers get the refresh error too.
                    if let Err(error) = &outcome
                        && is_session_lost(&error.code)
                        && self.snapshot_and_epoch().1 == epoch
                    {
                        // The refresh error is the answer; a store failure would only mask it.
                        let _ = self.sign_out();
                    }
                    return outcome;
                }
                Turn::Follow(round) => {
                    if let Some(outcome) = self.refreshing.wait(round).await {
                        return outcome;
                    }
                }
            }
        }
    }

    async fn refresh_once(&self, force: bool) -> Result<StoredSession, AmplifyError> {
        let (current, epoch) = self.snapshot_and_epoch();
        let current = current.ok_or_else(no_current_user)?;
        // A refresh that ended just before this one began already did the work.
        if !force && !self.due(&current) {
            return Ok(current);
        }
        let reply = self
            .call(user_pools_request(
                &self.config.aws_region,
                "InitiateAuth",
                &json!({
                    "AuthFlow": "REFRESH_TOKEN_AUTH",
                    "ClientId": self.config.user_pool_client_id,
                    "AuthParameters": { "REFRESH_TOKEN": current.refresh_token },
                }),
            ))
            .await
            .and_then(
                |reply| match reply.get("ChallengeName").and_then(JsonValue::as_str) {
                    Some(name) => Err(unsupported(name)),
                    None => authentication_result(&reply),
                },
            );
        let tokens = match reply {
            Ok(tokens) => tokens,
            Err(error) => {
                self.hub("tokenRefresh_failure", json!({ "code": error.code }));
                return Err(error);
            }
        };
        let expires_at_ms = expiry((self.env.clock)(), tokens.expires_in_secs);
        let next = self.update_session(epoch, |session| StoredSession {
            access_token: tokens.access_token,
            id_token: tokens.id_token,
            refresh_token: tokens
                .refresh_token
                .unwrap_or_else(|| session.refresh_token.clone()),
            expires_at_ms,
            ..session.clone()
        })?;
        self.hub("tokenRefresh", JsonValue::Null);
        Ok(next)
    }

    async fn credentials_for(
        &self,
        session: Option<&StoredSession>,
        force: bool,
    ) -> Result<Option<CachedCredentials>, AmplifyError> {
        let Some(pool_id) = self.config.identity_pool_id.as_deref() else {
            return Ok(None);
        };
        if session.is_none() && !self.config.unauthenticated_identities_enabled {
            return Ok(None);
        }
        let user_id = session.map(|s| s.user_id.clone());
        if !force {
            let now = (self.env.clock)();
            let cached = self.credentials.lock().expect("credentials lock").clone();
            if let Some(cached) = cached.filter(|c| {
                c.user_id == user_id
                    && c.credentials
                        .expiration_unix_ms
                        .is_some_and(|expires| now < expires - REFRESH_MARGIN_MS)
            }) {
                return Ok(Some(cached));
            }
        }
        // One GetId at a time: parallel first calls would each mint an identity.
        loop {
            match self.identifying.join() {
                Turn::Lead(leader) => {
                    let outcome = self.fetch_credentials(pool_id, session).await;
                    leader.land((user_id, outcome.clone()));
                    return outcome.map(Some);
                }
                Turn::Follow(round) => match self.identifying.wait(round).await {
                    Some((owner, outcome)) if owner == user_id => return outcome.map(Some),
                    _ => {}
                },
            }
        }
    }

    async fn fetch_credentials(
        &self,
        pool_id: &str,
        session: Option<&StoredSession>,
    ) -> Result<CachedCredentials, AmplifyError> {
        let epoch = self.snapshot_and_epoch().1;
        // Guests send no Logins key at all; an empty map is a different (failing) request.
        let logins = session.map(|s| {
            let provider = user_pool_provider(&self.config.aws_region, &self.config.user_pool_id);
            json!({ provider: s.id_token })
        });
        let with_logins = |mut body: JsonValue| {
            if let Some(logins) = &logins {
                body["Logins"] = logins.clone();
            }
            body
        };
        let region = pool_id
            .split_once(':')
            .map_or(self.config.aws_region.as_str(), |(r, _)| r);
        let known = match session {
            Some(s) => s.identity_id.clone(),
            None => self
                .store
                .get(&guest_identity_key(&self.config.user_pool_client_id)),
        };
        let identity_id = match known {
            Some(id) => id,
            None => {
                let body = with_logins(json!({ "IdentityPoolId": pool_id }));
                let reply = self.call(identity_request(region, "GetId", &body)).await?;
                let id = required_string(&reply, "IdentityId")?.to_owned();
                self.remember_identity(epoch, session.is_some(), Some(&id));
                id
            }
        };
        let body = with_logins(json!({ "IdentityId": identity_id }));
        let reply = match self
            .call(identity_request(region, "GetCredentialsForIdentity", &body))
            .await
        {
            Ok(reply) => reply,
            Err(error) => {
                if error.code == RESOURCE_NOT_FOUND {
                    self.remember_identity(epoch, session.is_some(), None);
                }
                return Err(error);
            }
        };
        let creds = reply
            .get("Credentials")
            .ok_or_else(|| missing("Credentials"))?;
        // Without an expiry the cache could never tell the credentials went stale.
        let expires_ms = creds
            .get("Expiration")
            .and_then(JsonValue::as_f64)
            .filter(|secs| secs.is_finite() && *secs > 0.0)
            .map(|secs| (secs * 1000.0) as i64)
            .ok_or_else(|| missing("Credentials.Expiration"))?;
        let cached = CachedCredentials {
            identity_id: reply
                .get("IdentityId")
                .and_then(JsonValue::as_str)
                .map_or(identity_id, str::to_owned),
            credentials: AwsCredentials {
                access_key_id: required_string(creds, "AccessKeyId")?.to_owned(),
                secret_access_key: required_string(creds, "SecretKey")?.to_owned(),
                session_token: creds
                    .get("SessionToken")
                    .and_then(JsonValue::as_str)
                    .filter(|token| !token.is_empty())
                    .map(str::to_owned),
                expiration_unix_ms: Some(expires_ms),
            },
            user_id: session.map(|s| s.user_id.clone()),
        };
        if self.snapshot_and_epoch().1 == epoch {
            *self.credentials.lock().expect("credentials lock") = Some(cached.clone());
        }
        Ok(cached)
    }

    // Best effort: losing the id only costs a fresh identity on the next call.
    fn remember_identity(&self, epoch: u64, signed_in: bool, identity_id: Option<&str>) {
        if signed_in {
            let identity_id = identity_id.map(str::to_owned);
            let _ = self.update_session(epoch, |session| StoredSession {
                identity_id,
                ..session.clone()
            });
            return;
        }
        let key = guest_identity_key(&self.config.user_pool_client_id);
        let _ = match identity_id {
            Some(id) => self.store.set(&key, id.to_owned()),
            None => self.store.remove(&key),
        };
    }

    async fn call(&self, request: HttpRequest) -> Result<JsonValue, AmplifyError> {
        let response = self.env.transport.send(request).await?;
        let text = response.text();
        if !response.ok() {
            let body_type = serde_json::from_str::<JsonValue>(&text)
                .ok()
                .and_then(|reply| {
                    reply
                        .get("__type")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned)
                });
            let wire = body_type.or_else(|| response.header("x-amzn-errortype").map(str::to_owned));
            return Err(wire_error(response.status(), wire.as_deref()));
        }
        serde_json::from_str::<JsonValue>(&text)
            .ok()
            .filter(JsonValue::is_object)
            .ok_or_else(|| AmplifyError::new(INVALID_RESPONSE, "the reply is not a JSON object"))
    }

    fn snapshot(&self) -> Option<StoredSession> {
        self.snapshot_and_epoch().0
    }

    fn snapshot_and_epoch(&self) -> (Option<StoredSession>, u64) {
        let state = self.state.lock().expect("session lock");
        (state.session.clone(), state.epoch)
    }

    fn due(&self, session: &StoredSession) -> bool {
        (self.env.clock)() >= session.expires_at_ms - REFRESH_MARGIN_MS
    }

    /// Stores a new session unless a sign-out ran since `epoch`. A refused write
    /// fails the sign-in: a session only in memory would vanish on the next launch.
    fn begin_session(&self, epoch: u64, session: StoredSession) -> Result<(), AmplifyError> {
        let mut state = self.state.lock().expect("session lock");
        if state.epoch != epoch {
            return Err(AmplifyError::new(
                NO_CURRENT_USER,
                "signed out while the sign-in ran",
            ));
        }
        let key = session_key(&self.config.user_pool_client_id);
        if let Err(error) = self.store.set(&key, session.encode()) {
            // An older record must not come back on the next launch in this user's place.
            let _ = self.store.remove(&key);
            return Err(error);
        }
        state.epoch += 1;
        state.session = Some(session);
        Ok(())
    }

    /// Rewrites the current session unless a sign-in or sign-out ran since `epoch`.
    fn update_session(
        &self,
        epoch: u64,
        next: impl FnOnce(&StoredSession) -> StoredSession,
    ) -> Result<StoredSession, AmplifyError> {
        let mut state = self.state.lock().expect("session lock");
        let current = state
            .session
            .as_ref()
            .filter(|_| state.epoch == epoch)
            .ok_or_else(|| {
                AmplifyError::new(NO_CURRENT_USER, "the session changed while the call ran")
            })?;
        let next = next(current);
        // Memory moves on even if the device refuses the write: the stored record
        // still holds a working refresh token, and failing would discard fresh tokens.
        let _ = self.store.set(
            &session_key(&self.config.user_pool_client_id),
            next.encode(),
        );
        state.session = Some(next.clone());
        Ok(next)
    }

    fn hub(&self, event: &str, payload: JsonValue) {
        self.app.events().dispatch(HUB_CHANNEL, event, payload);
    }
}

fn user_of(session: &StoredSession) -> AuthUser {
    AuthUser {
        username: session.username.clone(),
        user_id: session.user_id.clone(),
    }
}

fn expiry(now_ms: i64, expires_in_secs: i64) -> i64 {
    now_ms.saturating_add(expires_in_secs * 1000)
}

fn no_current_user() -> AmplifyError {
    AmplifyError::new(NO_CURRENT_USER, "no user is signed in")
}

fn unsupported(challenge: &str) -> AmplifyError {
    AmplifyError::new(
        UNSUPPORTED_CHALLENGE,
        format!("Cognito asked for the {challenge} challenge, which this client does not answer"),
    )
}

fn require_text(value: &str, what: &str) -> Result<(), AmplifyError> {
    if value.trim().is_empty() {
        Err(AmplifyError::new(
            INVALID_ARGUMENT,
            format!("{what} is empty"),
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
