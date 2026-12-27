use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nsh_amplify_core::{
    AmplifyApp, AmplifyError, AuthOutputs, AwsCredentials, HttpRequest, HttpResponse, LocalFuture,
    ProviderSession, Retry, RetryPolicy, SessionProvider, now_unix_ms, send_with_retry,
    with_timeout,
};
use nsh_core::element::create_root;
use nsh_core::prelude::{Owner, Signal, signal};
use serde_json::{Value as JsonValue, json};

mod account;
mod challenge;
mod redirect;

pub use account::{CodeDelivery, MfaPreference, SignUpResult};
use challenge::PendingSignIn;
pub use challenge::{ConfirmSignInOptions, MfaType, SignInChallenge};
pub use redirect::{Browser, NshBrowser, REDIRECT_TIMEOUT_MS, SignInWithRedirectOptions};

use crate::error::{
    ALREADY_SIGNED_IN, INVALID_ARGUMENT, INVALID_RESPONSE, NO_CURRENT_USER, NOT_CONFIGURED,
    RESOURCE_NOT_FOUND, UNSUPPORTED_CHALLENGE, is_session_lost, wire_error,
};
use crate::flight::{Flight, Turn};
use crate::random::{RandomSource, SystemRandom};
use crate::store::{
    AsyncKeyValueStore, KeyValueStore, StoredSession, guest_identity_key, read_marker, session_key,
    signed_in_marker, store_failed,
};
use crate::wire::{
    authentication_result, identity_request, jwt_claims, missing, required_string,
    user_pool_provider, user_pools_request,
};

pub const HUB_CHANNEL: &str = "auth";
/// How close to expiry AWS credentials are fetched again.
pub const REFRESH_MARGIN_MS: i64 = 5 * 60 * 1000;
/// How close to expiry the user's tokens are refreshed; Cognito allows lifetimes of 5 minutes.
pub const TOKEN_REFRESH_MARGIN_MS: i64 = 60 * 1000;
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
    pub groups: Vec<String>,
    pub credentials_error: Option<AmplifyError>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignOutOptions {
    pub global: bool,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Load {
    Ready,
    Stored,
    Migrate,
}

/// The session and its epoch, which every sign-in and sign-out advances: a call
/// that began in an older epoch must not write its result.
struct SessionState {
    session: Option<StoredSession>,
    epoch: u64,
    load: Load,
}

#[derive(Clone)]
struct Vault {
    plain: Arc<dyn KeyValueStore>,
    secure: Option<Rc<dyn AsyncKeyValueStore>>,
}

impl Vault {
    async fn read(&self, key: &str) -> Result<Option<String>, AmplifyError> {
        match &self.secure {
            Some(secure) => secure.get(key).await,
            None => Ok(self.plain.get(key)),
        }
    }

    async fn write(&self, key: &str, value: String) -> Result<(), AmplifyError> {
        match &self.secure {
            Some(secure) => secure.set(key, value).await,
            None => self.plain.set(key, value),
        }
    }

    async fn remove(&self, key: &str) -> Result<(), AmplifyError> {
        match &self.secure {
            Some(secure) => secure.remove(key).await,
            None => self.plain.remove(key),
        }
    }

    async fn persist(
        &self,
        key: &str,
        session: &StoredSession,
        new: bool,
    ) -> Result<(), AmplifyError> {
        let Some(secure) = &self.secure else {
            return self.plain.set(key, session.encode());
        };
        match secure.set(key, session.encode()).await {
            Ok(()) => self
                .plain
                .set(key, signed_in_marker(&session.username, &session.user_id)),
            Err(error) => {
                let unmigrated = !new
                    && self
                        .plain
                        .get(key)
                        .as_deref()
                        .and_then(StoredSession::decode)
                        .is_some_and(|old| old.user_id == session.user_id);
                if unmigrated {
                    self.plain.set(key, session.encode())
                } else {
                    Err(error)
                }
            }
        }
    }

    async fn migrate(&self, key: &str, session: &StoredSession) {
        let Some(secure) = &self.secure else {
            return;
        };
        let record = session.encode();
        if secure.set(key, record.clone()).await.is_ok()
            && secure.get(key).await.ok().flatten().as_ref() == Some(&record)
        {
            let _ = self
                .plain
                .set(key, signed_in_marker(&session.username, &session.user_id));
        }
    }
}

struct Cleanup {
    refresh_token: Option<String>,
    revoke: bool,
    logout_url: Option<String>,
}

struct Shared {
    app: AmplifyApp,
    config: AuthOutputs,
    vault: Vault,
    env: AuthEnv,
    writes: tokio::sync::Mutex<()>,
    cleanups: RefCell<Vec<Cleanup>>,
    retry: RefCell<RetryPolicy>,
    browser: RefCell<Rc<dyn Browser>>,
}

impl Shared {
    async fn run_cleanups(&self) -> Result<(), AmplifyError> {
        let mut outcome = Ok(());
        let mut revocations = Vec::new();
        let mut logouts = Vec::new();
        {
            let _writes = self.writes.lock().await;
            let pending = std::mem::take(&mut *self.cleanups.borrow_mut());
            let key = session_key(&self.config.user_pool_client_id);
            for cleanup in pending {
                let mut token = cleanup.refresh_token;
                if let Some(secure) = &self.vault.secure {
                    if token.is_none() {
                        token = secure
                            .get(&key)
                            .await
                            .ok()
                            .flatten()
                            .as_deref()
                            .and_then(StoredSession::decode)
                            .map(|session| session.refresh_token);
                    }
                    if secure.remove(&key).await.is_err() {
                        outcome = Err(store_failed(
                            "the device still holds the signed-out session",
                        ));
                    }
                }
                revocations.extend(token.filter(|_| cleanup.revoke));
                logouts.extend(cleanup.logout_url);
            }
        }
        for token in revocations {
            let body = json!({
                "ClientId": self.config.user_pool_client_id,
                "Token": token,
            });
            if let Err(error) = self.user_pools("RevokeToken", &body).await {
                self.hub("tokenRevoke_failure", json!({ "code": error.code }));
            }
        }
        for url in logouts {
            let open = self.browser.borrow().open(url);
            open.await;
        }
        outcome
    }

    async fn user_pools(&self, action: &str, body: &JsonValue) -> Result<JsonValue, AmplifyError> {
        self.call(user_pools_request(&self.config.aws_region, action, body))
            .await
    }

    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, AmplifyError> {
        let idempotent = request.headers.iter().any(|(name, value)| {
            name == "X-Amz-Target"
                && IDEMPOTENT_ACTIONS
                    .iter()
                    .any(|action| value.ends_with(action))
        });
        let retry = if idempotent {
            Retry::Idempotent
        } else {
            Retry::Throttled
        };
        let policy = *self.retry.borrow();
        send_with_retry(&policy, retry, || self.env.transport.send(request.clone())).await
    }

    async fn call(&self, request: HttpRequest) -> Result<JsonValue, AmplifyError> {
        let response = self.send(request).await?;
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
        if text.trim().is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_str::<JsonValue>(&text)
            .ok()
            .filter(JsonValue::is_object)
            .ok_or_else(|| AmplifyError::new(INVALID_RESPONSE, "the reply is not a JSON object"))
    }

    fn hub(&self, event: &str, payload: JsonValue) {
        self.app.events().dispatch(HUB_CHANNEL, event, payload);
    }
}

const IDEMPOTENT_ACTIONS: [&str; 5] = [
    ".GetId",
    ".GetCredentialsForIdentity",
    ".GetTokensFromRefreshToken",
    ".GetUser",
    ".RevokeToken",
];

type CredentialsOutcome = (Option<String>, Result<CachedCredentials, AmplifyError>);

pub struct Auth {
    shared: Rc<Shared>,
    user: Signal<Option<AuthUser>>,
    owner: Owner,
    state: Mutex<SessionState>,
    credentials: Mutex<Option<CachedCredentials>>,
    pending: RefCell<Option<PendingSignIn>>,
    redirect_wait: RefCell<Option<tokio::sync::oneshot::Sender<()>>>,
    signing_in: AtomicBool,
    loading: Flight<Result<(), AmplifyError>>,
    refreshing: Flight<Result<StoredSession, AmplifyError>>,
    identifying: Flight<CredentialsOutcome>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("user_pool_id", &self.shared.config.user_pool_id)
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
        let secure = store.secure_upgrade();
        Self::build(app, store, secure, env)
    }

    pub fn with_secure_store(
        app: AmplifyApp,
        secure: Rc<dyn AsyncKeyValueStore>,
        store: Arc<dyn KeyValueStore>,
        env: AuthEnv,
    ) -> Result<Self, AmplifyError> {
        Self::build(app, store, Some(secure), env)
    }

    fn build(
        app: AmplifyApp,
        plain: Arc<dyn KeyValueStore>,
        secure: Option<Rc<dyn AsyncKeyValueStore>>,
        env: AuthEnv,
    ) -> Result<Self, AmplifyError> {
        let config = app.outputs().auth.clone().ok_or_else(|| {
            AmplifyError::new(NOT_CONFIGURED, "amplify_outputs has no auth section")
        })?;
        let text = plain.get(&session_key(&config.user_pool_client_id));
        let restored = text.as_deref().and_then(StoredSession::decode);
        let marked = match (&secure, &restored) {
            (Some(_), None) => text.as_deref().and_then(read_marker),
            _ => None,
        };
        let load = match (&secure, &restored, &marked) {
            (Some(_), Some(_), _) => Load::Migrate,
            (_, _, Some(_)) => Load::Stored,
            _ => Load::Ready,
        };
        let first_user = restored
            .as_ref()
            .map(user_of)
            .or_else(|| marked.map(|(username, user_id)| AuthUser { username, user_id }));
        let (owner, user) = create_root(|| signal(first_user));
        Ok(Self {
            shared: Rc::new(Shared {
                app,
                config,
                vault: Vault { plain, secure },
                env,
                writes: tokio::sync::Mutex::new(()),
                cleanups: RefCell::new(Vec::new()),
                retry: RefCell::new(RetryPolicy::default()),
                browser: RefCell::new(Rc::new(NshBrowser)),
            }),
            user,
            owner,
            state: Mutex::new(SessionState {
                session: restored,
                epoch: 0,
                load,
            }),
            credentials: Mutex::new(None),
            pending: RefCell::new(None),
            redirect_wait: RefCell::new(None),
            signing_in: AtomicBool::new(false),
            loading: Flight::new(),
            refreshing: Flight::new(),
            identifying: Flight::new(),
        })
    }

    pub fn with_retry(self, retry: RetryPolicy) -> Self {
        *self.shared.retry.borrow_mut() = retry;
        self
    }

    pub fn with_browser(self, browser: Rc<dyn Browser>) -> Self {
        *self.shared.browser.borrow_mut() = browser;
        self
    }

    pub async fn auth_state_ready(&self) -> Result<(), AmplifyError> {
        let _ = self.shared.run_cleanups().await;
        loop {
            if self.load_state() == Load::Ready {
                return Ok(());
            }
            match self.loading.join() {
                Turn::Lead(leader) => {
                    let outcome = self.load().await;
                    leader.land(outcome.clone());
                    return outcome;
                }
                Turn::Follow(round) => {
                    if let Some(outcome) = self.loading.wait(round).await {
                        return outcome;
                    }
                }
            }
        }
    }

    fn load_state(&self) -> Load {
        self.state.lock().expect("session lock").load
    }

    async fn load(&self) -> Result<(), AmplifyError> {
        let key = session_key(&self.shared.config.user_pool_client_id);
        let _writes = self.shared.writes.lock().await;
        let (load, epoch, session) = {
            let state = self.state.lock().expect("session lock");
            (state.load, state.epoch, state.session.clone())
        };
        let vault = &self.shared.vault;
        let restored = match load {
            Load::Ready => return Ok(()),
            Load::Migrate => {
                if let Some(session) = &session {
                    vault.migrate(&key, session).await;
                }
                session
            }
            Load::Stored => vault
                .read(&key)
                .await?
                .as_deref()
                .and_then(StoredSession::decode),
        };
        let mut state = self.state.lock().expect("session lock");
        if state.epoch != epoch {
            let _ = vault.plain.remove(&key);
            return Ok(());
        }
        state.load = Load::Ready;
        state.session = restored.clone();
        drop(state);
        match restored {
            Some(session) => self.user.set(Some(user_of(&session))),
            None => {
                let _ = vault.plain.remove(&key);
                self.user.set(None);
                self.shared.hub("signedOut", JsonValue::Null);
            }
        }
        Ok(())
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
        self.auth_state_ready().await?;
        self.require_signed_out()?;
        let _guard = SignInGuard::acquire(&self.signing_in)?;
        let epoch = self.snapshot_and_epoch().1;
        self.require_signed_out()?;
        self.pending.replace(None);
        self.password_sign_in(epoch, username, password).await
    }

    fn require_signed_out(&self) -> Result<(), AmplifyError> {
        match self.snapshot() {
            Some(_) => Err(AmplifyError::new(
                ALREADY_SIGNED_IN,
                "a user is signed in; sign out first",
            )),
            None => Ok(()),
        }
    }

    /// Signs out on this device and abandons any call in flight; an error means the device may still
    /// hold the record. The guest identity id stays for the next guest.
    pub fn sign_out(&self) -> Result<(), AmplifyError> {
        let outcome = self.sign_out_locally(true);
        self.clean_up_later();
        outcome
    }

    pub async fn sign_out_with(&self, options: SignOutOptions) -> Result<(), AmplifyError> {
        let _ = self.auth_state_ready().await;
        let global = if options.global {
            self.global_sign_out().await
        } else {
            Ok(())
        };
        let local = self.sign_out_locally(true);
        let cleaned = self.shared.run_cleanups().await;
        local.and(cleaned).and(global)
    }

    async fn global_sign_out(&self) -> Result<(), AmplifyError> {
        let access_token = self.access_token().await?;
        self.shared
            .user_pools("GlobalSignOut", &json!({ "AccessToken": access_token }))
            .await
            .map(|_| ())
    }

    fn sign_out_locally(&self, revoke: bool) -> Result<(), AmplifyError> {
        let (session, had_session, stored) = {
            let mut state = self.state.lock().expect("session lock");
            state.epoch += 1;
            let session = state.session.take();
            let had_session = session.is_some() || state.load == Load::Stored;
            state.load = Load::Ready;
            let key = session_key(&self.shared.config.user_pool_client_id);
            let plain = &self.shared.vault.plain;
            // why: an empty record restores as no session, so it stands in for a refused removal.
            let stored = plain
                .remove(&key)
                .or_else(|_| plain.set(&key, String::new()));
            (session, had_session, stored)
        };
        self.loading.reset();
        self.refreshing.reset();
        self.identifying.reset();
        self.pending.replace(None);
        *self.credentials.lock().expect("credentials lock") = None;
        self.shared.cleanups.borrow_mut().push(Cleanup {
            logout_url: session
                .as_ref()
                .filter(|session| session.oauth)
                .and_then(|_| redirect::logout_url(&self.shared.config)),
            refresh_token: session.map(|session| session.refresh_token),
            revoke: revoke && had_session,
        });
        self.user.set(None);
        if had_session {
            self.shared.hub("signedOut", JsonValue::Null);
        }
        stored.map_err(|_| store_failed("the device still holds the signed-out session"))
    }

    fn clean_up_later(&self) {
        let shared = Rc::clone(&self.shared);
        let task: LocalFuture<'static, ()> = Box::pin(async move {
            let _ = shared.run_cleanups().await;
        });
        // why: NSH panics on spawn outside its engine; the next call then runs the cleanup.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.owner.run(|| {
                nsh_core::prelude::spawn(task);
            });
        }));
    }

    async fn access_token(&self) -> Result<String, AmplifyError> {
        self.auth_state_ready().await?;
        let session = self.snapshot().ok_or_else(no_current_user)?;
        if self.due(&session) {
            return Ok(self.refresh(false).await?.access_token);
        }
        Ok(session.access_token)
    }

    /// Tokens (refreshed when due or forced) and, with an identity pool, AWS credentials.
    pub async fn fetch_auth_session(
        &self,
        force_refresh: bool,
    ) -> Result<AuthSession, AmplifyError> {
        self.auth_state_ready().await?;
        let mut session = self.snapshot();
        if let Some(current) = &session
            && (force_refresh || self.due(current))
        {
            session = Some(self.refresh(force_refresh).await?);
        }
        let (identity, credentials_error) =
            match self.credentials_for(session.as_ref(), force_refresh).await {
                Ok(identity) => (identity, None),
                Err(error) if session.is_some() => (None, Some(error)),
                Err(error) => return Err(error),
            };
        Ok(AuthSession {
            groups: session.as_ref().map(groups_of).unwrap_or_default(),
            credentials_error,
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
                        // why: the refresh error is the answer; a store failure would only mask it.
                        let _ = self.sign_out_locally(false);
                        self.clean_up_later();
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
        let mut body = json!({
            "ClientId": self.shared.config.user_pool_client_id,
            "RefreshToken": current.refresh_token,
        });
        if let Some(device_key) = &current.device_key {
            body["DeviceKey"] = json!(device_key);
        }
        let reply = self
            .shared
            .user_pools("GetTokensFromRefreshToken", &body)
            .await
            .and_then(|reply| authentication_result(&reply));
        let tokens = match reply {
            Ok(tokens) => tokens,
            Err(error) => {
                self.shared
                    .hub("tokenRefresh_failure", json!({ "code": error.code }));
                return Err(error);
            }
        };
        let expires_at_ms = expiry((self.shared.env.clock)(), tokens.expires_in_secs);
        let next = self
            .update_session(epoch, |session| StoredSession {
                access_token: tokens.access_token,
                id_token: tokens.id_token,
                refresh_token: tokens
                    .refresh_token
                    .unwrap_or_else(|| session.refresh_token.clone()),
                expires_at_ms,
                ..session.clone()
            })
            .await?;
        self.shared.hub("tokenRefresh", JsonValue::Null);
        Ok(next)
    }

    async fn credentials_for(
        &self,
        session: Option<&StoredSession>,
        force: bool,
    ) -> Result<Option<CachedCredentials>, AmplifyError> {
        let Some(pool_id) = self.shared.config.identity_pool_id.as_deref() else {
            return Ok(None);
        };
        if session.is_none() && !self.shared.config.unauthenticated_identities_enabled {
            return Ok(None);
        }
        let user_id = session.map(|s| s.user_id.clone());
        if !force {
            let now = (self.shared.env.clock)();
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
            let provider = user_pool_provider(
                &self.shared.config.aws_region,
                &self.shared.config.user_pool_id,
            );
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
            .map_or(self.shared.config.aws_region.as_str(), |(r, _)| r);
        let known = match session {
            Some(s) => s.identity_id.clone(),
            None => self
                .shared
                .vault
                .plain
                .get(&guest_identity_key(&self.shared.config.user_pool_client_id)),
        };
        let identity_id = match known {
            Some(id) => id,
            None => {
                let body = with_logins(json!({ "IdentityPoolId": pool_id }));
                let reply = self
                    .shared
                    .call(identity_request(region, "GetId", &body))
                    .await?;
                let id = required_string(&reply, "IdentityId")?.to_owned();
                self.remember_identity(epoch, session.is_some(), Some(&id))
                    .await;
                id
            }
        };
        let body = with_logins(json!({ "IdentityId": identity_id }));
        let reply = match self
            .shared
            .call(identity_request(region, "GetCredentialsForIdentity", &body))
            .await
        {
            Ok(reply) => reply,
            Err(error) => {
                if error.code == RESOURCE_NOT_FOUND {
                    self.remember_identity(epoch, session.is_some(), None).await;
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

    async fn remember_identity(&self, epoch: u64, signed_in: bool, identity_id: Option<&str>) {
        if signed_in {
            let identity_id = identity_id.map(str::to_owned);
            let _ = self
                .update_session(epoch, |session| StoredSession {
                    identity_id,
                    ..session.clone()
                })
                .await;
            return;
        }
        let key = guest_identity_key(&self.shared.config.user_pool_client_id);
        let plain = &self.shared.vault.plain;
        let _ = match identity_id {
            Some(id) => plain.set(&key, id.to_owned()),
            None => plain.remove(&key),
        };
    }

    fn snapshot(&self) -> Option<StoredSession> {
        self.snapshot_and_epoch().0
    }

    fn snapshot_and_epoch(&self) -> (Option<StoredSession>, u64) {
        let state = self.state.lock().expect("session lock");
        (state.session.clone(), state.epoch)
    }

    fn due(&self, session: &StoredSession) -> bool {
        (self.shared.env.clock)() >= session.expires_at_ms - TOKEN_REFRESH_MARGIN_MS
    }

    /// Stores a new session unless a sign-out ran since `epoch`. A refused write
    /// fails the sign-in: a session only in memory would vanish on the next launch.
    async fn begin_session(&self, epoch: u64, session: StoredSession) -> Result<(), AmplifyError> {
        let key = session_key(&self.shared.config.user_pool_client_id);
        let vault = &self.shared.vault;
        let _writes = self.shared.writes.lock().await;
        let changed = || AmplifyError::new(NO_CURRENT_USER, "signed out while the sign-in ran");
        if self.snapshot_and_epoch().1 != epoch {
            return Err(changed());
        }
        if let Err(error) = vault.persist(&key, &session, true).await {
            // why: an older record must not come back on the next launch in this user's place.
            let _ = vault.plain.remove(&key);
            let _ = vault.remove(&key).await;
            return Err(error);
        }
        let raced = {
            let mut state = self.state.lock().expect("session lock");
            let raced = state.epoch != epoch;
            if !raced {
                state.epoch += 1;
                state.session = Some(session);
                state.load = Load::Ready;
            }
            raced
        };
        if raced {
            let _ = vault.plain.remove(&key);
            let _ = vault.remove(&key).await;
            return Err(changed());
        }
        Ok(())
    }

    /// Rewrites the current session unless a sign-in or sign-out ran since `epoch`.
    async fn update_session(
        &self,
        epoch: u64,
        next: impl FnOnce(&StoredSession) -> StoredSession,
    ) -> Result<StoredSession, AmplifyError> {
        let changed =
            || AmplifyError::new(NO_CURRENT_USER, "the session changed while the call ran");
        let key = session_key(&self.shared.config.user_pool_client_id);
        let vault = &self.shared.vault;
        let _writes = self.shared.writes.lock().await;
        let next = {
            let state = self.state.lock().expect("session lock");
            let current = state
                .session
                .as_ref()
                .filter(|_| state.epoch == epoch)
                .ok_or_else(changed)?;
            next(current)
        };
        // why: Cognito has already issued these tokens, so a refused write must not discard them.
        let _ = vault.persist(&key, &next, false).await;
        let raced = {
            let mut state = self.state.lock().expect("session lock");
            let raced = state.epoch != epoch;
            if !raced {
                state.session = Some(next.clone());
            }
            raced
        };
        if raced {
            let _ = vault.plain.remove(&key);
            return Err(changed());
        }
        Ok(next)
    }
}

impl SessionProvider for Auth {
    fn provider_session(
        &self,
        force_refresh: bool,
    ) -> LocalFuture<'_, Result<ProviderSession, AmplifyError>> {
        Box::pin(async move {
            let session = self.fetch_auth_session(force_refresh).await?;
            let (access_token, id_token) = match session.tokens {
                Some(tokens) => (Some(tokens.access_token), Some(tokens.id_token)),
                None => (None, None),
            };
            Ok(ProviderSession {
                access_token,
                id_token,
                credentials: session.credentials,
                identity_id: session.identity_id,
                groups: session.groups,
                credentials_error: session.credentials_error,
            })
        })
    }
}

fn groups_of(session: &StoredSession) -> Vec<String> {
    jwt_claims(&session.id_token)
        .as_ref()
        .and_then(|claims| claims.get("cognito:groups"))
        .and_then(JsonValue::as_array)
        .map(|groups| {
            groups
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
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
