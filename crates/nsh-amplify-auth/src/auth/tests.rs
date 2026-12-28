use std::collections::VecDeque;
use std::future::poll_fn;
use std::rc::Rc;
use std::sync::atomic::AtomicI64;
use std::task::Poll;

use base64::{Engine, engine::general_purpose::STANDARD};
use nsh_amplify_core::{HubEvent, LocalFuture, from_value};
use nsh_core::element::Runtime;
use nsh_core::platform::{HttpBody, HttpHead};

use super::*;
use crate::error::{
    CHALLENGE_REQUIRED, CODE_MISMATCH, NO_PENDING_SIGN_IN, NOT_AUTHORIZED, OAUTH_FAILED,
    OAUTH_STATE_MISMATCH, STORE_FAILED, USER_NOT_FOUND,
};
use crate::srp::{bytes_of, server::Server};
use crate::store::MemoryStore;
use crate::wire::fake_jwt;

const POOL_ID: &str = "us-east-1_EXAMPLE01";
const CLIENT_ID: &str = "exampleclientid0000000000";
const IDENTITY_POOL: &str = "us-east-1:00000000-0000-4000-8000-000000000000";
const NOW: i64 = 1_709_600_523_000; // Tue Mar 5 01:02:03 UTC 2024

// Signals need an entered reactive graph; it must outlive every Auth in the test.
macro_rules! enter_runtime {
    () => {
        let runtime = Runtime::default();
        let _entered = runtime.enter();
    };
}

type Step = Box<dyn FnMut(&JsonValue) -> (u16, JsonValue) + Send>;

enum Reply {
    Answer(Step),
    /// A platform that never answers.
    Hang,
}

#[derive(Default)]
struct Scripted {
    steps: Mutex<VecDeque<(String, Reply)>>,
    seen: Mutex<Vec<(String, JsonValue)>>,
}

impl Scripted {
    fn expect(
        &self,
        target: &str,
        step: impl FnMut(&JsonValue) -> (u16, JsonValue) + Send + 'static,
    ) {
        self.steps
            .lock()
            .unwrap()
            .push_back((target.to_owned(), Reply::Answer(Box::new(step))));
    }

    fn hang(&self, target: &str) {
        self.steps
            .lock()
            .unwrap()
            .push_back((target.to_owned(), Reply::Hang));
    }

    fn seen(&self) -> Vec<(String, JsonValue)> {
        self.seen.lock().unwrap().clone()
    }

    fn drained(&self) -> bool {
        self.steps.lock().unwrap().is_empty()
    }
}

impl Transport for Scripted {
    fn send(&self, request: HttpRequest) -> TransportFuture {
        for (name, _) in &request.headers {
            assert!(
                !name.eq_ignore_ascii_case("host") && !name.eq_ignore_ascii_case("content-length")
            );
        }
        let target = request
            .headers
            .iter()
            .find(|(name, _)| name == "X-Amz-Target")
            .map_or_else(|| request.url.clone(), |(_, value)| value.clone());
        let body: JsonValue = match &request.body {
            HttpBody::Bytes(bytes) => serde_json::from_slice(bytes)
                .unwrap_or_else(|_| json!(String::from_utf8_lossy(bytes))),
            other => panic!("unexpected body {other:?}"),
        };
        self.seen
            .lock()
            .unwrap()
            .push((target.clone(), body.clone()));
        let (wanted, reply) = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| panic!("no step left for {target}"));
        assert_eq!(target, wanted);
        let mut step = match reply {
            Reply::Answer(step) => step,
            Reply::Hang => return Box::pin(std::future::pending()),
        };
        let (status, reply) = step(&body);
        let response = HttpResponse {
            head: HttpHead {
                status,
                ..HttpHead::default()
            },
            body: reply.to_string().into_bytes(),
        };
        // One yield, as a real network gives: concurrent callers interleave.
        Box::pin(async move {
            tokio::task::yield_now().await;
            Ok(response)
        })
    }
}

struct Fixed;

impl RandomSource for Fixed {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), AmplifyError> {
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = (at as u8).wrapping_mul(37).wrapping_add(5);
        }
        Ok(())
    }
}

/// A device store that can be told to refuse writes or removals.
#[derive(Default)]
struct Device {
    inner: MemoryStore,
    refuse_set: AtomicBool,
    refuse_remove: AtomicBool,
}

impl KeyValueStore for Device {
    fn get(&self, key: &str) -> Option<String> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, value: String) -> Result<(), AmplifyError> {
        if self.refuse_set.load(Ordering::SeqCst) {
            return Err(store_failed("full"));
        }
        self.inner.set(key, value)
    }

    fn remove(&self, key: &str) -> Result<(), AmplifyError> {
        if self.refuse_remove.load(Ordering::SeqCst) {
            return Err(store_failed("blocked"));
        }
        self.inner.remove(key)
    }
}

/// Polls `future` once: `None` while it waits.
async fn poll_once<F: Future + Unpin>(future: &mut F) -> Option<F::Output> {
    match poll_fn(|cx| Poll::Ready(Pin::new(&mut *future).poll(cx))).await {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

struct Harness {
    auth: Auth,
    net: Arc<Scripted>,
    store: Arc<Device>,
    clock: Arc<AtomicI64>,
    events: Arc<Mutex<Vec<HubEvent>>>,
}

#[derive(Default)]
struct Opened(std::cell::RefCell<Vec<String>>);

impl crate::auth::Browser for Opened {
    fn open(&self, url: String) -> LocalFuture<'static, bool> {
        self.0.borrow_mut().push(url);
        Box::pin(async { true })
    }

    fn next_redirect(&self, _scheme: String) -> LocalFuture<'static, String> {
        Box::pin(std::future::pending())
    }
}

#[derive(Default)]
struct Links {
    opened: std::cell::RefCell<Vec<String>>,
    waiting: std::cell::RefCell<Vec<tokio::sync::oneshot::Sender<String>>>,
}

impl Links {
    fn deliver(&self, link: &str) {
        for waiting in self.waiting.borrow_mut().drain(..) {
            let _ = waiting.send(link.to_owned());
        }
    }
}

impl crate::auth::Browser for Links {
    fn open(&self, url: String) -> LocalFuture<'static, bool> {
        self.opened.borrow_mut().push(url);
        Box::pin(async { true })
    }

    fn next_redirect(&self, _scheme: String) -> LocalFuture<'static, String> {
        let (sender, link) = tokio::sync::oneshot::channel();
        self.waiting.borrow_mut().push(sender);
        Box::pin(async move {
            match link.await {
                Ok(link) => link,
                Err(_) => std::future::pending().await,
            }
        })
    }
}

fn outputs(identity_pool: bool, guests: bool) -> JsonValue {
    let mut auth = json!({
        "aws_region": "us-east-1",
        "user_pool_id": POOL_ID,
        "user_pool_client_id": CLIENT_ID,
        "unauthenticated_identities_enabled": guests,
    });
    if identity_pool {
        auth["identity_pool_id"] = json!(IDENTITY_POOL);
    }
    json!({ "version": "1.5", "auth": auth })
}

fn harness_with(config: JsonValue, store: Arc<Device>) -> Harness {
    let app = AmplifyApp::new(from_value(&config).unwrap());
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    app.events().listen(HUB_CHANNEL, move |event| {
        sink.lock().unwrap().push(event.clone())
    });
    let net = Arc::new(Scripted::default());
    let clock = Arc::new(AtomicI64::new(NOW));
    let reader = Arc::clone(&clock);
    let env = AuthEnv {
        transport: net.clone(),
        random: Arc::new(Fixed),
        clock: Arc::new(move || reader.load(Ordering::SeqCst)),
    };
    let auth = Auth::with_env(app, store.clone(), env)
        .unwrap()
        .with_retry(RetryPolicy::NONE);
    Harness {
        auth,
        net,
        store,
        clock,
        events,
    }
}

fn harness(identity_pool: bool, guests: bool) -> Harness {
    harness_with(outputs(identity_pool, guests), Arc::new(Device::default()))
}

fn tokens(sub: &str, username: &str, refresh: Option<&str>) -> JsonValue {
    let mut result = json!({
        "AccessToken": fake_jwt(&json!({ "sub": sub, "username": username, "token_use": "access" })),
        "IdToken": fake_jwt(&json!({ "sub": sub, "token_use": "id" })),
        "ExpiresIn": 3600,
        "TokenType": "Bearer",
    });
    if let Some(refresh) = refresh {
        result["RefreshToken"] = json!(refresh);
    }
    json!({ "AuthenticationResult": result })
}

fn cognito_error(kind: &str) -> (u16, JsonValue) {
    (
        400,
        json!({ "__type": kind, "message": "the server's words for alice" }),
    )
}

/// Scripts USER_SRP_AUTH against a verifying server; `password` is the one the pool holds.
fn expect_srp(net: &Scripted, password: &str, second: Option<(u16, JsonValue)>) {
    let server = Arc::new(Server::new(
        "EXAMPLE01",
        "srp-user-id",
        password,
        b"salty-salt-16byt",
        &[42; 32],
    ));
    let srp_a = Arc::new(Mutex::new(String::new()));
    let (seen_a, first_server) = (Arc::clone(&srp_a), Arc::clone(&server));
    net.expect(INITIATE, move |body| {
        assert_eq!(body["AuthFlow"], "USER_SRP_AUTH");
        assert_eq!(body["ClientId"], CLIENT_ID);
        let params = body["AuthParameters"].as_object().unwrap();
        assert!(!params.contains_key("CHALLENGE_NAME"));
        assert_eq!(params["USERNAME"], "alice");
        *seen_a.lock().unwrap() = params["SRP_A"].as_str().unwrap().to_owned();
        (
            200,
            json!({
                "ChallengeName": "PASSWORD_VERIFIER",
                "ChallengeParameters": {
                    "SALT": first_server.salt.to_str_radix(16),
                    "SRP_B": first_server.big_b.to_str_radix(16),
                    "SECRET_BLOCK": STANDARD.encode(b"opaque secret block"),
                    "USER_ID_FOR_SRP": "srp-user-id",
                    "USERNAME": "srp-user-id",
                },
            }),
        )
    });
    net.expect(
        "AWSCognitoIdentityProviderService.RespondToAuthChallenge",
        move |body| {
            assert_eq!(body["ChallengeName"], "PASSWORD_VERIFIER");
            assert!(body.get("Session").is_none());
            let responses = &body["ChallengeResponses"];
            assert_eq!(responses["USERNAME"], "srp-user-id");
            assert_eq!(responses["TIMESTAMP"], "Tue Mar 5 01:02:03 UTC 2024");
            let expected = server.expected_signature(
                &srp_a.lock().unwrap(),
                responses["PASSWORD_CLAIM_SECRET_BLOCK"].as_str().unwrap(),
                responses["TIMESTAMP"].as_str().unwrap(),
            );
            if responses["PASSWORD_CLAIM_SIGNATURE"] != expected {
                return cognito_error("NotAuthorizedException");
            }
            second
                .clone()
                .unwrap_or_else(|| (200, tokens("sub-1", "alice", Some("refresh-1"))))
        },
    );
}

fn hub_events(h: &Harness) -> Vec<String> {
    h.events
        .lock()
        .unwrap()
        .iter()
        .map(|e| e.event.clone())
        .collect()
}

#[tokio::test]
async fn sign_in_runs_srp_and_publishes_the_user() {
    enter_runtime!();
    let h = harness(false, false);
    assert_eq!(h.auth.current_user(), None);
    expect_srp(&h.net, "Passw0rd!", None);
    let user = h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    assert_eq!(
        user,
        AuthUser {
            username: "alice".to_owned(),
            user_id: "sub-1".to_owned()
        }
    );
    assert_eq!(h.auth.user().get(), Some(user));
    assert!(h.net.drained());
    assert_eq!(hub_events(&h), vec!["signedIn"]);
    let payload = h.events.lock().unwrap()[0].payload.to_string();
    assert!(!payload.contains("refresh-1") && !payload.contains("eyJ"));
    let stored = StoredSession::decode(&h.store.get(&session_key(CLIENT_ID)).unwrap()).unwrap();
    assert_eq!(stored.refresh_token, "refresh-1");
    assert_eq!(stored.expires_at_ms, NOW + 3_600_000);
}

#[tokio::test]
async fn a_wrong_password_is_not_authorized_and_signs_no_one_in() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(&h.net, "the-real-password", None);
    let error = h.auth.sign_in("alice", "Passw0rd!").await.unwrap_err();
    assert_eq!(error.code, NOT_AUTHORIZED);
    assert!(!error.message.contains("alice"));
    assert_eq!(h.auth.current_user(), None);
    assert!(h.store.get(&session_key(CLIENT_ID)).is_none());
    assert!(hub_events(&h).is_empty());
}

#[tokio::test]
async fn a_challenge_after_the_verifier_is_a_coded_failure() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(
        &h.net,
        "Passw0rd!",
        Some((
            200,
            json!({ "ChallengeName": "CUSTOM_CHALLENGE", "Session": "s" }),
        )),
    );
    let error = h.auth.sign_in("alice", "Passw0rd!").await.unwrap_err();
    assert_eq!(error.code, UNSUPPORTED_CHALLENGE);
    assert!(error.message.contains("CUSTOM_CHALLENGE"));
    assert_eq!(h.auth.current_user(), None);
    assert_eq!(h.auth.pending_challenge(), None);
}

#[tokio::test]
async fn a_user_pool_error_on_initiate_maps_its_type() {
    enter_runtime!();
    let h = harness(false, false);
    h.net
        .expect(INITIATE, |_| cognito_error("UserNotFoundException"));
    assert_eq!(
        h.auth.sign_in("alice", "p").await.unwrap_err().code,
        USER_NOT_FOUND
    );
    h.net.expect(INITIATE, |_| (200, json!("<html>")));
    assert_eq!(
        h.auth.sign_in("alice", "p").await.unwrap_err().code,
        INVALID_RESPONSE
    );
}

#[tokio::test]
async fn arguments_and_state_are_checked_before_any_request() {
    enter_runtime!();
    let h = harness(false, false);
    assert_eq!(
        h.auth.sign_in(" ", "p").await.unwrap_err().code,
        INVALID_ARGUMENT
    );
    assert_eq!(
        h.auth.sign_in("alice", "").await.unwrap_err().code,
        INVALID_ARGUMENT
    );
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    assert_eq!(
        h.auth.sign_in("alice", "Passw0rd!").await.unwrap_err().code,
        ALREADY_SIGNED_IN
    );
    assert_eq!(h.net.seen().len(), 2);

    let app = AmplifyApp::new(from_value(&json!({ "version": "1" })).unwrap());
    let error = Auth::new(app, Arc::new(MemoryStore::new())).unwrap_err();
    assert_eq!(error.code, NOT_CONFIGURED);
}

#[tokio::test]
async fn sign_out_clears_the_store_and_a_new_auth_restores_a_kept_session() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();

    let again = harness_with(outputs(false, false), h.store.clone());
    assert_eq!(again.auth.current_user().unwrap().user_id, "sub-1");

    h.auth.sign_out().unwrap();
    h.auth.sign_out().unwrap();
    assert_eq!(h.auth.current_user(), None);
    assert!(h.store.get(&session_key(CLIENT_ID)).is_none());
    assert_eq!(hub_events(&h), vec!["signedIn", "signedOut"]);

    h.store
        .set(&session_key(CLIENT_ID), "{corrupt".to_owned())
        .unwrap();
    let corrupt = harness_with(outputs(false, false), h.store.clone());
    assert_eq!(corrupt.auth.current_user(), None);
}

#[tokio::test]
async fn fetch_auth_session_refreshes_due_tokens_and_keeps_the_refresh_token() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();

    let fresh = h.auth.fetch_auth_session(false).await.unwrap();
    assert_eq!(fresh.tokens.unwrap().expires_at_ms, NOW + 3_600_000);
    assert_eq!(fresh.user_sub.as_deref(), Some("sub-1"));
    assert!(fresh.credentials.is_none() && fresh.identity_id.is_none());

    h.clock
        .store(NOW + 3_600_000 - TOKEN_REFRESH_MARGIN_MS, Ordering::SeqCst);
    h.net.expect(REFRESH, |body| {
        assert_eq!(
            body,
            &json!({ "ClientId": CLIENT_ID, "RefreshToken": "refresh-1" })
        );
        (200, tokens("sub-1", "alice", None))
    });
    let refreshed = h.auth.fetch_auth_session(false).await.unwrap();
    let now = h.clock.load(Ordering::SeqCst);
    assert_eq!(refreshed.tokens.unwrap().expires_at_ms, now + 3_600_000);
    let stored = StoredSession::decode(&h.store.get(&session_key(CLIENT_ID)).unwrap()).unwrap();
    assert_eq!(stored.refresh_token, "refresh-1");
    assert_eq!(hub_events(&h), vec!["signedIn", "tokenRefresh"]);

    h.net.expect(REFRESH, |_| {
        (200, tokens("sub-1", "alice", Some("refresh-2")))
    });
    h.auth.fetch_auth_session(true).await.unwrap();
    let stored = StoredSession::decode(&h.store.get(&session_key(CLIENT_ID)).unwrap()).unwrap();
    assert_eq!(stored.refresh_token, "refresh-2");
    assert!(h.net.drained());
}

#[tokio::test]
async fn a_revoked_refresh_token_signs_the_user_out() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    h.net
        .expect(REFRESH, |_| cognito_error("NotAuthorizedException"));
    let error = h.auth.fetch_auth_session(true).await.unwrap_err();
    assert_eq!(error.code, NOT_AUTHORIZED);
    assert_eq!(h.auth.current_user(), None);
    assert!(h.store.get(&session_key(CLIENT_ID)).is_none());
    assert_eq!(
        hub_events(&h),
        vec!["signedIn", "tokenRefresh_failure", "signedOut"]
    );
    assert_eq!(
        h.events.lock().unwrap()[1].payload,
        json!({ "code": NOT_AUTHORIZED })
    );
}

#[tokio::test]
async fn a_throttled_refresh_keeps_the_user_signed_in() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    h.net
        .expect(REFRESH, |_| cognito_error("TooManyRequestsException"));
    assert_eq!(
        h.auth.fetch_auth_session(true).await.unwrap_err().code,
        crate::error::TOO_MANY_REQUESTS
    );
    assert!(h.auth.current_user().is_some());
}

fn credentials_reply(identity_id: &str, key: &str) -> (u16, JsonValue) {
    (
        200,
        json!({
            "IdentityId": identity_id,
            "Credentials": {
                "AccessKeyId": key,
                "SecretKey": "secret-for-tests",
                "SessionToken": "session-for-tests",
                "Expiration": (NOW / 1000 + 3600) as f64,
            },
        }),
    )
}

#[tokio::test]
async fn a_signed_in_user_gets_iam_credentials_through_logins_once_per_lifetime() {
    enter_runtime!();
    let h = harness(true, false);
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    let provider = format!("cognito-idp.us-east-1.amazonaws.com/{POOL_ID}");
    let wanted = provider.clone();
    h.net
        .expect("AWSCognitoIdentityService.GetId", move |body| {
            assert_eq!(body["IdentityPoolId"], IDENTITY_POOL);
            assert!(body["Logins"][&wanted].as_str().unwrap().starts_with("eyJ"));
            (200, json!({ "IdentityId": "us-east-1:auth-identity" }))
        });
    h.net.expect(
        "AWSCognitoIdentityService.GetCredentialsForIdentity",
        move |body| {
            assert_eq!(body["IdentityId"], "us-east-1:auth-identity");
            assert!(body["Logins"][&provider].is_string());
            credentials_reply("us-east-1:auth-identity", "ASIAAUTHEXAMPLE")
        },
    );
    let session = h.auth.fetch_auth_session(false).await.unwrap();
    let creds = session.credentials.unwrap();
    assert_eq!(creds.access_key_id, "ASIAAUTHEXAMPLE");
    assert_eq!(creds.secret_access_key, "secret-for-tests");
    assert_eq!(creds.session_token.as_deref(), Some("session-for-tests"));
    assert_eq!(
        creds.expiration_unix_ms,
        Some(NOW / 1000 * 1000 + 3_600_000)
    );
    assert_eq!(
        session.identity_id.as_deref(),
        Some("us-east-1:auth-identity")
    );
    let stored = StoredSession::decode(&h.store.get(&session_key(CLIENT_ID)).unwrap()).unwrap();
    assert_eq!(
        stored.identity_id.as_deref(),
        Some("us-east-1:auth-identity")
    );

    let cached = h.auth.fetch_auth_session(false).await.unwrap();
    assert_eq!(cached.credentials.unwrap().access_key_id, "ASIAAUTHEXAMPLE");
    assert_eq!(h.net.seen().len(), 4);
    assert!(h.net.drained());
}

#[tokio::test]
async fn a_guest_omits_logins_and_keeps_its_identity_id() {
    enter_runtime!();
    let h = harness(true, true);
    h.net.expect("AWSCognitoIdentityService.GetId", |body| {
        assert!(body.get("Logins").is_none());
        (200, json!({ "IdentityId": "us-east-1:guest" }))
    });
    h.net.expect(
        "AWSCognitoIdentityService.GetCredentialsForIdentity",
        |body| {
            assert!(body.get("Logins").is_none());
            credentials_reply("us-east-1:guest", "ASIAGUESTEXAMPLE")
        },
    );
    let session = h.auth.fetch_auth_session(false).await.unwrap();
    assert!(session.tokens.is_none() && session.user_sub.is_none());
    assert_eq!(
        session.credentials.unwrap().access_key_id,
        "ASIAGUESTEXAMPLE"
    );
    assert_eq!(
        h.store.get(&guest_identity_key(CLIENT_ID)).as_deref(),
        Some("us-east-1:guest")
    );

    let next = harness_with(outputs(true, true), h.store.clone());
    next.net.expect(
        "AWSCognitoIdentityService.GetCredentialsForIdentity",
        |body| {
            assert_eq!(body["IdentityId"], "us-east-1:guest");
            assert!(body.get("Logins").is_none());
            credentials_reply("us-east-1:guest", "ASIAGUESTEXAMPLE2")
        },
    );
    next.auth.fetch_auth_session(false).await.unwrap();
    assert!(next.net.drained());
}

#[tokio::test]
async fn a_vanished_guest_identity_is_forgotten_for_the_next_try() {
    enter_runtime!();
    let h = harness(true, true);
    h.store
        .set(&guest_identity_key(CLIENT_ID), "us-east-1:gone".to_owned())
        .unwrap();
    h.net.expect(
        "AWSCognitoIdentityService.GetCredentialsForIdentity",
        |_| cognito_error("ResourceNotFoundException"),
    );
    let error = h.auth.fetch_auth_session(false).await.unwrap_err();
    assert_eq!(error.code, RESOURCE_NOT_FOUND);
    assert!(h.store.get(&guest_identity_key(CLIENT_ID)).is_none());
}

#[tokio::test]
async fn without_guest_access_or_an_identity_pool_there_are_no_credentials() {
    enter_runtime!();
    for (pool, guests) in [(true, false), (false, true)] {
        let h = harness(pool, guests);
        let session = h.auth.fetch_auth_session(true).await.unwrap();
        assert_eq!(
            session,
            AuthSession {
                tokens: None,
                credentials: None,
                identity_id: None,
                user_sub: None,
                groups: Vec::new(),
                credentials_error: None,
            }
        );
        assert!(h.net.seen().is_empty());
    }
}

const INITIATE: &str = "AWSCognitoIdentityProviderService.InitiateAuth";
const REFRESH: &str = "AWSCognitoIdentityProviderService.GetTokensFromRefreshToken";

async fn signed_in(identity_pool: bool) -> Harness {
    let h = harness(identity_pool, false);
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    h
}

#[tokio::test]
async fn concurrent_refreshes_share_one_request() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net.expect(REFRESH, |_| {
        (200, tokens("sub-1", "alice", Some("refresh-2")))
    });
    h.clock
        .store(NOW + 3_600_000 - TOKEN_REFRESH_MARGIN_MS, Ordering::SeqCst);
    let (a, b, c) = tokio::join!(
        h.auth.fetch_auth_session(true),
        h.auth.fetch_auth_session(true),
        h.auth.fetch_auth_session(false),
    );
    let (a, b) = (a.unwrap().tokens.unwrap(), b.unwrap().tokens.unwrap());
    assert_eq!(a, b);
    assert_eq!(c.unwrap().tokens.unwrap(), a);
    assert_eq!(h.net.seen().len(), 3);
    assert_eq!(hub_events(&h), vec!["signedIn", "tokenRefresh"]);
}

#[tokio::test]
async fn a_hung_refresh_never_blocks_sign_out_or_the_next_refresh() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net.hang(REFRESH);
    let mut hung = Box::pin(h.auth.fetch_auth_session(true));
    assert!(poll_once(&mut hung).await.is_none());
    let mut follower = Box::pin(h.auth.fetch_auth_session(true));
    assert!(poll_once(&mut follower).await.is_none());
    h.auth.sign_out().unwrap();
    assert_eq!(follower.await.unwrap_err().code, NO_CURRENT_USER);
    assert!(poll_once(&mut hung).await.is_none());

    h.net.expect(REVOKE, |_| (200, json!({})));
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    h.net
        .expect(REFRESH, |_| (200, tokens("sub-1", "alice", None)));
    h.auth.fetch_auth_session(true).await.unwrap();
    drop(hung);
    assert!(h.net.drained());
    assert!(h.auth.current_user().is_some());
}

#[tokio::test]
async fn a_cancelled_refresh_hands_over_to_the_next_caller() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net.hang(REFRESH);
    let mut leader = Box::pin(h.auth.fetch_auth_session(true));
    assert!(poll_once(&mut leader).await.is_none());
    let mut follower = Box::pin(h.auth.fetch_auth_session(true));
    assert!(poll_once(&mut follower).await.is_none());
    h.net
        .expect(REFRESH, |_| (200, tokens("sub-1", "alice", None)));
    drop(leader);
    follower.await.unwrap();
    assert!(h.net.drained());
    assert_eq!(hub_events(&h), vec!["signedIn", "tokenRefresh"]);
}

#[tokio::test]
async fn signing_out_during_a_sign_in_discards_it() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(&h.net, "Passw0rd!", None);
    let mut signing_in = Box::pin(h.auth.sign_in("alice", "Passw0rd!"));
    assert!(poll_once(&mut signing_in).await.is_none());
    h.auth.sign_out().unwrap();
    assert_eq!(signing_in.await.unwrap_err().code, NO_CURRENT_USER);
    assert_eq!(h.auth.current_user(), None);
    assert!(h.store.get(&session_key(CLIENT_ID)).is_none());
    assert!(hub_events(&h).is_empty());
}

#[tokio::test]
async fn a_second_concurrent_sign_in_is_refused() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(&h.net, "Passw0rd!", None);
    let mut first = Box::pin(h.auth.sign_in("alice", "Passw0rd!"));
    assert!(poll_once(&mut first).await.is_none());
    let second = h.auth.sign_in("bob", "Passw0rd!").await.unwrap_err();
    assert_eq!(second.code, ALREADY_SIGNED_IN);
    first.await.unwrap();
    assert_eq!(hub_events(&h), vec!["signedIn"]);
    assert!(h.net.drained());
}

#[tokio::test]
async fn a_refused_write_fails_the_sign_in() {
    enter_runtime!();
    let h = harness(false, false);
    h.store.refuse_set.store(true, Ordering::SeqCst);
    expect_srp(&h.net, "Passw0rd!", None);
    let error = h.auth.sign_in("alice", "Passw0rd!").await.unwrap_err();
    assert_eq!(error.code, STORE_FAILED);
    assert_eq!(h.auth.current_user(), None);
    assert!(hub_events(&h).is_empty());
}

#[tokio::test]
async fn sign_out_tombstones_a_refused_removal_and_reports_a_total_failure() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.store.refuse_remove.store(true, Ordering::SeqCst);
    h.auth.sign_out().unwrap();
    let next = harness_with(outputs(false, false), h.store.clone());
    assert_eq!(next.auth.current_user(), None);

    h.store.refuse_remove.store(false, Ordering::SeqCst);
    let h = signed_in(false).await;
    h.store.refuse_remove.store(true, Ordering::SeqCst);
    h.store.refuse_set.store(true, Ordering::SeqCst);
    assert_eq!(h.auth.sign_out().unwrap_err().code, STORE_FAILED);
    assert_eq!(h.auth.current_user(), None);
    assert_eq!(hub_events(&h), vec!["signedIn", "signedOut"]);
}

#[tokio::test]
async fn a_deleted_app_client_on_refresh_signs_the_user_out() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net
        .expect(REFRESH, |_| cognito_error("ResourceNotFoundException"));
    let error = h.auth.fetch_auth_session(true).await.unwrap_err();
    assert_eq!(error.code, RESOURCE_NOT_FOUND);
    assert_eq!(h.auth.current_user(), None);
}

#[tokio::test]
async fn a_refresh_reply_without_tokens_is_an_invalid_response_and_keeps_the_user() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net.expect(REFRESH, |_| (200, json!({})));
    let error = h.auth.fetch_auth_session(true).await.unwrap_err();
    assert_eq!(error.code, INVALID_RESPONSE);
    assert!(h.auth.current_user().is_some());
}

#[tokio::test]
async fn parallel_guest_calls_mint_one_identity() {
    enter_runtime!();
    let h = harness(true, true);
    h.net.expect("AWSCognitoIdentityService.GetId", |_| {
        (200, json!({ "IdentityId": "us-east-1:guest" }))
    });
    h.net.expect(
        "AWSCognitoIdentityService.GetCredentialsForIdentity",
        |_| credentials_reply("us-east-1:guest", "ASIAGUESTEXAMPLE"),
    );
    let (a, b) = tokio::join!(
        h.auth.fetch_auth_session(false),
        h.auth.fetch_auth_session(false)
    );
    assert_eq!(a.unwrap().identity_id, b.unwrap().identity_id);
    assert!(h.net.drained());
    assert_eq!(h.net.seen().len(), 2);
}

#[tokio::test]
async fn credentials_without_an_expiration_are_an_invalid_response() {
    enter_runtime!();
    let h = harness(true, true);
    h.store
        .set(&guest_identity_key(CLIENT_ID), "us-east-1:guest".to_owned())
        .unwrap();
    h.net.expect(
        "AWSCognitoIdentityService.GetCredentialsForIdentity",
        |_| {
            let (status, mut reply) = credentials_reply("us-east-1:guest", "ASIAGUESTEXAMPLE");
            reply["Credentials"]
                .as_object_mut()
                .unwrap()
                .remove("Expiration");
            (status, reply)
        },
    );
    let error = h.auth.fetch_auth_session(false).await.unwrap_err();
    assert_eq!(error.code, INVALID_RESPONSE);
}

#[tokio::test]
async fn a_refresh_keeps_an_identity_id_written_while_it_ran() {
    enter_runtime!();
    let h = signed_in(true).await;
    h.net.expect("AWSCognitoIdentityService.GetId", |_| {
        (200, json!({ "IdentityId": "us-east-1:auth-identity" }))
    });
    h.net.expect(REFRESH, |_| {
        (200, tokens("sub-1", "alice", Some("refresh-2")))
    });
    h.net.expect(
        "AWSCognitoIdentityService.GetCredentialsForIdentity",
        |_| credentials_reply("us-east-1:auth-identity", "ASIAAUTHEXAMPLE"),
    );
    let mut credentials = Box::pin(h.auth.fetch_auth_session(false));
    assert!(poll_once(&mut credentials).await.is_none());
    let mut refresh = Box::pin(h.auth.fetch_auth_session(true));
    assert!(poll_once(&mut refresh).await.is_none());
    let (credentials, refresh) = tokio::join!(credentials, refresh);
    credentials.unwrap();
    refresh.unwrap();
    let stored = StoredSession::decode(&h.store.get(&session_key(CLIENT_ID)).unwrap()).unwrap();
    assert_eq!(stored.refresh_token, "refresh-2");
    assert_eq!(
        stored.identity_id.as_deref(),
        Some("us-east-1:auth-identity")
    );
}

#[test]
fn token_debug_output_hides_the_tokens() {
    let tokens = AuthTokens {
        access_token: "a-secret".to_owned(),
        id_token: "i-secret".to_owned(),
        expires_at_ms: 1,
    };
    assert!(!format!("{tokens:?}").contains("secret"));
}

#[tokio::test]
async fn a_reused_refresh_token_signs_the_user_out() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net
        .expect(REFRESH, |_| cognito_error("RefreshTokenReuseException"));
    let error = h.auth.fetch_auth_session(true).await.unwrap_err();
    assert_eq!(error.code, NOT_AUTHORIZED);
    assert_eq!(h.auth.current_user(), None);
    assert!(h.store.get(&session_key(CLIENT_ID)).is_none());
    assert_eq!(
        hub_events(&h),
        vec!["signedIn", "tokenRefresh_failure", "signedOut"]
    );
}

#[tokio::test]
async fn a_rotated_refresh_token_is_the_one_the_next_refresh_sends() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net.expect(REFRESH, |body| {
        assert_eq!(body["RefreshToken"], "refresh-1");
        (200, tokens("sub-1", "alice", Some("refresh-2")))
    });
    h.auth.fetch_auth_session(true).await.unwrap();
    h.net.expect(REFRESH, |body| {
        assert_eq!(body["RefreshToken"], "refresh-2");
        (200, tokens("sub-1", "alice", None))
    });
    h.auth.fetch_auth_session(true).await.unwrap();
    let stored = StoredSession::decode(&h.store.get(&session_key(CLIENT_ID)).unwrap()).unwrap();
    assert_eq!(stored.refresh_token, "refresh-2");
    assert!(h.net.drained());
}

#[tokio::test]
async fn a_five_minute_token_is_not_refreshed_on_every_call() {
    enter_runtime!();
    let h = harness(false, false);
    let mut reply = tokens("sub-1", "alice", Some("refresh-1"));
    reply["AuthenticationResult"]["ExpiresIn"] = json!(300);
    expect_srp(&h.net, "Passw0rd!", Some((200, reply)));
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    h.clock.store(NOW + 1_000, Ordering::SeqCst);
    h.auth.fetch_auth_session(false).await.unwrap();
    h.clock.store(NOW + 2_000, Ordering::SeqCst);
    h.auth.fetch_auth_session(false).await.unwrap();
    assert_eq!(h.net.seen().len(), 2);
}

const REVOKE: &str = "AWSCognitoIdentityProviderService.RevokeToken";
const RESPOND: &str = "AWSCognitoIdentityProviderService.RespondToAuthChallenge";

#[derive(Default)]
struct Keychain {
    inner: MemoryStore,
    refuse_set: AtomicBool,
}

impl AsyncKeyValueStore for Keychain {
    fn get<'a>(&'a self, key: &'a str) -> LocalFuture<'a, Result<Option<String>, AmplifyError>> {
        Box::pin(async move { Ok(self.inner.get(key)) })
    }

    fn set<'a>(&'a self, key: &'a str, value: String) -> LocalFuture<'a, Result<(), AmplifyError>> {
        Box::pin(async move {
            if self.refuse_set.load(Ordering::SeqCst) {
                return Err(store_failed("locked"));
            }
            self.inner.set(key, value)
        })
    }

    fn remove<'a>(&'a self, key: &'a str) -> LocalFuture<'a, Result<(), AmplifyError>> {
        Box::pin(async move { self.inner.remove(key) })
    }
}

fn secured(config: JsonValue, keychain: Rc<Keychain>, plain: Arc<Device>) -> Harness {
    let mut h = harness_with(config.clone(), plain.clone());
    let env = AuthEnv {
        transport: h.net.clone(),
        random: Arc::new(Fixed),
        clock: Arc::new(|| NOW),
    };
    let app = AmplifyApp::new(from_value(&config).unwrap());
    h.auth = Auth::with_secure_store(app, keychain, plain, env)
        .unwrap()
        .with_retry(RetryPolicy::NONE);
    h
}

const OLD_RECORD: &str = r#"{"v":1,"username":"alice","userId":"sub-1","accessToken":"access-old","idToken":"id-old","refreshToken":"refresh-old","expiresAtMs":1709604123000,"identityId":null}"#;

#[tokio::test]
async fn a_session_stored_by_the_old_version_moves_to_the_secure_store() {
    enter_runtime!();
    let keychain = Rc::new(Keychain::default());
    let plain = Arc::new(Device::default());
    let key = session_key(CLIENT_ID);
    plain.set(&key, OLD_RECORD.to_owned()).unwrap();

    let h = secured(outputs(false, false), keychain.clone(), plain.clone());
    assert_eq!(h.auth.current_user().unwrap().user_id, "sub-1");
    let session = h.auth.fetch_auth_session(false).await.unwrap();
    assert_eq!(session.tokens.unwrap().access_token, "access-old");

    let moved = StoredSession::decode(&keychain.inner.get(&key).unwrap()).unwrap();
    assert_eq!(moved.refresh_token, "refresh-old");
    let left = plain.get(&key).unwrap();
    assert!(!left.contains("refresh-old") && !left.contains("access-old"));
    assert!(!left.contains("id-old"));

    let next = secured(outputs(false, false), keychain, plain);
    assert_eq!(next.auth.current_user().unwrap().username, "alice");
    let session = next.auth.fetch_auth_session(false).await.unwrap();
    assert_eq!(session.tokens.unwrap().access_token, "access-old");
    assert!(next.net.seen().is_empty());
}

#[tokio::test]
async fn a_locked_secure_store_keeps_the_old_session_signed_in() {
    enter_runtime!();
    let keychain = Rc::new(Keychain::default());
    keychain.refuse_set.store(true, Ordering::SeqCst);
    let plain = Arc::new(Device::default());
    let key = session_key(CLIENT_ID);
    plain.set(&key, OLD_RECORD.to_owned()).unwrap();

    let h = secured(outputs(false, false), keychain, plain.clone());
    h.auth.auth_state_ready().await.unwrap();
    assert!(h.auth.current_user().is_some());
    assert_eq!(plain.get(&key).as_deref(), Some(OLD_RECORD));
}

#[tokio::test]
async fn a_new_sign_in_never_writes_tokens_to_the_plain_store() {
    enter_runtime!();
    let keychain = Rc::new(Keychain::default());
    let plain = Arc::new(Device::default());
    let h = secured(outputs(false, false), keychain.clone(), plain.clone());
    expect_srp(&h.net, "Passw0rd!", None);
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    let key = session_key(CLIENT_ID);
    assert!(!plain.get(&key).unwrap().contains("refresh-1"));
    assert!(keychain.inner.get(&key).unwrap().contains("refresh-1"));

    h.net.expect(REVOKE, |body| {
        assert_eq!(
            body,
            &json!({ "ClientId": CLIENT_ID, "Token": "refresh-1" })
        );
        (200, json!({}))
    });
    h.auth
        .sign_out_with(SignOutOptions::default())
        .await
        .unwrap();
    assert!(plain.get(&key).is_none() && keychain.inner.get(&key).is_none());
    assert!(h.net.drained());
}

#[tokio::test]
async fn sign_out_after_a_restart_revokes_the_token_from_the_secure_store() {
    enter_runtime!();
    let keychain = Rc::new(Keychain::default());
    let plain = Arc::new(Device::default());
    let key = session_key(CLIENT_ID);
    keychain.inner.set(&key, OLD_RECORD.to_owned()).unwrap();
    plain.set(&key, signed_in_marker("alice", "sub-1")).unwrap();
    let h = secured(outputs(false, false), keychain.clone(), plain);
    h.net.expect(REVOKE, |body| {
        assert_eq!(body["Token"], "refresh-old");
        (200, json!({}))
    });
    h.auth.sign_out().unwrap();
    h.auth.auth_state_ready().await.unwrap();
    assert!(keychain.inner.get(&key).is_none());
    assert_eq!(h.auth.current_user(), None);
    assert!(h.net.drained());
}

#[tokio::test]
async fn a_failed_revocation_still_signs_out() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net
        .expect(REVOKE, |_| cognito_error("InternalErrorException"));
    h.auth
        .sign_out_with(SignOutOptions::default())
        .await
        .unwrap();
    assert_eq!(h.auth.current_user(), None);
    assert!(hub_events(&h).contains(&"tokenRevoke_failure".to_owned()));
}

#[tokio::test]
async fn a_global_sign_out_sends_the_access_token_then_revokes() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net
        .expect("AWSCognitoIdentityProviderService.GlobalSignOut", |body| {
            assert!(body["AccessToken"].as_str().unwrap().starts_with("eyJ"));
            (200, json!({}))
        });
    h.net.expect(REVOKE, |_| (200, json!({})));
    h.auth
        .sign_out_with(SignOutOptions { global: true })
        .await
        .unwrap();
    assert!(h.net.drained());
    assert_eq!(h.auth.current_user(), None);
}

#[tokio::test]
async fn a_failing_identity_pool_keeps_the_tokens() {
    enter_runtime!();
    let h = signed_in(true).await;
    h.net.expect("AWSCognitoIdentityService.GetId", |_| {
        cognito_error("NotAuthorizedException")
    });
    let session = h.auth.fetch_auth_session(false).await.unwrap();
    assert!(session.tokens.is_some() && session.credentials.is_none());
    assert_eq!(session.credentials_error.unwrap().code, NOT_AUTHORIZED);
    assert!(h.auth.current_user().is_some());
}

#[tokio::test]
async fn groups_come_from_the_id_token() {
    enter_runtime!();
    let h = harness(false, false);
    let mut reply = tokens("sub-1", "alice", Some("refresh-1"));
    reply["AuthenticationResult"]["IdToken"] = json!(fake_jwt(
        &json!({ "sub": "sub-1", "cognito:groups": ["admin", "staff"] })
    ));
    expect_srp(&h.net, "Passw0rd!", Some((200, reply)));
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    let session = h.auth.provider_session(false).await.unwrap();
    assert_eq!(session.groups, vec!["admin", "staff"]);
}

#[tokio::test]
async fn an_sms_code_finishes_the_sign_in_after_a_wrong_try() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(
        &h.net,
        "Passw0rd!",
        Some((
            200,
            json!({
                "ChallengeName": "SMS_MFA",
                "Session": "s1",
                "ChallengeParameters": { "CODE_DELIVERY_DESTINATION": "+*******1234" },
            }),
        )),
    );
    let error = h.auth.sign_in("alice", "Passw0rd!").await.unwrap_err();
    assert_eq!(error.code, CHALLENGE_REQUIRED);
    assert_eq!(
        h.auth.pending_challenge(),
        Some(SignInChallenge::SmsCode {
            destination: Some("+*******1234".to_owned())
        })
    );
    h.net
        .expect(RESPOND, |_| cognito_error("CodeMismatchException"));
    assert_eq!(
        h.auth.confirm_sign_in("000000").await.unwrap_err().code,
        CODE_MISMATCH
    );
    h.net.expect(RESPOND, |body| {
        assert_eq!(body["ChallengeName"], "SMS_MFA");
        assert_eq!(body["Session"], "s1");
        assert_eq!(body["ChallengeResponses"]["SMS_MFA_CODE"], "123456");
        assert_eq!(body["ChallengeResponses"]["USERNAME"], "srp-user-id");
        (200, tokens("sub-1", "alice", Some("refresh-1")))
    });
    h.auth.confirm_sign_in("123456").await.unwrap();
    assert!(h.auth.current_user().is_some());
    assert_eq!(h.auth.pending_challenge(), None);
    assert_eq!(
        h.auth.confirm_sign_in("1").await.unwrap_err().code,
        ALREADY_SIGNED_IN
    );
}

#[tokio::test]
async fn a_new_password_is_sent_with_the_required_attributes() {
    enter_runtime!();
    let h = harness(false, false);
    assert_eq!(
        h.auth.confirm_sign_in("x").await.unwrap_err().code,
        NO_PENDING_SIGN_IN
    );
    expect_srp(
        &h.net,
        "Passw0rd!",
        Some((
            200,
            json!({
                "ChallengeName": "NEW_PASSWORD_REQUIRED",
                "Session": "s1",
                "ChallengeParameters": { "requiredAttributes": "[\"userAttributes.name\"]" },
            }),
        )),
    );
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap_err();
    assert_eq!(
        h.auth.pending_challenge(),
        Some(SignInChallenge::NewPasswordRequired {
            required_attributes: vec!["name".to_owned()]
        })
    );
    h.net.expect(RESPOND, |body| {
        assert_eq!(body["ChallengeResponses"]["NEW_PASSWORD"], "N3w-password");
        assert_eq!(body["ChallengeResponses"]["userAttributes.name"], "Alice");
        (200, tokens("sub-1", "alice", Some("refresh-1")))
    });
    let options = ConfirmSignInOptions {
        user_attributes: [("name".to_owned(), "Alice".to_owned())].into(),
        device_name: None,
    };
    h.auth
        .confirm_sign_in_with("N3w-password", options)
        .await
        .unwrap();
}

#[tokio::test]
async fn totp_setup_runs_inside_the_sign_in() {
    enter_runtime!();
    let h = harness(false, false);
    expect_srp(
        &h.net,
        "Passw0rd!",
        Some((
            200,
            json!({
                "ChallengeName": "MFA_SETUP",
                "Session": "s1",
                "ChallengeParameters": { "MFAS_CAN_SETUP": "[\"SOFTWARE_TOKEN_MFA\"]" },
            }),
        )),
    );
    h.net.expect(
        "AWSCognitoIdentityProviderService.AssociateSoftwareToken",
        |body| {
            assert_eq!(body["Session"], "s1");
            (200, json!({ "SecretCode": "SECRET", "Session": "s2" }))
        },
    );
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap_err();
    assert_eq!(
        h.auth.pending_challenge(),
        Some(SignInChallenge::TotpSetup {
            secret: "SECRET".to_owned()
        })
    );
    h.net.expect(
        "AWSCognitoIdentityProviderService.VerifySoftwareToken",
        |body| {
            assert_eq!(body, &json!({ "Session": "s2", "UserCode": "123456" }));
            (200, json!({ "Status": "SUCCESS", "Session": "s3" }))
        },
    );
    h.net.expect(RESPOND, |body| {
        assert_eq!(body["ChallengeName"], "MFA_SETUP");
        assert_eq!(body["Session"], "s3");
        (200, tokens("sub-1", "alice", Some("refresh-1")))
    });
    h.auth.confirm_sign_in("123456").await.unwrap();
    assert!(h.net.drained());
}

#[tokio::test]
async fn account_calls_send_the_documented_fields() {
    enter_runtime!();
    let h = signed_in(false).await;
    h.net
        .expect("AWSCognitoIdentityProviderService.ChangePassword", |body| {
            assert_eq!(body["PreviousPassword"], "old");
            assert_eq!(body["ProposedPassword"], "new");
            assert!(body["AccessToken"].is_string());
            (200, json!({}))
        });
    h.auth.update_password("old", "new").await.unwrap();
    h.net
        .expect("AWSCognitoIdentityProviderService.GetUser", |_| {
            (
                200,
                json!({ "UserAttributes": [{ "Name": "email", "Value": "a@example.com" }] }),
            )
        });
    let attributes = h.auth.fetch_user_attributes().await.unwrap();
    assert_eq!(attributes["email"], "a@example.com");
    h.net
        .expect("AWSCognitoIdentityProviderService.ForgotPassword", |body| {
            assert_eq!(body, &json!({ "ClientId": CLIENT_ID, "Username": "bob" }));
            (
                200,
                json!({ "CodeDeliveryDetails": { "DeliveryMedium": "EMAIL" } }),
            )
        });
    let delivery = h.auth.reset_password("bob").await.unwrap();
    assert_eq!(delivery.medium.as_deref(), Some("EMAIL"));
    h.net
        .expect("AWSCognitoIdentityProviderService.DeleteUser", |_| {
            (200, json!({}))
        });
    h.auth.delete_user().await.unwrap();
    assert_eq!(h.auth.current_user(), None);
    assert!(h.net.drained());
}

fn oauth_outputs() -> JsonValue {
    let mut config = outputs(false, false);
    config["auth"]["oauth"] = json!({
        "domain": "example.auth.us-east-1.amazoncognito.com",
        "identity_providers": ["GOOGLE"],
        "scopes": ["openid", "email"],
        "redirect_sign_in_uri": ["myapp://signin/"],
        "redirect_sign_out_uri": ["myapp://signout/"],
        "response_type": "code",
    });
    config
}

fn query(url: &str, name: &str) -> String {
    url.split(['?', '&'])
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
        .unwrap()
        .to_owned()
}

const TOKEN_URL: &str = "https://example.auth.us-east-1.amazoncognito.com/oauth2/token";

fn id_token(nonce: &str) -> String {
    fake_jwt(&json!({
        "sub": "sub-1",
        "token_use": "id",
        "aud": CLIENT_ID,
        "iss": format!("https://cognito-idp.us-east-1.amazonaws.com/{POOL_ID}"),
        "exp": NOW / 1000 + 3600,
        "nonce": nonce,
    }))
}

#[tokio::test]
async fn hosted_ui_sign_in_checks_state_and_nonce_and_uses_pkce() {
    enter_runtime!();
    let mut h = harness_with(oauth_outputs(), Arc::new(Device::default()));
    let browser = Rc::new(Opened::default());
    h.auth = h.auth.with_browser(browser.clone());
    let options = SignInWithRedirectOptions {
        provider: Some("GOOGLE".to_owned()),
        ..SignInWithRedirectOptions::default()
    };
    let url = h.auth.authorize_url(&options).await.unwrap();
    assert!(url.starts_with("https://example.auth.us-east-1.amazoncognito.com/oauth2/authorize?"));
    assert_eq!(query(&url, "identity_provider"), "Google");
    assert_eq!(query(&url, "code_challenge_method"), "S256");
    let (state, nonce) = (query(&url, "state"), query(&url, "nonce"));
    let challenge = query(&url, "code_challenge");

    let forged = "myapp://signin/?code=abc&state=forged";
    assert_eq!(
        h.auth.handle_redirect(forged).await.unwrap_err().code,
        OAUTH_STATE_MISMATCH
    );
    assert!(h.net.seen().is_empty());

    h.net.expect(TOKEN_URL, move |body| {
        let form = body.as_str().unwrap();
        assert!(form.contains("grant_type=authorization_code&"));
        let verifier = query(&format!("?{form}"), "code_verifier");
        let digest = <sha2::Sha256 as sha2::Digest>::digest(verifier.as_bytes());
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest),
            challenge
        );
        (
            200,
            json!({
                "access_token": fake_jwt(&json!({ "sub": "sub-1", "username": "alice" })),
                "id_token": id_token(&nonce),
                "refresh_token": "refresh-oauth",
                "expires_in": 3600,
            }),
        )
    });
    let link = format!("myapp://signin/?code=abc&state={state}");
    let user = h.auth.handle_redirect(&link).await.unwrap();
    assert_eq!(user.username, "alice");
    assert!(h.net.drained());

    h.net.expect(REVOKE, |_| (200, json!({})));
    h.auth
        .sign_out_with(SignOutOptions::default())
        .await
        .unwrap();
    let opened = browser.0.borrow().clone();
    assert!(opened.len() == 1 && opened[0].contains("/logout?client_id="));
    assert_eq!(
        h.auth.handle_redirect(&link).await.unwrap_err().code,
        NO_PENDING_SIGN_IN
    );
}

#[tokio::test]
async fn a_second_hosted_sign_in_replaces_the_first() {
    enter_runtime!();
    let mut h = harness_with(oauth_outputs(), Arc::new(Device::default()));
    let browser = Rc::new(Links::default());
    h.auth = h.auth.with_browser(browser.clone());
    let mut first = Box::pin(
        h.auth
            .sign_in_with_redirect(SignInWithRedirectOptions::default()),
    );
    assert!(poll_once(&mut first).await.is_none());
    let mut second = Box::pin(
        h.auth
            .sign_in_with_redirect(SignInWithRedirectOptions::default()),
    );
    assert!(poll_once(&mut second).await.is_none());

    let older = poll_once(&mut first).await.expect("the older sign-in ends");
    let error = older.unwrap_err();
    assert_eq!(error.code, OAUTH_FAILED);
    assert_eq!(error.message, "a newer sign-in replaced this one");

    let url = browser.opened.borrow()[1].clone();
    let nonce = query(&url, "nonce");
    h.net.expect(TOKEN_URL, move |_| {
        (
            200,
            json!({
                "access_token": fake_jwt(&json!({ "sub": "sub-1", "username": "alice" })),
                "id_token": id_token(&nonce),
                "refresh_token": "refresh-oauth",
                "expires_in": 3600,
            }),
        )
    });
    browser.deliver(&format!(
        "myapp://signin/?code=abc&state={}",
        query(&url, "state")
    ));
    assert_eq!(second.await.unwrap().unwrap().username, "alice");
    assert!(h.net.drained());
}

#[tokio::test]
async fn a_token_with_another_nonce_signs_no_one_in() {
    enter_runtime!();
    let h = harness_with(oauth_outputs(), Arc::new(Device::default()));
    let url = h
        .auth
        .authorize_url(&SignInWithRedirectOptions::default())
        .await
        .unwrap();
    h.net.expect(TOKEN_URL, |_| {
        (
            200,
            json!({
                "access_token": fake_jwt(&json!({ "sub": "sub-1" })),
                "id_token": id_token("someone-elses"),
                "refresh_token": "refresh-oauth",
                "expires_in": 3600,
            }),
        )
    });
    let link = format!("myapp://signin/?code=abc&state={}", query(&url, "state"));
    assert_eq!(
        h.auth.handle_redirect(&link).await.unwrap_err().code,
        OAUTH_FAILED
    );
    assert_eq!(h.auth.current_user(), None);
}

#[tokio::test]
async fn a_remembered_device_answers_device_srp() {
    enter_runtime!();
    let h = harness(false, false);
    let filled = |len: usize| {
        let mut bytes = vec![0_u8; len];
        Fixed.fill(&mut bytes).unwrap();
        bytes
    };
    let server = Arc::new(Server::new(
        "group-1",
        "device-1",
        &STANDARD.encode(filled(40)),
        &filled(16),
        &[13; 32],
    ));
    let mut first = tokens("sub-1", "alice", Some("refresh-1"));
    first["AuthenticationResult"]["NewDeviceMetadata"] =
        json!({ "DeviceKey": "device-1", "DeviceGroupKey": "group-1" });
    expect_srp(&h.net, "Passw0rd!", Some((200, first)));
    let confirmed = Arc::clone(&server);
    h.net.expect(
        "AWSCognitoIdentityProviderService.ConfirmDevice",
        move |body| {
            assert_eq!(body["DeviceKey"], "device-1");
            assert_eq!(
                body["DeviceSecretVerifierConfig"]["PasswordVerifier"],
                STANDARD.encode(bytes_of(&confirmed.verifier))
            );
            (200, json!({}))
        },
    );
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    h.net.expect(REVOKE, |_| (200, json!({})));
    h.auth
        .sign_out_with(SignOutOptions::default())
        .await
        .unwrap();

    expect_srp(
        &h.net,
        "Passw0rd!",
        Some((
            200,
            json!({ "ChallengeName": "DEVICE_SRP_AUTH", "Session": "s1" }),
        )),
    );
    let srp_a = Arc::new(Mutex::new(String::new()));
    let (seen_a, first_server) = (Arc::clone(&srp_a), Arc::clone(&server));
    h.net.expect(RESPOND, move |body| {
        assert_eq!(body["ChallengeName"], "DEVICE_SRP_AUTH");
        let responses = &body["ChallengeResponses"];
        assert_eq!(responses["DEVICE_KEY"], "device-1");
        *seen_a.lock().unwrap() = responses["SRP_A"].as_str().unwrap().to_owned();
        (
            200,
            json!({
                "ChallengeName": "DEVICE_PASSWORD_VERIFIER",
                "ChallengeParameters": {
                    "SALT": first_server.salt.to_str_radix(16),
                    "SRP_B": first_server.big_b.to_str_radix(16),
                    "SECRET_BLOCK": STANDARD.encode(b"device block"),
                },
            }),
        )
    });
    h.net.expect(RESPOND, move |body| {
        assert_eq!(body["ChallengeName"], "DEVICE_PASSWORD_VERIFIER");
        let responses = &body["ChallengeResponses"];
        assert_eq!(
            responses["PASSWORD_CLAIM_SIGNATURE"],
            server.expected_signature(
                &srp_a.lock().unwrap(),
                responses["PASSWORD_CLAIM_SECRET_BLOCK"].as_str().unwrap(),
                responses["TIMESTAMP"].as_str().unwrap(),
            )
        );
        (200, tokens("sub-1", "alice", Some("refresh-2")))
    });
    h.auth.sign_in("alice", "Passw0rd!").await.unwrap();
    assert!(h.net.drained());
}
