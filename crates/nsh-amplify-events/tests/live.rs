use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use nsh_amplify_core::{
    AmplifyError, HttpRequest, HttpResponse, LocalFuture, ProviderSession, RetryPolicy,
    SessionProvider,
    socket::{Socket, SocketConnection},
};
use nsh_amplify_events::{
    AuthMode, Authorization, ChannelHandlers, EventsClient, EventsConfig, EventsRealtime,
    ReconnectOptions,
};
use nsh_core::platform::HttpHead;
use serde_json::{Value, json};

#[derive(Default)]
struct Server {
    incoming: RefCell<VecDeque<Result<String, u16>>>,
    waker: Cell<Option<Waker>>,
    connects: Cell<u32>,
    closes: Cell<u32>,
}

impl Server {
    fn push(&self, frame: Result<Value, u16>) {
        self.incoming
            .borrow_mut()
            .push_back(frame.map(|value| value.to_string()));
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

struct FakeSocket(Rc<Server>);

struct FakeConnection(Rc<Server>);

impl Socket for FakeSocket {
    fn connect(
        &self,
        _url: String,
        _protocols: Vec<String>,
    ) -> LocalFuture<'static, Result<Box<dyn SocketConnection>, AmplifyError>> {
        let server = Rc::clone(&self.0);
        Box::pin(async move {
            server.connects.set(server.connects.get() + 1);
            server.incoming.borrow_mut().clear();
            Ok(Box::new(FakeConnection(server)) as Box<dyn SocketConnection>)
        })
    }
}

impl SocketConnection for FakeConnection {
    fn send(&mut self, text: String) -> LocalFuture<'_, Result<(), AmplifyError>> {
        let frame: Value = serde_json::from_str(&text).unwrap();
        let id = frame["id"].clone();
        match frame["type"].as_str().unwrap() {
            "connection_init" => self.0.push(Ok(json!({ "type": "connection_ack" }))),
            "subscribe" => {
                self.0
                    .push(Ok(json!({ "type": "subscribe_success", "id": id })));
                self.0.push(Ok(
                    json!({ "type": "data", "id": id, "event": "{\"n\":1}" }),
                ));
            }
            "publish" => self.0.push(Ok(json!({
                "type": "publish_success",
                "id": id,
                "successful": [{ "identifier": "e1", "index": 0 }],
                "failed": [],
            }))),
            _ => {}
        }
        Box::pin(async { Ok(()) })
    }

    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<String, u16>> {
        match self.0.incoming.borrow_mut().pop_front() {
            Some(frame) => Poll::Ready(frame),
            None => {
                self.0.waker.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        }
    }

    fn close(&mut self, _code: u16, _reason: String) -> LocalFuture<'_, ()> {
        self.0.closes.set(self.0.closes.get() + 1);
        Box::pin(async {})
    }
}

fn client() -> EventsClient {
    EventsClient::new(EventsConfig {
        url: "https://abc.appsync-api.us-east-1.amazonaws.com/event".into(),
        region: "us-east-1".into(),
        api_key: Some("da2-fakefixturekey".into()),
        default_auth_mode: AuthMode::ApiKey,
    })
    .unwrap()
}

fn realtime(server: &Rc<Server>) -> EventsRealtime {
    EventsRealtime::new(client(), Rc::new(FakeSocket(Rc::clone(server))))
        .with_spawner(Rc::new(|task| {
            tokio::task::spawn_local(task);
        }))
        .with_reconnect(Some(ReconnectOptions {
            attempts: 3,
            base_delay_ms: 1,
            max_delay_ms: 60_000,
        }))
}

async fn until(done: impl Fn() -> bool) {
    for _ in 0..400 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the condition never held");
}

#[tokio::test]
async fn a_dropped_socket_subscribes_again_and_close_ends_it() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let server = Rc::new(Server::default());
            let realtime = realtime(&server);
            let events = Rc::new(RefCell::new(Vec::new()));
            let (ready, reconnects) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
            let (seen, readied, retried) = (
                Rc::clone(&events),
                Rc::clone(&ready),
                Rc::clone(&reconnects),
            );
            let handlers = ChannelHandlers::new(move |event| seen.borrow_mut().push(event))
                .with_ready(move || readied.set(readied.get() + 1))
                .with_reconnecting(move |_| retried.set(retried.get() + 1));
            let auth = client().api_key().unwrap();
            realtime.subscribe("default/a", &auth, handlers).unwrap();
            until(|| events.borrow().len() == 1).await;
            assert_eq!(events.borrow()[0], json!({ "n": 1 }));

            server.push(Err(1006));
            until(|| events.borrow().len() == 2).await;
            assert_eq!(server.connects.get(), 2);
            assert_eq!((ready.get(), reconnects.get()), (2, 1));

            realtime.close();
            until(|| server.closes.get() == 1).await;
        })
        .await;
}

#[tokio::test]
async fn a_publish_over_the_socket_resolves_and_the_idle_socket_closes() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let server = Rc::new(Server::default());
            let realtime = realtime(&server);
            let auth = client().api_key().unwrap();
            let result = realtime
                .publish_realtime("default/a", &[json!(1)], &auth)
                .await
                .unwrap();
            assert_eq!(result.successful[0].identifier, "e1");
            until(|| server.closes.get() == 1).await;
        })
        .await;
}

struct SignedIn;

impl SessionProvider for SignedIn {
    fn provider_session(
        &self,
        _force_refresh: bool,
    ) -> LocalFuture<'_, Result<ProviderSession, AmplifyError>> {
        Box::pin(async {
            Ok(ProviderSession {
                access_token: Some("access-from-auth".into()),
                ..ProviderSession::default()
            })
        })
    }
}

fn answer(status: u16) -> HttpResponse {
    HttpResponse {
        head: HttpHead {
            status,
            ..HttpHead::default()
        },
        body: json!({ "successful": [], "failed": [] })
            .to_string()
            .into_bytes(),
    }
}

#[tokio::test]
async fn publish_takes_its_token_from_auth_and_retries_throttling() {
    let seen: Rc<RefCell<Vec<HttpRequest>>> = Rc::default();
    let log = Rc::clone(&seen);
    let client = client()
        .with_auth(Rc::new(SignedIn))
        .with_retry(RetryPolicy {
            max_attempts: 3,
            base_delay_ms: 1,
            max_delay_ms: 2,
        })
        .with_transport(Rc::new(move |request| {
            log.borrow_mut().push(request);
            let status = if log.borrow().len() == 1 { 429 } else { 200 };
            Box::pin(async move { Ok(answer(status)) })
        }));
    client
        .publish_with_auth("default/a", &[json!(1)], Some(AuthMode::UserPool))
        .await
        .unwrap();
    assert_eq!(seen.borrow().len(), 2);
    assert!(
        seen.borrow()[0]
            .headers
            .iter()
            .any(|(name, value)| name == "authorization" && value == "access-from-auth")
    );
    let by_default = client.authorization(None).await.unwrap();
    assert_eq!(
        by_default,
        Authorization::ApiKey("da2-fakefixturekey".into())
    );
}

#[tokio::test]
async fn a_publish_that_never_answers_times_out() {
    let client = client()
        .with_request_timeout(20)
        .with_transport(Rc::new(|_| Box::pin(std::future::pending())));
    let auth = client.api_key().unwrap();
    let error = client
        .publish("default/a", &[json!(1)], &auth)
        .await
        .unwrap_err();
    assert_eq!(error.code, "core/timeout");
}
