use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::{Future, poll_fn},
    pin::pin,
    rc::Rc,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll, Waker},
    time::Duration,
};

use nsh_core::prelude::Owner;
use nsh_core::websocket::{
    WebSocketData, WebSocketEvent, WebSocketRequest, WebSocketTask, WebSocketTransport,
};

use crate::{
    error::{AmplifyError, NETWORK},
    session::LocalFuture,
    transport::{now_unix_ms, with_timeout},
};

const CONNECT_TIMEOUT_MS: u64 = 15_000;
const ABNORMAL_CLOSURE: u16 = 1006;

pub trait Socket {
    fn connect(
        &self,
        url: String,
        protocols: Vec<String>,
    ) -> LocalFuture<'static, Result<Box<dyn SocketConnection>, AmplifyError>>;
}

pub trait SocketConnection {
    fn send(&mut self, text: String) -> LocalFuture<'_, Result<(), AmplifyError>>;
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<String, u16>>;
    fn close(&mut self, code: u16, reason: String) -> LocalFuture<'_, ()>;
}

pub type Spawner = Rc<dyn Fn(LocalFuture<'static, ()>)>;

pub fn nsh_spawner() -> Spawner {
    unowned(|task| {
        nsh_core::prelude::spawn(task);
    })
}

/// NSH ends a task with the owner it was spawned under, but the socket is shared by every
/// subscriber and ends by itself when it closes or goes idle.
fn unowned(spawn: impl Fn(LocalFuture<'static, ()>) + 'static) -> Spawner {
    Rc::new(move |task| Owner::detached().run(|| spawn(task)))
}

#[cfg(test)]
mod spawner_tests {
    use std::{cell::Cell, rc::Rc};

    use nsh_core::element::{Runtime, create_root};
    use nsh_core::prelude::cleanup;

    use super::unowned;

    #[test]
    fn a_task_outlives_every_screen_that_needed_it() {
        let runtime = Runtime::default();
        let _entered = runtime.enter();
        let ended = Rc::new(Cell::new(0));
        let count = Rc::clone(&ended);
        let spawner = unowned(move |_task| {
            let count = Rc::clone(&count);
            cleanup(move || count.set(count.get() + 1));
        });
        let (first_screen, ()) = create_root(|| ());
        let (second_screen, ()) = create_root(|| ());
        first_screen.run(|| spawner(Box::pin(async {})));
        second_screen.run(|| spawner(Box::pin(async {})));
        first_screen.dispose();
        second_screen.dispose();
        assert_eq!(ended.get(), 0);
    }
}

pub enum Step<E> {
    Send(String),
    Close { code: u16, reason: String },
    Emit(E),
}

pub trait Protocol {
    type Event;
    fn opened(&mut self) -> Vec<Step<Self::Event>>;
    fn received(&mut self, text: &str, unix_ms: i64) -> Vec<Step<Self::Event>>;
    fn tick(&mut self, unix_ms: i64) -> Vec<Step<Self::Event>>;
    fn closed(&mut self, code: u16) -> Vec<Step<Self::Event>>;
    fn shut(&mut self) -> Vec<Step<Self::Event>>;
    fn next_deadline(&self) -> Option<i64>;
    fn is_closed(&self) -> bool;
    fn is_idle(&self) -> bool;
}

enum Out {
    Send(String),
    Close(u16, String),
}

type Dispatch<E> = Box<dyn Fn(Vec<E>)>;

pub struct Link<P: Protocol> {
    protocol: RefCell<P>,
    outbox: RefCell<VecDeque<Out>>,
    waker: Cell<Option<Waker>>,
    dispatch: RefCell<Option<Dispatch<P::Event>>>,
}

impl<P: Protocol + 'static> Link<P> {
    pub fn new(protocol: P, dispatch: impl Fn(Vec<P::Event>) + 'static) -> Rc<Self> {
        Rc::new(Self {
            protocol: RefCell::new(protocol),
            outbox: RefCell::new(VecDeque::new()),
            waker: Cell::new(None),
            dispatch: RefCell::new(Some(Box::new(dispatch))),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.protocol.borrow().is_closed()
    }

    pub fn with<T>(&self, act: impl FnOnce(&mut P) -> T) -> T {
        act(&mut self.protocol.borrow_mut())
    }

    pub fn apply(&self, act: impl FnOnce(&mut P) -> Vec<Step<P::Event>>) {
        let steps = act(&mut self.protocol.borrow_mut());
        let mut events = Vec::new();
        for step in steps {
            match step {
                Step::Send(text) => self.outbox.borrow_mut().push_back(Out::Send(text)),
                Step::Close { code, reason } => {
                    self.outbox.borrow_mut().push_back(Out::Close(code, reason))
                }
                Step::Emit(event) => events.push(event),
            }
        }
        if !events.is_empty()
            && let Some(dispatch) = self.dispatch.borrow().as_ref()
        {
            dispatch(events);
        }
        let idle = {
            let protocol = self.protocol.borrow();
            !protocol.is_closed() && protocol.is_idle()
        };
        if idle {
            self.apply(P::shut);
        }
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    pub async fn run(self: Rc<Self>, socket: Rc<dyn Socket>, url: String, protocols: Vec<String>) {
        let connect = socket.connect(url, protocols);
        let connected = with_timeout(connect, CONNECT_TIMEOUT_MS).await;
        let Ok(mut connection) = connected else {
            self.apply(|protocol| protocol.closed(ABNORMAL_CLOSURE));
            return;
        };
        if !self.is_closed() {
            self.apply(P::opened);
        }
        loop {
            loop {
                let next = self.outbox.borrow_mut().pop_front();
                match next {
                    Some(Out::Send(text)) => {
                        if connection.send(text).await.is_err() {
                            self.apply(|protocol| protocol.closed(ABNORMAL_CLOSURE));
                        }
                    }
                    Some(Out::Close(code, reason)) => {
                        connection.close(code, reason).await;
                        return;
                    }
                    None => break,
                }
            }
            if self.is_closed() {
                connection.close(1000, "closed".to_owned()).await;
                return;
            }
            let deadline = self.protocol.borrow().next_deadline();
            match self.wait(connection.as_mut(), deadline).await {
                Woken::Command => {}
                Woken::Deadline => self.apply(|protocol| protocol.tick(now_unix_ms())),
                Woken::Message(Ok(text)) => {
                    self.apply(|protocol| protocol.received(&text, now_unix_ms()));
                }
                Woken::Message(Err(code)) => self.apply(|protocol| protocol.closed(code)),
            }
        }
    }

    async fn wait(&self, connection: &mut dyn SocketConnection, deadline: Option<i64>) -> Woken {
        let millis = deadline.map_or(i64::from(i32::MAX), |at| at - now_unix_ms());
        let millis = u64::try_from(millis.clamp(0, i64::from(i32::MAX))).unwrap_or(0);
        let mut timer = pin!(nsh_core::prelude::timer(Duration::from_millis(millis)));
        poll_fn(|cx| {
            if !self.outbox.borrow().is_empty() {
                return Poll::Ready(Woken::Command);
            }
            self.waker.set(Some(cx.waker().clone()));
            if let Poll::Ready(message) = connection.poll_next(cx) {
                return Poll::Ready(Woken::Message(message));
            }
            timer.as_mut().poll(cx).map(|_| Woken::Deadline)
        })
        .await
    }

    pub fn detach(&self) {
        self.dispatch.borrow_mut().take();
    }
}

enum Woken {
    Command,
    Deadline,
    Message(Result<String, u16>),
}

#[cfg(all(feature = "native-socket", not(target_arch = "wasm32")))]
mod native {
    use std::{
        sync::Arc,
        task::{Context, Poll},
    };

    use futures_util::{SinkExt, StreamExt};
    use rustls::{ClientConfig, RootCertStore, crypto::CryptoProvider};
    use tokio::net::TcpStream;
    use tokio_tungstenite::{
        Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
        tungstenite::{
            Message,
            client::IntoClientRequest,
            http::HeaderValue,
            protocol::{CloseFrame, frame::coding::CloseCode},
        },
    };

    use super::{ABNORMAL_CLOSURE, Socket, SocketConnection};
    use crate::{
        error::{AmplifyError, INVALID_ARGUMENT, NETWORK},
        session::LocalFuture,
        transport::with_timeout,
    };

    pub struct NativeSocket {
        provider: Arc<CryptoProvider>,
    }

    impl NativeSocket {
        pub fn new() -> Result<Self, AmplifyError> {
            CryptoProvider::get_default()
                .cloned()
                .map(Self::with_provider)
                .ok_or_else(|| {
                    AmplifyError::new(
                        INVALID_ARGUMENT,
                        "no rustls CryptoProvider is installed; call CryptoProvider::install_default or use NativeSocket::with_provider",
                    )
                })
        }

        pub fn with_provider(provider: Arc<CryptoProvider>) -> Self {
            Self { provider }
        }

        pub(super) fn connector(&self, url: &str) -> Result<Connector, AmplifyError> {
            if url.starts_with("ws://") {
                return Ok(Connector::Plain);
            }
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = ClientConfig::builder_with_provider(Arc::clone(&self.provider))
                .with_safe_default_protocol_versions()
                .map_err(|_| {
                    AmplifyError::new(INVALID_ARGUMENT, "the crypto provider has no TLS version")
                })?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Connector::Rustls(Arc::new(config)))
        }
    }

    impl Socket for NativeSocket {
        fn connect(
            &self,
            url: String,
            protocols: Vec<String>,
        ) -> LocalFuture<'static, Result<Box<dyn SocketConnection>, AmplifyError>> {
            let connector = self.connector(&url);
            Box::pin(async move {
                let invalid = || AmplifyError::new(INVALID_ARGUMENT, "the socket URL is invalid");
                let mut request = url.into_client_request().map_err(|_| invalid())?;
                if !protocols.is_empty() {
                    let value =
                        HeaderValue::from_str(&protocols.join(", ")).map_err(|_| invalid())?;
                    request
                        .headers_mut()
                        .insert("Sec-WebSocket-Protocol", value);
                }
                let (stream, _) =
                    connect_async_tls_with_config(request, None, false, Some(connector?))
                        .await
                        .map_err(|_| AmplifyError::new(NETWORK, "the WebSocket did not open"))?;
                Ok(Box::new(Stream(stream)) as Box<dyn SocketConnection>)
            })
        }
    }

    struct Stream(WebSocketStream<MaybeTlsStream<TcpStream>>);

    impl SocketConnection for Stream {
        fn send(&mut self, text: String) -> LocalFuture<'_, Result<(), AmplifyError>> {
            Box::pin(async move {
                self.0
                    .send(Message::text(text))
                    .await
                    .map_err(|_| AmplifyError::new(NETWORK, "the WebSocket could not send"))
            })
        }

        fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<String, u16>> {
            loop {
                return match self.0.poll_next_unpin(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Some(Ok(Message::Text(text)))) => {
                        Poll::Ready(Ok(text.as_str().to_owned()))
                    }
                    Poll::Ready(Some(Ok(Message::Close(frame)))) => Poll::Ready(Err(
                        frame.map_or(ABNORMAL_CLOSURE, |frame| u16::from(frame.code))
                    )),
                    Poll::Ready(Some(Ok(_))) => continue,
                    Poll::Ready(Some(Err(_)) | None) => Poll::Ready(Err(ABNORMAL_CLOSURE)),
                };
            }
        }

        fn close(&mut self, code: u16, reason: String) -> LocalFuture<'_, ()> {
            Box::pin(async move {
                let frame = CloseFrame {
                    code: CloseCode::from(code),
                    reason: reason.into(),
                };
                let closing = async {
                    let _ = self.0.close(Some(frame)).await;
                    Ok(())
                };
                let _ = with_timeout(closing, 5_000).await;
            })
        }
    }
}

#[cfg(all(feature = "native-socket", not(target_arch = "wasm32")))]
pub use native::NativeSocket;

#[cfg(all(test, feature = "native-socket", not(target_arch = "wasm32")))]
mod native_tests {
    use std::{future::poll_fn, sync::Arc};

    use futures_util::{SinkExt, StreamExt};
    use rustls::{
        crypto::{
            CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom, WebPkiSupportedAlgorithms,
        },
        pki_types::PrivateKeyDer,
        sign::SigningKey,
    };

    use super::{NativeSocket, Socket};
    use crate::error::INVALID_ARGUMENT;

    #[derive(Debug)]
    struct Unused;

    impl SecureRandom for Unused {
        fn fill(&self, _: &mut [u8]) -> Result<(), GetRandomFailed> {
            Err(GetRandomFailed)
        }
    }

    impl KeyProvider for Unused {
        fn load_private_key(
            &self,
            _: PrivateKeyDer<'static>,
        ) -> Result<Arc<dyn SigningKey>, rustls::Error> {
            Err(rustls::Error::General(String::new()))
        }
    }

    fn without_tls() -> NativeSocket {
        NativeSocket::with_provider(Arc::new(CryptoProvider {
            cipher_suites: Vec::new(),
            kx_groups: Vec::new(),
            signature_verification_algorithms: WebPkiSupportedAlgorithms {
                all: &[],
                mapping: &[],
            },
            secure_random: &Unused,
            key_provider: &Unused,
        }))
    }

    #[tokio::test]
    async fn the_native_socket_sends_and_receives_over_a_real_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let message = socket.next().await.unwrap().unwrap();
            socket.send(message).await.unwrap();
            let _ = socket.close(None).await;
        };
        let client = async {
            let mut socket = without_tls().connect(url, Vec::new()).await.unwrap();
            socket.send("hello".to_owned()).await.unwrap();
            let echo = poll_fn(|cx| socket.poll_next(cx)).await;
            assert_eq!(echo, Ok("hello".to_owned()));
            assert!(poll_fn(|cx| socket.poll_next(cx)).await.is_err());
        };
        tokio::join!(server, client);
    }

    #[test]
    fn a_new_socket_names_the_missing_crypto_provider() {
        let Err(error) = NativeSocket::new() else {
            panic!("no test installs a crypto provider");
        };
        assert_eq!(error.code, INVALID_ARGUMENT);
        assert!(
            error.message.contains("CryptoProvider"),
            "{}",
            error.message
        );
    }
}

#[derive(Default)]
struct Inbox {
    opened: bool,
    closed: Option<u16>,
    messages: VecDeque<String>,
    waker: Option<Waker>,
}

fn locked(inbox: &Mutex<Inbox>) -> std::sync::MutexGuard<'_, Inbox> {
    inbox.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct TransportSocket(pub Arc<dyn WebSocketTransport>);

impl Socket for TransportSocket {
    fn connect(
        &self,
        url: String,
        protocols: Vec<String>,
    ) -> LocalFuture<'static, Result<Box<dyn SocketConnection>, AmplifyError>> {
        let transport = Arc::clone(&self.0);
        Box::pin(async move {
            let inbox = Arc::new(Mutex::new(Inbox::default()));
            let events = Arc::clone(&inbox);
            let request = WebSocketRequest {
                url,
                protocols,
                headers: Vec::new(),
            };
            let task = transport
                .connect(
                    request,
                    Box::new(move |event| {
                        let waker = {
                            let mut inbox = locked(&events);
                            match event {
                                WebSocketEvent::Open { .. } => inbox.opened = true,
                                WebSocketEvent::Message(WebSocketData::Text(text)) => {
                                    inbox.messages.push_back(text.to_string());
                                }
                                WebSocketEvent::Close { code, .. } => inbox.closed = Some(code),
                                WebSocketEvent::Error(_) => {
                                    inbox.closed.get_or_insert(ABNORMAL_CLOSURE);
                                }
                                WebSocketEvent::Message(_) => {}
                            }
                            inbox.waker.take()
                        };
                        if let Some(waker) = waker {
                            waker.wake();
                        }
                    }),
                )
                .map_err(|_| AmplifyError::new(NETWORK, "the WebSocket could not start"))?;
            poll_fn(|cx| {
                let mut inbox = locked(&inbox);
                if inbox.closed.is_some() {
                    return Poll::Ready(Err(AmplifyError::new(
                        NETWORK,
                        "the WebSocket did not open",
                    )));
                }
                if inbox.opened {
                    return Poll::Ready(Ok(()));
                }
                inbox.waker = Some(cx.waker().clone());
                Poll::Pending
            })
            .await?;
            Ok(Box::new(TransportConnection { task, inbox }) as Box<dyn SocketConnection>)
        })
    }
}

struct TransportConnection {
    task: Box<dyn WebSocketTask>,
    inbox: Arc<Mutex<Inbox>>,
}

impl SocketConnection for TransportConnection {
    fn send(&mut self, text: String) -> LocalFuture<'_, Result<(), AmplifyError>> {
        let sent = self
            .task
            .send(WebSocketData::Text(text))
            .map_err(|_| AmplifyError::new(NETWORK, "the WebSocket could not send"));
        Box::pin(async move { sent })
    }

    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<String, u16>> {
        let mut inbox = locked(&self.inbox);
        if let Some(text) = inbox.messages.pop_front() {
            return Poll::Ready(Ok(text));
        }
        if let Some(code) = inbox.closed {
            return Poll::Ready(Err(code));
        }
        inbox.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn close(&mut self, code: u16, reason: String) -> LocalFuture<'_, ()> {
        let _ = self.task.close(code, &reason);
        Box::pin(async {})
    }
}
