use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::{Rc, Weak},
    time::Duration,
};

use nsh_amplify_core::{
    AmplifyError, LocalFuture, now_unix_ms,
    socket::{Link, Protocol, Socket, Spawner, Step, nsh_spawner},
    with_timeout,
};
use serde_json::Value;
use tokio::sync::oneshot;

use crate::{
    auth::Authorization,
    client::EventsClient,
    endpoint::connect_request,
    error::{CONNECTION_CLOSED, CONNECTION_LOST, TIMEOUT},
    publish::PublishResult,
    realtime::{Action, EventsConnection, EventsEvent},
};

const REFRESH_AUTH_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectOptions {
    pub attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for ReconnectOptions {
    fn default() -> Self {
        Self {
            attempts: 10,
            base_delay_ms: 1_000,
            max_delay_ms: 30_000,
        }
    }
}

impl ReconnectOptions {
    fn backoff_ms(&self, attempt: u32) -> u64 {
        let ceiling = self
            .base_delay_ms
            .saturating_mul(1_u64 << attempt.saturating_sub(1).min(32))
            .min(self.max_delay_ms);
        let jitter = now_unix_ms().unsigned_abs() % (ceiling / 2 + 1);
        ceiling / 2 + jitter
    }
}

type Callback<T> = Box<dyn Fn(T)>;

pub struct ChannelHandlers {
    next: Callback<Value>,
    ready: Option<Callback<()>>,
    reconnecting: Option<Callback<AmplifyError>>,
    error: Option<Callback<AmplifyError>>,
}

impl ChannelHandlers {
    pub fn new(next: impl Fn(Value) + 'static) -> Self {
        Self {
            next: Box::new(next),
            ready: None,
            reconnecting: None,
            error: None,
        }
    }

    pub fn with_ready(mut self, ready: impl Fn() + 'static) -> Self {
        self.ready = Some(Box::new(move |()| ready()));
        self
    }

    pub fn with_reconnecting(mut self, reconnecting: impl Fn(AmplifyError) + 'static) -> Self {
        self.reconnecting = Some(Box::new(reconnecting));
        self
    }

    pub fn with_error(mut self, error: impl Fn(AmplifyError) + 'static) -> Self {
        self.error = Some(Box::new(error));
        self
    }
}

pub type RefreshAuth = Rc<dyn Fn() -> LocalFuture<'static, Result<Authorization, AmplifyError>>>;

struct Channel {
    name: String,
    auth: Authorization,
    handlers: Rc<ChannelHandlers>,
    refresh: Option<RefreshAuth>,
    established: bool,
    ready_at: Option<i64>,
    attempts: u32,
}

type Reply = oneshot::Sender<Result<PublishResult, AmplifyError>>;

struct Inner {
    client: EventsClient,
    socket: Rc<dyn Socket>,
    spawner: RefCell<Spawner>,
    reconnect: Cell<Option<ReconnectOptions>>,
    link: RefCell<Option<Rc<Link<EventsConnection>>>>,
    channels: RefCell<HashMap<String, Channel>>,
    publishes: RefCell<HashMap<String, Reply>>,
    counter: Cell<u64>,
}

pub struct EventsRealtime {
    inner: Rc<Inner>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventsSubscription {
    pub id: String,
}

fn steps(actions: Vec<Action>) -> Vec<Step<EventsEvent>> {
    actions
        .into_iter()
        .map(|action| match action {
            Action::Send(text) => Step::Send(text),
            Action::Close { code, reason } => Step::Close { code, reason },
            Action::Emit(event) => Step::Emit(event),
        })
        .collect()
}

impl Protocol for EventsConnection {
    type Event = EventsEvent;

    fn opened(&mut self) -> Vec<Step<EventsEvent>> {
        steps(EventsConnection::opened(self))
    }

    fn received(&mut self, text: &str, unix_ms: i64) -> Vec<Step<EventsEvent>> {
        steps(EventsConnection::received(self, text, unix_ms))
    }

    fn tick(&mut self, unix_ms: i64) -> Vec<Step<EventsEvent>> {
        steps(EventsConnection::tick(self, unix_ms))
    }

    fn closed(&mut self, code: u16) -> Vec<Step<EventsEvent>> {
        steps(EventsConnection::closed(self, code))
    }

    fn shut(&mut self) -> Vec<Step<EventsEvent>> {
        steps(EventsConnection::close(self))
    }

    fn next_deadline(&self) -> Option<i64> {
        EventsConnection::next_deadline(self)
    }

    fn is_closed(&self) -> bool {
        EventsConnection::is_closed(self)
    }

    fn is_idle(&self) -> bool {
        !self.has_operations()
    }
}

impl EventsRealtime {
    pub fn new(client: EventsClient, socket: Rc<dyn Socket>) -> Self {
        Self {
            inner: Rc::new(Inner {
                client,
                socket,
                spawner: RefCell::new(nsh_spawner()),
                reconnect: Cell::new(Some(ReconnectOptions::default())),
                link: RefCell::new(None),
                channels: RefCell::new(HashMap::new()),
                publishes: RefCell::new(HashMap::new()),
                counter: Cell::new(0),
            }),
        }
    }

    pub fn with_spawner(self, spawner: Spawner) -> Self {
        self.inner.spawner.replace(spawner);
        self
    }

    pub fn with_reconnect(self, reconnect: Option<ReconnectOptions>) -> Self {
        self.inner.reconnect.set(reconnect);
        self
    }

    pub fn subscribe(
        &self,
        channel: &str,
        auth: &Authorization,
        handlers: ChannelHandlers,
    ) -> Result<EventsSubscription, AmplifyError> {
        let refresh = self.inner.client.refresher(auth.mode());
        self.subscribe_with(channel, auth, handlers, refresh)
    }

    pub fn subscribe_with(
        &self,
        channel: &str,
        auth: &Authorization,
        handlers: ChannelHandlers,
        refresh: Option<RefreshAuth>,
    ) -> Result<EventsSubscription, AmplifyError> {
        let id = self.inner.next_id("sub");
        self.inner.channels.borrow_mut().insert(
            id.clone(),
            Channel {
                name: channel.to_owned(),
                auth: auth.clone(),
                handlers: Rc::new(handlers),
                refresh,
                established: false,
                ready_at: None,
                attempts: 0,
            },
        );
        if let Err(error) = Inner::start(&self.inner, &id) {
            self.inner.channels.borrow_mut().remove(&id);
            return Err(error);
        }
        Ok(EventsSubscription { id })
    }

    pub fn unsubscribe(&self, subscription: &EventsSubscription) {
        let known = self.inner.channels.borrow_mut().remove(&subscription.id);
        let link = self.inner.link.borrow().clone();
        if let (Some(_), Some(link)) = (known, link) {
            let actions = link.with(|conn| conn.unsubscribe(&subscription.id));
            link.apply(|_| steps(actions));
        }
    }

    pub async fn publish_realtime(
        &self,
        channel: &str,
        events: &[Value],
        auth: &Authorization,
    ) -> Result<PublishResult, AmplifyError> {
        let id = self.inner.next_id("pub");
        let (reply, answer) = oneshot::channel();
        self.inner.publishes.borrow_mut().insert(id.clone(), reply);
        let started = Inner::attach(&self.inner, auth, |conn, now| {
            conn.publish(&id, channel, events, auth, now)
        });
        if let Err(error) = started {
            self.inner.publishes.borrow_mut().remove(&id);
            return Err(error);
        }
        answer.await.unwrap_or_else(|_| Err(closed_early()))
    }

    pub fn close(&self) {
        self.inner.channels.borrow_mut().clear();
        let link = self.inner.link.borrow_mut().take();
        if let Some(link) = link {
            link.apply(Protocol::shut);
        }
        self.inner.publishes.borrow_mut().clear();
    }
}

impl Drop for EventsRealtime {
    fn drop(&mut self) {
        self.close();
    }
}

fn closed_early() -> AmplifyError {
    AmplifyError::new(
        CONNECTION_CLOSED,
        "the connection closed before the publish was answered",
    )
}

impl Inner {
    fn next_id(&self, kind: &str) -> String {
        self.counter.set(self.counter.get() + 1);
        format!("{kind}-{}", self.counter.get())
    }

    fn start(inner: &Rc<Self>, id: &str) -> Result<(), AmplifyError> {
        let Some((name, auth)) = inner
            .channels
            .borrow()
            .get(id)
            .map(|channel| (channel.name.clone(), channel.auth.clone()))
        else {
            return Ok(());
        };
        Self::attach(inner, &auth, |conn, now| {
            conn.subscribe(id, &name, &auth, now)
        })
    }

    fn attach(
        inner: &Rc<Self>,
        auth: &Authorization,
        start: impl FnOnce(&mut EventsConnection, i64) -> Result<Vec<Action>, AmplifyError>,
    ) -> Result<(), AmplifyError> {
        let now = now_unix_ms();
        let existing = inner.link.borrow().clone().filter(|link| !link.is_closed());
        if let Some(link) = existing {
            let actions = link.with(|conn| start(conn, now))?;
            link.apply(|_| steps(actions));
            return Ok(());
        }
        let endpoint = inner.client.endpoint().clone();
        let request = connect_request(&endpoint, auth, now)?;
        let mut conn = EventsConnection::new(endpoint, now);
        let actions = start(&mut conn, now)?;
        let weak: Weak<Self> = Rc::downgrade(inner);
        let link = Link::new(conn, move |events| {
            if let Some(inner) = weak.upgrade() {
                Self::dispatch(&inner, events);
            }
        });
        inner.link.replace(Some(Rc::clone(&link)));
        link.apply(|_| steps(actions));
        let task = link.run(Rc::clone(&inner.socket), request.url, request.protocols);
        let spawner = Rc::clone(&inner.spawner.borrow());
        spawner(Box::pin(task));
        Ok(())
    }

    fn dispatch(inner: &Rc<Self>, events: Vec<EventsEvent>) {
        let lost = events.iter().any(|event| {
            matches!(event, EventsEvent::Disconnected { error: Some(error) }
                if error.code == CONNECTION_LOST || error.code == TIMEOUT)
        });
        for event in events {
            match event {
                EventsEvent::Data { id, event } => {
                    if let Some(handlers) = inner.handlers(&id) {
                        (handlers.next)(event);
                    }
                }
                EventsEvent::Subscribed { id } => {
                    if let Some(channel) = inner.channels.borrow_mut().get_mut(&id) {
                        channel.established = true;
                        channel.ready_at = Some(now_unix_ms());
                    }
                    if let Some(handlers) = inner.handlers(&id)
                        && let Some(ready) = &handlers.ready
                    {
                        ready(());
                    }
                }
                EventsEvent::Published { id, result } => {
                    if let Some(reply) = inner.publishes.borrow_mut().remove(&id) {
                        let _ = reply.send(Ok(result));
                    }
                }
                EventsEvent::Failed { id, error } => {
                    if inner.channels.borrow().contains_key(&id)
                        && !(lost && Self::retry(inner, &id, &error))
                    {
                        inner.fail(&id, error.clone());
                    }
                    if let Some(reply) = inner.publishes.borrow_mut().remove(&id) {
                        let _ = reply.send(Err(error));
                    }
                }
                EventsEvent::Cancelled { id } => {
                    if let Some(reply) = inner.publishes.borrow_mut().remove(&id) {
                        let _ = reply.send(Err(closed_early()));
                    }
                }
                EventsEvent::Connected { .. } | EventsEvent::Disconnected { .. } => {}
            }
        }
    }

    fn handlers(&self, id: &str) -> Option<Rc<ChannelHandlers>> {
        self.channels
            .borrow()
            .get(id)
            .map(|channel| Rc::clone(&channel.handlers))
    }

    fn fail(&self, id: &str, error: AmplifyError) {
        let channel = self.channels.borrow_mut().remove(id);
        if let Some(report) = channel.as_ref().and_then(|c| c.handlers.error.as_ref()) {
            report(error);
        }
    }

    fn retry(inner: &Rc<Self>, id: &str, error: &AmplifyError) -> bool {
        let Some(policy) = inner.reconnect.get() else {
            return false;
        };
        let (attempt, handlers, refresh) = {
            let mut channels = inner.channels.borrow_mut();
            let Some(channel) = channels.get_mut(id) else {
                return false;
            };
            if !channel.established {
                return false;
            }
            if channel
                .ready_at
                .take()
                .is_some_and(|at| now_unix_ms() - at >= policy.max_delay_ms.cast_signed())
            {
                channel.attempts = 0;
            }
            if channel.attempts >= policy.attempts {
                return false;
            }
            channel.attempts += 1;
            (
                channel.attempts,
                Rc::clone(&channel.handlers),
                channel.refresh.clone(),
            )
        };
        let weak = Rc::downgrade(inner);
        let delay = Duration::from_millis(policy.backoff_ms(attempt));
        let channel = id.to_owned();
        let task: LocalFuture<'static, ()> = Box::pin(async move {
            nsh_core::prelude::timer(delay).await;
            Self::reopen(weak, channel, refresh).await;
        });
        let spawner = Rc::clone(&inner.spawner.borrow());
        spawner(task);
        if let Some(reconnecting) = &handlers.reconnecting {
            reconnecting(error.clone());
        }
        true
    }

    async fn reopen(weak: Weak<Self>, id: String, refresh: Option<RefreshAuth>) {
        let still_wanted = |inner: &Rc<Self>| inner.channels.borrow().contains_key(&id);
        if !weak.upgrade().is_some_and(|inner| still_wanted(&inner)) {
            return;
        }
        let fresh = match refresh {
            Some(refresh) => Some(with_timeout(refresh(), REFRESH_AUTH_TIMEOUT_MS).await),
            None => None,
        };
        let Some(inner) = weak.upgrade().filter(still_wanted) else {
            return;
        };
        match fresh {
            Some(Ok(auth)) => {
                if let Some(channel) = inner.channels.borrow_mut().get_mut(&id) {
                    channel.auth = auth;
                }
            }
            Some(Err(error)) => {
                let transient = error.code == nsh_amplify_core::error::NETWORK
                    || error.code == nsh_amplify_core::error::TIMEOUT;
                if !(transient && Self::retry(&inner, &id, &error)) {
                    inner.fail(&id, error);
                }
                return;
            }
            None => {}
        }
        if let Err(error) = Self::start(&inner, &id) {
            inner.fail(&id, error);
        }
    }
}
