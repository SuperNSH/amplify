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

use crate::{
    auth::Authorization,
    client::DataClient,
    endpoint::{ConnectAuthTransport, connect_request},
    error::{CONNECTION_LOST, TIMEOUT},
    graphql::GraphQLRequest,
    realtime::{Action, RealtimeConnection, RealtimeEvent},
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

pub struct SubscriptionHandlers {
    next: Callback<Value>,
    ready: Option<Callback<()>>,
    reconnecting: Option<Callback<AmplifyError>>,
    error: Option<Callback<AmplifyError>>,
    complete: Option<Callback<()>>,
}

impl SubscriptionHandlers {
    pub fn new(next: impl Fn(Value) + 'static) -> Self {
        Self {
            next: Box::new(next),
            ready: None,
            reconnecting: None,
            error: None,
            complete: None,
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

    pub fn with_complete(mut self, complete: impl Fn() + 'static) -> Self {
        self.complete = Some(Box::new(move |()| complete()));
        self
    }
}

pub type RefreshAuth = Rc<dyn Fn() -> LocalFuture<'static, Result<Authorization, AmplifyError>>>;

struct Entry {
    request: GraphQLRequest,
    auth: Authorization,
    handlers: Rc<SubscriptionHandlers>,
    refresh: Option<RefreshAuth>,
    established: bool,
    ready_at: Option<i64>,
    attempts: u32,
}

struct Inner {
    client: DataClient,
    socket: Rc<dyn Socket>,
    spawner: RefCell<Spawner>,
    reconnect: Cell<Option<ReconnectOptions>>,
    transport: Cell<ConnectAuthTransport>,
    link: RefCell<Option<Rc<Link<RealtimeConnection>>>>,
    entries: RefCell<HashMap<String, Entry>>,
    counter: Cell<u64>,
}

pub struct DataRealtime {
    inner: Rc<Inner>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSubscription {
    pub id: String,
}

fn steps(actions: Vec<Action>) -> Vec<Step<RealtimeEvent>> {
    actions
        .into_iter()
        .map(|action| match action {
            Action::Send(text) => Step::Send(text),
            Action::Close { code, reason } => Step::Close { code, reason },
            Action::Emit(event) => Step::Emit(event),
        })
        .collect()
}

impl Protocol for RealtimeConnection {
    type Event = RealtimeEvent;

    fn opened(&mut self) -> Vec<Step<RealtimeEvent>> {
        steps(RealtimeConnection::opened(self))
    }

    fn received(&mut self, text: &str, unix_ms: i64) -> Vec<Step<RealtimeEvent>> {
        steps(RealtimeConnection::received(self, text, unix_ms))
    }

    fn tick(&mut self, unix_ms: i64) -> Vec<Step<RealtimeEvent>> {
        steps(RealtimeConnection::tick(self, unix_ms))
    }

    fn closed(&mut self, code: u16) -> Vec<Step<RealtimeEvent>> {
        steps(RealtimeConnection::closed(self, code))
    }

    fn shut(&mut self) -> Vec<Step<RealtimeEvent>> {
        steps(RealtimeConnection::close(self))
    }

    fn next_deadline(&self) -> Option<i64> {
        RealtimeConnection::next_deadline(self)
    }

    fn is_closed(&self) -> bool {
        RealtimeConnection::is_closed(self)
    }

    fn is_idle(&self) -> bool {
        !self.has_subscriptions()
    }
}

impl DataRealtime {
    pub fn new(client: DataClient, socket: Rc<dyn Socket>) -> Self {
        Self {
            inner: Rc::new(Inner {
                client,
                socket,
                spawner: RefCell::new(nsh_spawner()),
                reconnect: Cell::new(Some(ReconnectOptions::default())),
                transport: Cell::new(ConnectAuthTransport::default()),
                link: RefCell::new(None),
                entries: RefCell::new(HashMap::new()),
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

    pub fn with_connect_transport(self, transport: ConnectAuthTransport) -> Self {
        self.inner.transport.set(transport);
        self
    }

    pub fn subscribe(
        &self,
        request: &GraphQLRequest,
        auth: &Authorization,
        handlers: SubscriptionHandlers,
    ) -> Result<DataSubscription, AmplifyError> {
        let refresh = self.inner.client.refresher(auth.mode());
        self.subscribe_with(request, auth, handlers, refresh)
    }

    pub fn subscribe_with(
        &self,
        request: &GraphQLRequest,
        auth: &Authorization,
        handlers: SubscriptionHandlers,
        refresh: Option<RefreshAuth>,
    ) -> Result<DataSubscription, AmplifyError> {
        self.inner.counter.set(self.inner.counter.get() + 1);
        let id = format!("sub-{}", self.inner.counter.get());
        self.inner.entries.borrow_mut().insert(
            id.clone(),
            Entry {
                request: request.clone(),
                auth: auth.clone(),
                handlers: Rc::new(handlers),
                refresh,
                established: false,
                ready_at: None,
                attempts: 0,
            },
        );
        if let Err(error) = Inner::start(&self.inner, &id) {
            self.inner.entries.borrow_mut().remove(&id);
            return Err(error);
        }
        Ok(DataSubscription { id })
    }

    pub fn unsubscribe(&self, subscription: &DataSubscription) {
        let known = self.inner.entries.borrow_mut().remove(&subscription.id);
        let link = self.inner.link.borrow().clone();
        if let (Some(_), Some(link)) = (known, link) {
            let actions = link.with(|conn| conn.unsubscribe(&subscription.id));
            link.apply(|_| steps(actions));
        }
    }

    pub fn close(&self) {
        self.inner.entries.borrow_mut().clear();
        let link = self.inner.link.borrow_mut().take();
        if let Some(link) = link {
            link.apply(Protocol::shut);
        }
    }
}

impl Drop for DataRealtime {
    fn drop(&mut self) {
        self.close();
    }
}

impl Inner {
    fn start(inner: &Rc<Self>, id: &str) -> Result<(), AmplifyError> {
        let Some((request, auth)) = inner
            .entries
            .borrow()
            .get(id)
            .map(|entry| (entry.request.clone(), entry.auth.clone()))
        else {
            return Ok(());
        };
        let now = now_unix_ms();
        let existing = inner.link.borrow().clone().filter(|link| !link.is_closed());
        if let Some(link) = existing {
            let actions = link.with(|conn| conn.subscribe(id, &request, &auth, now))?;
            link.apply(|_| steps(actions));
            return Ok(());
        }
        let endpoint = inner.client.endpoint().clone();
        let socket_request = connect_request(&endpoint, &auth, inner.transport.get(), now)?;
        let mut conn = RealtimeConnection::new(endpoint, now);
        let actions = conn.subscribe(id, &request, &auth, now)?;
        let weak: Weak<Self> = Rc::downgrade(inner);
        let link = Link::new(conn, move |events| {
            if let Some(inner) = weak.upgrade() {
                Self::dispatch(&inner, events);
            }
        });
        inner.link.replace(Some(Rc::clone(&link)));
        link.apply(|_| steps(actions));
        let task = link.run(
            Rc::clone(&inner.socket),
            socket_request.url,
            socket_request.protocols,
        );
        let spawner = Rc::clone(&inner.spawner.borrow());
        spawner(Box::pin(task));
        Ok(())
    }

    fn dispatch(inner: &Rc<Self>, events: Vec<RealtimeEvent>) {
        let lost = events.iter().any(|event| {
            matches!(event, RealtimeEvent::Disconnected { error: Some(error) }
                if error.code == CONNECTION_LOST || error.code == TIMEOUT)
        });
        for event in events {
            match event {
                RealtimeEvent::Data { id, payload } => {
                    if let Some(handlers) = inner.handlers(&id) {
                        (handlers.next)(payload);
                    }
                }
                RealtimeEvent::Started { id } => {
                    if let Some(entry) = inner.entries.borrow_mut().get_mut(&id) {
                        entry.established = true;
                        entry.ready_at = Some(now_unix_ms());
                    }
                    if let Some(handlers) = inner.handlers(&id)
                        && let Some(ready) = &handlers.ready
                    {
                        ready(());
                    }
                }
                RealtimeEvent::Completed { id } => {
                    let entry = inner.entries.borrow_mut().remove(&id);
                    if let Some(complete) =
                        entry.as_ref().and_then(|e| e.handlers.complete.as_ref())
                    {
                        complete(());
                    }
                }
                RealtimeEvent::Failed { id, error } => {
                    if inner.entries.borrow().contains_key(&id)
                        && !(lost && Self::retry(inner, &id, &error))
                    {
                        inner.fail(&id, error);
                    }
                }
                RealtimeEvent::Connected { .. }
                | RealtimeEvent::Cancelled { .. }
                | RealtimeEvent::Disconnected { .. } => {}
            }
        }
    }

    fn handlers(&self, id: &str) -> Option<Rc<SubscriptionHandlers>> {
        self.entries
            .borrow()
            .get(id)
            .map(|entry| Rc::clone(&entry.handlers))
    }

    fn fail(&self, id: &str, error: AmplifyError) {
        let entry = self.entries.borrow_mut().remove(id);
        if let Some(report) = entry.as_ref().and_then(|e| e.handlers.error.as_ref()) {
            report(error);
        }
    }

    fn retry(inner: &Rc<Self>, id: &str, error: &AmplifyError) -> bool {
        let Some(policy) = inner.reconnect.get() else {
            return false;
        };
        let (attempt, handlers, refresh) = {
            let mut entries = inner.entries.borrow_mut();
            let Some(entry) = entries.get_mut(id) else {
                return false;
            };
            if !entry.established {
                return false;
            }
            if entry
                .ready_at
                .take()
                .is_some_and(|at| now_unix_ms() - at >= policy.max_delay_ms.cast_signed())
            {
                entry.attempts = 0;
            }
            if entry.attempts >= policy.attempts {
                return false;
            }
            entry.attempts += 1;
            (
                entry.attempts,
                Rc::clone(&entry.handlers),
                entry.refresh.clone(),
            )
        };
        let weak = Rc::downgrade(inner);
        let delay = Duration::from_millis(policy.backoff_ms(attempt));
        let owned = id.to_owned();
        let task: LocalFuture<'static, ()> = Box::pin(async move {
            nsh_core::prelude::timer(delay).await;
            Self::reopen(weak, owned, refresh).await;
        });
        let spawner = Rc::clone(&inner.spawner.borrow());
        spawner(task);
        if let Some(reconnecting) = &handlers.reconnecting {
            reconnecting(error.clone());
        }
        true
    }

    async fn reopen(weak: Weak<Self>, id: String, refresh: Option<RefreshAuth>) {
        let still_wanted = |inner: &Rc<Self>| inner.entries.borrow().contains_key(&id);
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
                if let Some(entry) = inner.entries.borrow_mut().get_mut(&id) {
                    entry.auth = auth;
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
