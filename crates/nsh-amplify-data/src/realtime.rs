//! The AppSync `graphql-ws` dialect (not `graphql-transport-ws`), as a Sans-I/O state machine.
//! Feed it socket events and clock ticks; carry out the [`Action`]s it returns.

use nsh_amplify_core::{
    AmplifyError,
    error::{INVALID_ARGUMENT, PARSE_ERROR},
};
use serde_json::{Value, json};

use crate::{
    auth::{Authorization, header_object},
    endpoint::RealtimeEndpoint,
    error::{
        CONNECTION_CLOSED, CONNECTION_FAILED, CONNECTION_LOST, SUBSCRIPTION_FAILED, TIMEOUT,
        UNAUTHORIZED,
    },
    graphql::{GraphQLError, GraphQLRequest},
};

pub const DEFAULT_CONNECTION_TIMEOUT_MS: i64 = 300_000;
pub const ACK_TIMEOUT_MS: i64 = 15_000;
pub const START_ACK_TIMEOUT_MS: i64 = 15_000;
const NORMAL_CLOSURE: u16 = 1000;

#[derive(Clone, PartialEq)]
pub enum RealtimeEvent {
    Connected {
        connection_timeout_ms: i64,
    },
    Started {
        id: String,
    },
    Data {
        id: String,
        payload: Value,
    },
    /// Terminal: the server ended the subscription.
    Completed {
        id: String,
    },
    /// Terminal: the subscription or its connection failed.
    Failed {
        id: String,
        error: AmplifyError,
    },
    /// Terminal: the caller unsubscribed or closed the connection.
    Cancelled {
        id: String,
    },
    /// The connection ended; `None` when the caller closed it.
    Disconnected {
        error: Option<AmplifyError>,
    },
}

// Data payloads are message bodies; Debug shows only the subscription id.
impl std::fmt::Debug for RealtimeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connected {
                connection_timeout_ms,
            } => f
                .debug_struct("Connected")
                .field("connection_timeout_ms", connection_timeout_ms)
                .finish(),
            Self::Started { id } => f.debug_struct("Started").field("id", id).finish(),
            Self::Data { id, .. } => f
                .debug_struct("Data")
                .field("id", id)
                .finish_non_exhaustive(),
            Self::Completed { id } => f.debug_struct("Completed").field("id", id).finish(),
            Self::Failed { id, error } => f
                .debug_struct("Failed")
                .field("id", id)
                .field("error", error)
                .finish(),
            Self::Cancelled { id } => f.debug_struct("Cancelled").field("id", id).finish(),
            Self::Disconnected { error } => f
                .debug_struct("Disconnected")
                .field("error", error)
                .finish(),
        }
    }
}

#[derive(Clone, PartialEq)]
pub enum Action {
    Send(String),
    Close { code: u16, reason: String },
    Emit(RealtimeEvent),
}

// A sent frame can carry the authorization object; Debug shows only its length.
impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Send(frame) => write!(f, "Send(<{} bytes>)", frame.len()),
            Self::Close { code, reason } => f
                .debug_struct("Close")
                .field("code", code)
                .field("reason", reason)
                .finish(),
            Self::Emit(event) => f.debug_tuple("Emit").field(event).finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Connecting { deadline: i64 },
    Ready { ka_deadline: i64 },
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubState {
    Queued,
    Starting { deadline: i64 },
    Active,
}

struct Subscription {
    id: String,
    start: String,
    state: SubState,
}

// `start` holds the authorization object and the query variables.
impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscription")
            .field("id", &self.id)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// One `graphql-ws` socket. Every subscription ends in exactly one of
/// `Completed`, `Failed` or `Cancelled`, and the connection emits `Disconnected` once.
#[derive(Debug)]
pub struct RealtimeConnection {
    endpoint: RealtimeEndpoint,
    phase: Phase,
    timeout_ms: i64,
    subs: Vec<Subscription>,
}

impl RealtimeConnection {
    /// Starts the clock for the handshake and `connection_ack` together.
    pub fn new(endpoint: RealtimeEndpoint, unix_ms: i64) -> Self {
        Self {
            endpoint,
            phase: Phase::Connecting {
                deadline: unix_ms + ACK_TIMEOUT_MS,
            },
            timeout_ms: DEFAULT_CONNECTION_TIMEOUT_MS,
            subs: Vec::new(),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    pub fn has_subscriptions(&self) -> bool {
        !self.subs.is_empty()
    }

    /// When `tick` next has work, if ever.
    pub fn next_deadline(&self) -> Option<i64> {
        let phase = match self.phase {
            Phase::Connecting { deadline } => deadline,
            Phase::Ready { ka_deadline } => ka_deadline,
            Phase::Closed => return None,
        };
        let starts = self.subs.iter().filter_map(|sub| match sub.state {
            SubState::Starting { deadline } => Some(deadline),
            _ => None,
        });
        starts.chain(std::iter::once(phase)).min()
    }

    pub fn opened(&mut self) -> Vec<Action> {
        match self.phase {
            Phase::Connecting { .. } => {
                vec![Action::Send(json!({"type": "connection_init"}).to_string())]
            }
            _ => Vec::new(),
        }
    }

    pub fn subscribe(
        &mut self,
        id: &str,
        request: &GraphQLRequest,
        auth: &Authorization,
        unix_ms: i64,
    ) -> Result<Vec<Action>, AmplifyError> {
        if self.is_closed() {
            return Err(AmplifyError::new(
                CONNECTION_CLOSED,
                "the Real-Time connection is closed",
            ));
        }
        if id.is_empty() || self.subs.iter().any(|sub| sub.id == id) {
            return Err(AmplifyError::new(
                INVALID_ARGUMENT,
                "subscription ids must be non-empty and unique",
            ));
        }
        let data = request.body();
        // A start is authorized like a POST of its `data` to the GraphQL endpoint.
        let authorization = header_object(
            auth,
            &self.endpoint.host,
            &self.endpoint.graphql_url,
            data.as_bytes(),
            unix_ms,
        )?;
        let start = json!({
            "id": id,
            "type": "start",
            "payload": {"data": data, "extensions": {"authorization": authorization}},
        })
        .to_string();
        let mut actions = Vec::new();
        let state = if matches!(self.phase, Phase::Ready { .. }) {
            actions.push(Action::Send(start.clone()));
            SubState::Starting {
                deadline: unix_ms + START_ACK_TIMEOUT_MS,
            }
        } else {
            SubState::Queued
        };
        self.subs.push(Subscription {
            id: id.to_owned(),
            start,
            state,
        });
        Ok(actions)
    }

    pub fn unsubscribe(&mut self, id: &str) -> Vec<Action> {
        let Some(sub) = self.take(id) else {
            return Vec::new();
        };
        let mut actions = Vec::new();
        if sub.state != SubState::Queued {
            actions.push(Action::Send(stop(id)));
        }
        actions.push(Action::Emit(RealtimeEvent::Cancelled { id: sub.id }));
        actions
    }

    pub fn received(&mut self, text: &str, unix_ms: i64) -> Vec<Action> {
        if self.is_closed() {
            return Vec::new();
        }
        let Ok(message) = serde_json::from_str::<Value>(text) else {
            return self.fail(AmplifyError::new(
                PARSE_ERROR,
                "a Real-Time frame is not JSON",
            ));
        };
        let id = message.get("id").and_then(Value::as_str);
        match (message.get("type").and_then(Value::as_str), id) {
            (Some("connection_ack"), _) => self.acknowledged(&message, unix_ms),
            (Some("ka"), _) => {
                if let Phase::Ready { .. } = self.phase {
                    self.phase = Phase::Ready {
                        ka_deadline: unix_ms + self.timeout_ms,
                    };
                }
                Vec::new()
            }
            (Some("start_ack"), Some(id)) => match self.find(id) {
                Some(sub) if sub.state != SubState::Active => {
                    sub.state = SubState::Active;
                    vec![Action::Emit(RealtimeEvent::Started { id: id.to_owned() })]
                }
                _ => Vec::new(),
            },
            (Some("data"), Some(id)) => match self.find(id) {
                Some(_) => vec![Action::Emit(RealtimeEvent::Data {
                    id: id.to_owned(),
                    payload: message.get("payload").cloned().unwrap_or(Value::Null),
                })],
                None => Vec::new(),
            },
            (Some("complete"), Some(id)) => match self.take(id) {
                Some(sub) => vec![Action::Emit(RealtimeEvent::Completed { id: sub.id })],
                None => Vec::new(),
            },
            (Some("error"), Some(id)) => match self.take(id) {
                Some(sub) => vec![Action::Emit(RealtimeEvent::Failed {
                    id: sub.id,
                    error: frame_error(&message, SUBSCRIPTION_FAILED),
                })],
                None => Vec::new(),
            },
            (Some("connection_error"), _) | (Some("error"), None) => {
                self.fail(frame_error(&message, CONNECTION_FAILED))
            }
            _ => Vec::new(),
        }
    }

    pub fn tick(&mut self, unix_ms: i64) -> Vec<Action> {
        match self.phase {
            Phase::Closed => Vec::new(),
            Phase::Connecting { deadline } if unix_ms >= deadline => self.fail(AmplifyError::new(
                TIMEOUT,
                format!("no connection_ack within {ACK_TIMEOUT_MS} ms"),
            )),
            Phase::Ready { ka_deadline } if unix_ms >= ka_deadline => self.fail(AmplifyError::new(
                CONNECTION_LOST,
                format!("no keep-alive within {} ms", self.timeout_ms),
            )),
            _ => {
                let mut actions = Vec::new();
                let late: Vec<String> = self
                    .subs
                    .iter()
                    .filter(|sub| matches!(sub.state, SubState::Starting { deadline } if unix_ms >= deadline))
                    .map(|sub| sub.id.clone())
                    .collect();
                for id in late {
                    self.take(&id);
                    actions.push(Action::Send(stop(&id)));
                    actions.push(Action::Emit(RealtimeEvent::Failed {
                        id,
                        error: AmplifyError::new(
                            TIMEOUT,
                            format!("no start_ack within {START_ACK_TIMEOUT_MS} ms"),
                        ),
                    }));
                }
                actions
            }
        }
    }

    /// The socket closed or failed to open.
    pub fn closed(&mut self, code: u16) -> Vec<Action> {
        if self.is_closed() {
            return Vec::new();
        }
        self.phase = Phase::Closed;
        let error = AmplifyError::new(
            CONNECTION_LOST,
            format!("the socket closed with code {code}"),
        );
        let mut actions = self.drain(|id| RealtimeEvent::Failed {
            id,
            error: error.clone(),
        });
        actions.push(Action::Emit(RealtimeEvent::Disconnected {
            error: Some(error),
        }));
        actions
    }

    /// The caller is done: every live subscription is cancelled.
    pub fn close(&mut self) -> Vec<Action> {
        if self.is_closed() {
            return Vec::new();
        }
        self.phase = Phase::Closed;
        let mut actions = vec![Action::Close {
            code: NORMAL_CLOSURE,
            reason: "closed".to_owned(),
        }];
        actions.extend(self.drain(|id| RealtimeEvent::Cancelled { id }));
        actions.push(Action::Emit(RealtimeEvent::Disconnected { error: None }));
        actions
    }

    fn acknowledged(&mut self, message: &Value, unix_ms: i64) -> Vec<Action> {
        let Phase::Connecting { .. } = self.phase else {
            return Vec::new();
        };
        self.timeout_ms = message
            .pointer("/payload/connectionTimeoutMs")
            .and_then(Value::as_i64)
            .filter(|ms| *ms > 0)
            .unwrap_or(DEFAULT_CONNECTION_TIMEOUT_MS);
        self.phase = Phase::Ready {
            ka_deadline: unix_ms + self.timeout_ms,
        };
        let mut actions = vec![Action::Emit(RealtimeEvent::Connected {
            connection_timeout_ms: self.timeout_ms,
        })];
        for sub in &mut self.subs {
            if sub.state == SubState::Queued {
                sub.state = SubState::Starting {
                    deadline: unix_ms + START_ACK_TIMEOUT_MS,
                };
                actions.push(Action::Send(sub.start.clone()));
            }
        }
        actions
    }

    fn fail(&mut self, error: AmplifyError) -> Vec<Action> {
        self.phase = Phase::Closed;
        let mut actions = vec![Action::Close {
            code: NORMAL_CLOSURE,
            reason: error.code.clone(),
        }];
        actions.extend(self.drain(|id| RealtimeEvent::Failed {
            id,
            error: error.clone(),
        }));
        actions.push(Action::Emit(RealtimeEvent::Disconnected {
            error: Some(error),
        }));
        actions
    }

    fn drain(&mut self, terminal: impl Fn(String) -> RealtimeEvent) -> Vec<Action> {
        self.subs
            .drain(..)
            .map(|sub| Action::Emit(terminal(sub.id)))
            .collect()
    }

    fn find(&mut self, id: &str) -> Option<&mut Subscription> {
        self.subs.iter_mut().find(|sub| sub.id == id)
    }

    fn take(&mut self, id: &str) -> Option<Subscription> {
        let at = self.subs.iter().position(|sub| sub.id == id)?;
        Some(self.subs.remove(at))
    }
}

fn stop(id: &str) -> String {
    json!({"type": "stop", "id": id}).to_string()
}

fn frame_error(message: &Value, code: &str) -> AmplifyError {
    let errors = GraphQLError::list(message.pointer("/payload/errors"));
    let code = if GraphQLError::is_unauthorized(&errors) {
        UNAUTHORIZED
    } else {
        code
    };
    AmplifyError::new(code, GraphQLError::summary(&errors))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::iam;
    use std::collections::HashMap;

    const GRAPHQL: &str = "https://abc.appsync-api.us-east-1.amazonaws.com/graphql";
    const HOST: &str = "abc.appsync-api.us-east-1.amazonaws.com";

    fn connection() -> RealtimeConnection {
        RealtimeConnection::new(RealtimeEndpoint::from_graphql_url(GRAPHQL).unwrap(), 0)
    }

    fn key() -> Authorization {
        Authorization::ApiKey("da2-key".into())
    }

    fn request() -> GraphQLRequest {
        GraphQLRequest::new("subscription S { onCreate { id } }")
    }

    fn sent(actions: &[Action]) -> Vec<Value> {
        actions
            .iter()
            .filter_map(|action| match action {
                Action::Send(text) => Some(serde_json::from_str(text).unwrap()),
                _ => None,
            })
            .collect()
    }

    fn events(actions: &[Action]) -> Vec<RealtimeEvent> {
        actions
            .iter()
            .filter_map(|action| match action {
                Action::Emit(event) => Some(event.clone()),
                _ => None,
            })
            .collect()
    }

    fn closes(actions: &[Action]) -> usize {
        actions
            .iter()
            .filter(|action| matches!(action, Action::Close { .. }))
            .count()
    }

    fn ready(conn: &mut RealtimeConnection, timeout_ms: i64) {
        conn.opened();
        conn.received(
            &json!({"type": "connection_ack", "payload": {"connectionTimeoutMs": timeout_ms}})
                .to_string(),
            0,
        );
    }

    #[test]
    fn opening_sends_connection_init() {
        let mut conn = connection();
        assert_eq!(
            sent(&conn.opened()),
            vec![json!({"type": "connection_init"})]
        );
    }

    #[test]
    fn subscriptions_wait_for_the_ack_then_start() {
        let mut conn = connection();
        conn.opened();
        assert!(
            conn.subscribe("1", &request(), &key(), 0)
                .unwrap()
                .is_empty()
        );
        let actions = conn.received(
            r#"{"type":"connection_ack","payload":{"connectionTimeoutMs":300000}}"#,
            10,
        );
        assert_eq!(
            events(&actions)[0],
            RealtimeEvent::Connected {
                connection_timeout_ms: 300_000
            }
        );
        let frames = sent(&actions);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["type"], "start");
        assert_eq!(frames[0]["id"], "1");
        assert_eq!(frames[0]["payload"]["data"], request().body());
        assert_eq!(
            frames[0]["payload"]["extensions"]["authorization"],
            json!({"host": HOST, "x-api-key": "da2-key"})
        );
    }

    #[test]
    fn a_missing_timeout_defaults_to_five_minutes() {
        let mut conn = connection();
        conn.opened();
        let actions = conn.received(r#"{"type":"connection_ack"}"#, 0);
        assert_eq!(
            events(&actions),
            vec![RealtimeEvent::Connected {
                connection_timeout_ms: DEFAULT_CONNECTION_TIMEOUT_MS
            }]
        );
        assert_eq!(conn.next_deadline(), Some(DEFAULT_CONNECTION_TIMEOUT_MS));
    }

    #[test]
    fn iam_starts_sign_the_data_string_against_graphql() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        let frames = sent(
            &conn
                .subscribe("1", &request(), &iam(), 1_700_000_000_000)
                .unwrap(),
        );
        let expected = header_object(
            &iam(),
            HOST,
            GRAPHQL,
            request().body().as_bytes(),
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(
            frames[0]["payload"]["extensions"]["authorization"],
            Value::Object(expected)
        );
    }

    #[test]
    fn a_subscription_runs_start_ack_data_complete() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        assert_eq!(
            events(&conn.received(r#"{"type":"start_ack","id":"1"}"#, 1)),
            vec![RealtimeEvent::Started { id: "1".into() }]
        );
        assert_eq!(
            events(&conn.received(
                r#"{"type":"data","id":"1","payload":{"data":{"onCreate":{"id":"a"}}}}"#,
                2
            )),
            vec![RealtimeEvent::Data {
                id: "1".into(),
                payload: json!({"data": {"onCreate": {"id": "a"}}})
            }]
        );
        assert_eq!(
            events(&conn.received(r#"{"type":"complete","id":"1"}"#, 3)),
            vec![RealtimeEvent::Completed { id: "1".into() }]
        );
        assert!(
            conn.received(r#"{"type":"data","id":"1","payload":{}}"#, 4)
                .is_empty()
        );
        assert!(!conn.has_subscriptions());
    }

    #[test]
    fn unsubscribing_sends_stop_and_cancels_once() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        conn.received(r#"{"type":"start_ack","id":"1"}"#, 1);
        let actions = conn.unsubscribe("1");
        assert_eq!(sent(&actions), vec![json!({"type": "stop", "id": "1"})]);
        assert_eq!(
            events(&actions),
            vec![RealtimeEvent::Cancelled { id: "1".into() }]
        );
        assert!(
            conn.received(r#"{"type":"complete","id":"1"}"#, 2)
                .is_empty()
        );
        assert!(conn.unsubscribe("1").is_empty());
    }

    #[test]
    fn unsubscribing_a_queued_subscription_sends_nothing() {
        let mut conn = connection();
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        let actions = conn.unsubscribe("1");
        assert!(sent(&actions).is_empty());
        assert_eq!(
            events(&actions),
            vec![RealtimeEvent::Cancelled { id: "1".into() }]
        );
        assert!(sent(&conn.received(r#"{"type":"connection_ack"}"#, 1)).is_empty());
    }

    #[test]
    fn a_subscription_error_fails_only_that_subscription() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        conn.subscribe("2", &request(), &key(), 0).unwrap();
        let actions = conn.received(r#"{"type":"error","id":"1","payload":{"errors":[{"errorType":"MaxSubscriptionsReachedError","message":"max"}]}}"#, 1);
        let RealtimeEvent::Failed { id, error } = &events(&actions)[0] else {
            panic!()
        };
        assert_eq!(id, "1");
        assert_eq!(error.code, SUBSCRIPTION_FAILED);
        assert_eq!(error.message, "MaxSubscriptionsReachedError: max");
        assert!(!conn.is_closed());
        let actions = conn.received(r#"{"type":"error","id":"2","payload":{"errors":[{"errorType":"UnauthorizedException","message":"no"}]}}"#, 1);
        let RealtimeEvent::Failed { error, .. } = &events(&actions)[0] else {
            panic!()
        };
        assert_eq!(error.code, UNAUTHORIZED);
    }

    #[test]
    fn connection_errors_fail_everything_and_close() {
        let mut conn = connection();
        conn.opened();
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        let actions = conn.received(r#"{"type":"connection_error","payload":{"errors":[{"errorType":"UnauthorizedException","message":"bad"}]}}"#, 1);
        assert_eq!(closes(&actions), 1);
        let got = events(&actions);
        assert!(
            matches!(&got[0], RealtimeEvent::Failed { id, error } if id == "1" && error.code == UNAUTHORIZED)
        );
        assert!(
            matches!(&got[1], RealtimeEvent::Disconnected { error: Some(error) } if error.code == UNAUTHORIZED)
        );
        assert!(conn.is_closed());
        let id_less = {
            let mut conn = connection();
            ready(&mut conn, 300_000);
            conn.received(
                r#"{"type":"error","payload":{"errors":[{"errorType":"X","message":"y"}]}}"#,
                1,
            )
        };
        assert!(
            matches!(events(&id_less).last(), Some(RealtimeEvent::Disconnected { error: Some(e) }) if e.code == CONNECTION_FAILED)
        );
    }

    #[test]
    fn a_connection_error_with_an_id_still_fails_the_connection() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        let actions = conn.received(
            r#"{"type":"connection_error","id":"1","payload":{"errors":[{"errorType":"UnauthorizedException","message":"bad"}]}}"#,
            1,
        );
        assert_eq!(closes(&actions), 1);
        let got = events(&actions);
        assert!(
            matches!(&got[0], RealtimeEvent::Failed { id, error } if id == "1" && error.code == UNAUTHORIZED)
        );
        assert!(conn.is_closed());
    }

    #[test]
    fn a_frame_that_is_not_json_is_a_parse_error() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        let actions = conn.received("<html>", 1);
        assert!(
            matches!(events(&actions).last(), Some(RealtimeEvent::Disconnected { error: Some(e) }) if e.code == PARSE_ERROR)
        );
    }

    #[test]
    fn no_ack_in_fifteen_seconds_times_out() {
        let mut conn = connection();
        conn.opened();
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        assert_eq!(conn.next_deadline(), Some(ACK_TIMEOUT_MS));
        assert!(conn.tick(ACK_TIMEOUT_MS - 1).is_empty());
        let actions = conn.tick(ACK_TIMEOUT_MS);
        assert_eq!(closes(&actions), 1);
        let got = events(&actions);
        assert!(
            matches!(&got[0], RealtimeEvent::Failed { id, error } if id == "1" && error.code == TIMEOUT)
        );
        assert!(
            matches!(&got[1], RealtimeEvent::Disconnected { error: Some(e) } if e.code == TIMEOUT)
        );
    }

    #[test]
    fn keep_alives_reset_the_watchdog() {
        let mut conn = connection();
        ready(&mut conn, 1_000);
        assert_eq!(conn.next_deadline(), Some(1_000));
        conn.received(r#"{"type":"ka"}"#, 900);
        assert_eq!(conn.next_deadline(), Some(1_900));
        assert!(conn.tick(1_899).is_empty());
        let actions = conn.tick(1_900);
        assert_eq!(closes(&actions), 1);
        assert!(
            matches!(events(&actions).last(), Some(RealtimeEvent::Disconnected { error: Some(e) }) if e.code == CONNECTION_LOST)
        );
    }

    #[test]
    fn a_missing_start_ack_fails_the_subscription_and_stops_it() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("1", &request(), &key(), 100).unwrap();
        assert_eq!(conn.next_deadline(), Some(100 + START_ACK_TIMEOUT_MS));
        let actions = conn.tick(100 + START_ACK_TIMEOUT_MS);
        assert_eq!(sent(&actions), vec![json!({"type": "stop", "id": "1"})]);
        assert!(
            matches!(&events(&actions)[0], RealtimeEvent::Failed { error, .. } if error.code == TIMEOUT)
        );
        assert!(!conn.is_closed());
    }

    #[test]
    fn every_subscription_resolves_exactly_once_across_a_disconnect() {
        let mut conn = connection();
        let mut log = Vec::new();
        log.extend(conn.opened());
        for id in [
            "queued-then-started",
            "active",
            "completed",
            "cancelled",
            "acked",
        ] {
            log.extend(conn.subscribe(id, &request(), &key(), 0).unwrap());
        }
        log.extend(conn.received(r#"{"type":"connection_ack"}"#, 1));
        log.extend(conn.received(r#"{"type":"start_ack","id":"active"}"#, 2));
        log.extend(conn.received(r#"{"type":"start_ack","id":"acked"}"#, 2));
        log.extend(conn.received(r#"{"type":"complete","id":"completed"}"#, 3));
        log.extend(conn.unsubscribe("cancelled"));
        log.extend(conn.subscribe("late", &request(), &key(), 4).unwrap());
        log.extend(conn.closed(1006));
        log.extend(conn.closed(1006));
        log.extend(conn.close());
        log.extend(conn.tick(i64::MAX));
        log.extend(conn.received(r#"{"type":"complete","id":"active"}"#, 5));
        log.extend(conn.unsubscribe("active"));

        let mut terminals: HashMap<String, usize> = HashMap::new();
        let mut disconnects = 0;
        for event in events(&log) {
            match event {
                RealtimeEvent::Completed { id }
                | RealtimeEvent::Failed { id, .. }
                | RealtimeEvent::Cancelled { id } => {
                    *terminals.entry(id).or_default() += 1;
                }
                RealtimeEvent::Disconnected { .. } => disconnects += 1,
                _ => {}
            }
        }
        for id in [
            "queued-then-started",
            "active",
            "completed",
            "cancelled",
            "acked",
            "late",
        ] {
            assert_eq!(terminals.get(id), Some(&1), "{id}");
        }
        assert_eq!(disconnects, 1);
        assert_eq!(conn.next_deadline(), None);
        assert_eq!(
            conn.subscribe("again", &request(), &key(), 6)
                .unwrap_err()
                .code,
            CONNECTION_CLOSED
        );
    }

    #[test]
    fn closing_cancels_every_subscription_once() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        let actions = conn.close();
        assert_eq!(closes(&actions), 1);
        assert_eq!(
            events(&actions),
            vec![
                RealtimeEvent::Cancelled { id: "1".into() },
                RealtimeEvent::Disconnected { error: None }
            ]
        );
        assert!(conn.closed(1000).is_empty());
        assert!(conn.close().is_empty());
    }

    #[test]
    fn ids_must_be_unique_and_non_empty() {
        let mut conn = connection();
        conn.subscribe("1", &request(), &key(), 0).unwrap();
        assert_eq!(
            conn.subscribe("1", &request(), &key(), 0).unwrap_err().code,
            INVALID_ARGUMENT
        );
        assert_eq!(
            conn.subscribe("", &request(), &key(), 0).unwrap_err().code,
            INVALID_ARGUMENT
        );
    }

    #[test]
    fn only_legacy_graphql_ws_frame_types_are_sent() {
        let mut conn = connection();
        let mut log = conn.opened();
        log.extend(conn.subscribe("1", &request(), &key(), 0).unwrap());
        log.extend(conn.received(r#"{"type":"connection_ack"}"#, 1));
        log.extend(conn.unsubscribe("1"));
        let types: Vec<String> = sent(&log)
            .iter()
            .map(|frame| frame["type"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(types, vec!["connection_init", "start", "stop"]);
    }

    #[test]
    fn debug_never_prints_credentials_frames_or_payloads() {
        let mut conn = connection();
        conn.opened();
        let secret = Authorization::ApiKey("da2-secret-key".into());
        let request = request().with_variables(json!({"note": "private-variable"}));
        conn.subscribe("1", &request, &secret, 0).unwrap();
        let mut actions = conn.received(r#"{"type":"connection_ack"}"#, 1);
        actions.extend(conn.received(
            r#"{"type":"data","id":"1","payload":{"data":{"body":"private-message"}}}"#,
            2,
        ));
        let printed = format!(
            "{conn:?} {actions:?} {:?}",
            conn.subscribe("2", &request, &iam(), 3)
        );
        for leak in [
            "da2-secret-key",
            "private-variable",
            "private-message",
            "session-token-example",
            "wJalr",
        ] {
            assert!(!printed.contains(leak), "{leak} in {printed}");
        }
        assert!(printed.contains("Send(<") && printed.contains("Data { id: \"1\", .. }"));
    }
}
