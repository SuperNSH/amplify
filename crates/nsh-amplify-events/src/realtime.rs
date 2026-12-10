//! The `aws-appsync-event-ws` protocol as a Sans-I/O state machine.
//! Feed it socket events and clock ticks; carry out the [`Action`]s it returns.

use nsh_amplify_core::{AmplifyError, error::PARSE_ERROR};
use serde_json::{Value, json};

use crate::{
    auth::{Authorization, header_object},
    endpoint::EventsEndpoint,
    error::{
        CONNECTION_CLOSED, CONNECTION_FAILED, CONNECTION_LOST, INVALID_ID, PUBLISH_FAILED,
        SUBSCRIBE_FAILED, TIMEOUT,
    },
    publish::{PublishResult, encode_events, errors_error},
    validate::{validate_channel, validate_id},
};

pub const DEFAULT_CONNECTION_TIMEOUT_MS: i64 = 300_000;
pub const ACK_TIMEOUT_MS: i64 = 15_000;
pub const OPERATION_TIMEOUT_MS: i64 = 15_000;
const NORMAL_CLOSURE: u16 = 1000;

#[derive(Clone, PartialEq)]
pub enum EventsEvent {
    Connected {
        connection_timeout_ms: i64,
    },
    Subscribed {
        id: String,
    },
    /// `event` is the frame's JSON string parsed; a string that is not JSON stays a string.
    Data {
        id: String,
        event: Value,
    },
    /// Terminal for a publish.
    Published {
        id: String,
        result: PublishResult,
    },
    /// Terminal: the operation or its connection failed.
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

// Event bodies are message bodies; Debug shows only the operation id.
impl std::fmt::Debug for EventsEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connected {
                connection_timeout_ms,
            } => f
                .debug_struct("Connected")
                .field("connection_timeout_ms", connection_timeout_ms)
                .finish(),
            Self::Subscribed { id } => f.debug_struct("Subscribed").field("id", id).finish(),
            Self::Data { id, .. } => f
                .debug_struct("Data")
                .field("id", id)
                .finish_non_exhaustive(),
            Self::Published { id, result } => f
                .debug_struct("Published")
                .field("id", id)
                .field("result", result)
                .finish(),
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
    Emit(EventsEvent),
}

// A sent frame carries the authorization object and the events; Debug shows only its length.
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
enum Kind {
    Subscribe,
    Publish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Queued,
    Pending { deadline: i64 },
    Active,
}

struct Operation {
    id: String,
    kind: Kind,
    frame: String,
    state: State,
}

// `frame` holds the authorization object and, for a publish, the events.
impl std::fmt::Debug for Operation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Operation")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// One `aws-appsync-event-ws` socket. Every subscription and publish ends in exactly one of
/// `Published`, `Failed` or `Cancelled`, and the connection emits `Disconnected` once.
#[derive(Debug)]
pub struct EventsConnection {
    endpoint: EventsEndpoint,
    phase: Phase,
    timeout_ms: i64,
    ops: Vec<Operation>,
}

impl EventsConnection {
    /// Starts the clock for the handshake and `connection_ack` together.
    pub fn new(endpoint: EventsEndpoint, unix_ms: i64) -> Self {
        Self {
            endpoint,
            phase: Phase::Connecting {
                deadline: unix_ms + ACK_TIMEOUT_MS,
            },
            timeout_ms: DEFAULT_CONNECTION_TIMEOUT_MS,
            ops: Vec::new(),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    pub fn has_operations(&self) -> bool {
        !self.ops.is_empty()
    }

    pub fn next_deadline(&self) -> Option<i64> {
        let phase = match self.phase {
            Phase::Connecting { deadline } => deadline,
            Phase::Ready { ka_deadline } => ka_deadline,
            Phase::Closed => return None,
        };
        let pending = self.ops.iter().filter_map(|op| match op.state {
            State::Pending { deadline } => Some(deadline),
            _ => None,
        });
        pending.chain(std::iter::once(phase)).min()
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
        channel: &str,
        auth: &Authorization,
        unix_ms: i64,
    ) -> Result<Vec<Action>, AmplifyError> {
        self.check(id)?;
        validate_channel(channel, true)?;
        // IAM signs the frame as a POST of {"channel"} to /event.
        let signed = json!({"channel": channel}).to_string();
        let authorization = header_object(
            auth,
            &self.endpoint.host,
            &self.endpoint.http_url,
            signed.as_bytes(),
            unix_ms,
        )?;
        let frame = json!({"type": "subscribe", "id": id, "channel": channel, "authorization": authorization});
        Ok(self.enqueue(id, Kind::Subscribe, frame, unix_ms))
    }

    /// At most five events, each sent as its own JSON string.
    pub fn publish(
        &mut self,
        id: &str,
        channel: &str,
        events: &[Value],
        auth: &Authorization,
        unix_ms: i64,
    ) -> Result<Vec<Action>, AmplifyError> {
        self.check(id)?;
        validate_channel(channel, false)?;
        let events = encode_events(events)?;
        let signed = json!({"channel": channel, "events": events}).to_string();
        let authorization = header_object(
            auth,
            &self.endpoint.host,
            &self.endpoint.http_url,
            signed.as_bytes(),
            unix_ms,
        )?;
        let frame = json!({"type": "publish", "id": id, "channel": channel, "events": events, "authorization": authorization});
        Ok(self.enqueue(id, Kind::Publish, frame, unix_ms))
    }

    pub fn unsubscribe(&mut self, id: &str) -> Vec<Action> {
        let Some(at) = self
            .ops
            .iter()
            .position(|op| op.id == id && op.kind == Kind::Subscribe)
        else {
            return Vec::new();
        };
        let op = self.ops.remove(at);
        let mut actions = Vec::new();
        if op.state != State::Queued {
            actions.push(Action::Send(unsubscribe(id)));
        }
        actions.push(Action::Emit(EventsEvent::Cancelled { id: op.id }));
        actions
    }

    pub fn received(&mut self, text: &str, unix_ms: i64) -> Vec<Action> {
        if self.is_closed() {
            return Vec::new();
        }
        let Ok(message) = serde_json::from_str::<Value>(text) else {
            return self.fail(AmplifyError::new(
                PARSE_ERROR,
                "an Events frame is not JSON",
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
            (Some("subscribe_success"), Some(id)) => match self.find(id, Kind::Subscribe) {
                Some(op) if op.state != State::Active => {
                    op.state = State::Active;
                    vec![Action::Emit(EventsEvent::Subscribed { id: id.to_owned() })]
                }
                _ => Vec::new(),
            },
            (Some("subscribe_error"), Some(id)) => {
                self.fail_op(id, Some(Kind::Subscribe), &message)
            }
            (Some("data"), Some(id)) => match self.find(id, Kind::Subscribe) {
                Some(_) => vec![Action::Emit(EventsEvent::Data {
                    id: id.to_owned(),
                    event: parse_event(&message),
                })],
                None => Vec::new(),
            },
            (Some("publish_success"), Some(id)) => match self.take(id, Some(Kind::Publish)) {
                Some(op) => vec![Action::Emit(EventsEvent::Published {
                    id: op.id,
                    result: PublishResult::from_json(&message),
                })],
                None => Vec::new(),
            },
            (Some("publish_error"), Some(id)) => self.fail_op(id, Some(Kind::Publish), &message),
            (Some("error"), Some(id)) => self.fail_op(id, None, &message),
            (Some("connection_error"), _) | (Some("error"), None) => {
                self.fail(errors_error(message.get("errors"), CONNECTION_FAILED))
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
                let late: Vec<String> = self
                    .ops
                    .iter()
                    .filter(
                        |op| matches!(op.state, State::Pending { deadline } if unix_ms >= deadline),
                    )
                    .map(|op| op.id.clone())
                    .collect();
                let mut actions = Vec::new();
                for id in late {
                    let op = self.take(&id, None).expect("a late operation is live");
                    if op.kind == Kind::Subscribe {
                        actions.push(Action::Send(unsubscribe(&id)));
                    }
                    actions.push(Action::Emit(EventsEvent::Failed {
                        id,
                        error: AmplifyError::new(
                            TIMEOUT,
                            format!("no answer within {OPERATION_TIMEOUT_MS} ms"),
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
        let mut actions = self.drain(|id| EventsEvent::Failed {
            id,
            error: error.clone(),
        });
        actions.push(Action::Emit(EventsEvent::Disconnected {
            error: Some(error),
        }));
        actions
    }

    /// The caller is done: every live operation is cancelled.
    pub fn close(&mut self) -> Vec<Action> {
        if self.is_closed() {
            return Vec::new();
        }
        self.phase = Phase::Closed;
        let mut actions = vec![Action::Close {
            code: NORMAL_CLOSURE,
            reason: "closed".to_owned(),
        }];
        actions.extend(self.drain(|id| EventsEvent::Cancelled { id }));
        actions.push(Action::Emit(EventsEvent::Disconnected { error: None }));
        actions
    }

    fn check(&self, id: &str) -> Result<(), AmplifyError> {
        if self.is_closed() {
            return Err(AmplifyError::new(
                CONNECTION_CLOSED,
                "the Events connection is closed",
            ));
        }
        validate_id(id)?;
        if self.ops.iter().any(|op| op.id == id) {
            return Err(AmplifyError::new(
                INVALID_ID,
                "the id is already in use on this connection",
            ));
        }
        Ok(())
    }

    fn enqueue(&mut self, id: &str, kind: Kind, frame: Value, unix_ms: i64) -> Vec<Action> {
        let frame = frame.to_string();
        let mut actions = Vec::new();
        let state = if matches!(self.phase, Phase::Ready { .. }) {
            actions.push(Action::Send(frame.clone()));
            State::Pending {
                deadline: unix_ms + OPERATION_TIMEOUT_MS,
            }
        } else {
            State::Queued
        };
        self.ops.push(Operation {
            id: id.to_owned(),
            kind,
            frame,
            state,
        });
        actions
    }

    fn acknowledged(&mut self, message: &Value, unix_ms: i64) -> Vec<Action> {
        let Phase::Connecting { .. } = self.phase else {
            return Vec::new();
        };
        // Events puts connectionTimeoutMs at the top level, not under payload.
        self.timeout_ms = message
            .get("connectionTimeoutMs")
            .and_then(Value::as_i64)
            .filter(|ms| *ms > 0)
            .unwrap_or(DEFAULT_CONNECTION_TIMEOUT_MS);
        self.phase = Phase::Ready {
            ka_deadline: unix_ms + self.timeout_ms,
        };
        let mut actions = vec![Action::Emit(EventsEvent::Connected {
            connection_timeout_ms: self.timeout_ms,
        })];
        for op in &mut self.ops {
            if op.state == State::Queued {
                op.state = State::Pending {
                    deadline: unix_ms + OPERATION_TIMEOUT_MS,
                };
                actions.push(Action::Send(op.frame.clone()));
            }
        }
        actions
    }

    fn fail_op(&mut self, id: &str, kind: Option<Kind>, message: &Value) -> Vec<Action> {
        let Some(op) = self.take(id, kind) else {
            return Vec::new();
        };
        let code = match op.kind {
            Kind::Subscribe => SUBSCRIBE_FAILED,
            Kind::Publish => PUBLISH_FAILED,
        };
        vec![Action::Emit(EventsEvent::Failed {
            id: op.id,
            error: errors_error(message.get("errors"), code),
        })]
    }

    fn fail(&mut self, error: AmplifyError) -> Vec<Action> {
        self.phase = Phase::Closed;
        let mut actions = vec![Action::Close {
            code: NORMAL_CLOSURE,
            reason: error.code.clone(),
        }];
        actions.extend(self.drain(|id| EventsEvent::Failed {
            id,
            error: error.clone(),
        }));
        actions.push(Action::Emit(EventsEvent::Disconnected {
            error: Some(error),
        }));
        actions
    }

    fn drain(&mut self, terminal: impl Fn(String) -> EventsEvent) -> Vec<Action> {
        self.ops
            .drain(..)
            .map(|op| Action::Emit(terminal(op.id)))
            .collect()
    }

    fn find(&mut self, id: &str, kind: Kind) -> Option<&mut Operation> {
        self.ops
            .iter_mut()
            .find(|op| op.id == id && op.kind == kind)
    }

    fn take(&mut self, id: &str, kind: Option<Kind>) -> Option<Operation> {
        let at = self
            .ops
            .iter()
            .position(|op| op.id == id && kind.is_none_or(|kind| op.kind == kind))?;
        Some(self.ops.remove(at))
    }
}

fn unsubscribe(id: &str) -> String {
    json!({"type": "unsubscribe", "id": id}).to_string()
}

fn parse_event(message: &Value) -> Value {
    match message.get("event") {
        Some(Value::String(text)) => {
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.clone()))
        }
        Some(other) => other.clone(),
        None => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::tests::iam,
        error::{INVALID_BATCH, INVALID_CHANNEL, UNAUTHORIZED},
    };
    use std::collections::HashMap;

    const HTTP: &str = "https://abc.appsync-api.us-east-1.amazonaws.com/event";
    const HOST: &str = "abc.appsync-api.us-east-1.amazonaws.com";

    fn connection() -> EventsConnection {
        EventsConnection::new(EventsEndpoint::from_http_url(HTTP).unwrap(), 0)
    }

    fn key() -> Authorization {
        Authorization::ApiKey("da2-key".into())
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

    fn events(actions: &[Action]) -> Vec<EventsEvent> {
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

    fn ready(conn: &mut EventsConnection, timeout_ms: i64) {
        conn.opened();
        conn.received(
            &json!({"type": "connection_ack", "connectionTimeoutMs": timeout_ms}).to_string(),
            0,
        );
    }

    #[test]
    fn opening_sends_connection_init() {
        assert_eq!(
            sent(&connection().opened()),
            vec![json!({"type": "connection_init"})]
        );
    }

    #[test]
    fn the_ack_timeout_is_read_from_the_top_level() {
        let mut conn = connection();
        conn.opened();
        let actions = conn.received(
            r#"{"type":"connection_ack","connectionTimeoutMs":120000}"#,
            5,
        );
        assert_eq!(
            events(&actions),
            vec![EventsEvent::Connected {
                connection_timeout_ms: 120_000
            }]
        );
        assert_eq!(conn.next_deadline(), Some(120_005));
        let mut nested = connection();
        nested.opened();
        let actions = nested.received(
            r#"{"type":"connection_ack","payload":{"connectionTimeoutMs":1}}"#,
            0,
        );
        assert_eq!(
            events(&actions),
            vec![EventsEvent::Connected {
                connection_timeout_ms: DEFAULT_CONNECTION_TIMEOUT_MS
            }]
        );
    }

    #[test]
    fn subscribe_frames_carry_channel_and_authorization() {
        let mut conn = connection();
        conn.opened();
        assert!(
            conn.subscribe("s1", "/default/*", &key(), 0)
                .unwrap()
                .is_empty()
        );
        let frames = sent(&conn.received(
            r#"{"type":"connection_ack","connectionTimeoutMs":300000}"#,
            1,
        ));
        assert_eq!(
            frames,
            vec![
                json!({"type": "subscribe", "id": "s1", "channel": "/default/*", "authorization": {"host": HOST, "x-api-key": "da2-key"}})
            ]
        );
    }

    #[test]
    fn iam_subscribe_and_publish_sign_their_bodies() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        let sub = sent(
            &conn
                .subscribe("s1", "/default/chat", &iam(), 1_700_000_000_000)
                .unwrap(),
        );
        let expected = header_object(
            &iam(),
            HOST,
            HTTP,
            br#"{"channel":"/default/chat"}"#,
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(sub[0]["authorization"], Value::Object(expected));
        let publish = sent(
            &conn
                .publish(
                    "p1",
                    "/default/chat",
                    &[json!({"a": 1})],
                    &iam(),
                    1_700_000_000_000,
                )
                .unwrap(),
        );
        let body = r#"{"channel":"/default/chat","events":["{\"a\":1}"]}"#;
        let expected =
            header_object(&iam(), HOST, HTTP, body.as_bytes(), 1_700_000_000_000).unwrap();
        assert_eq!(publish[0]["authorization"], Value::Object(expected));
    }

    #[test]
    fn a_subscription_receives_parsed_events() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("s1", "/default/*", &key(), 0).unwrap();
        assert_eq!(
            events(&conn.received(r#"{"type":"subscribe_success","id":"s1"}"#, 1)),
            vec![EventsEvent::Subscribed { id: "s1".into() }]
        );
        assert_eq!(
            events(&conn.received(
                r#"{"type":"data","id":"s1","event":"{\"text\":\"hi\"}"}"#,
                2
            )),
            vec![EventsEvent::Data {
                id: "s1".into(),
                event: json!({"text": "hi"})
            }]
        );
        assert_eq!(
            events(&conn.received(r#"{"type":"data","id":"s1","event":"not json"}"#, 3)),
            vec![EventsEvent::Data {
                id: "s1".into(),
                event: json!("not json")
            }]
        );
        assert!(
            conn.received(r#"{"type":"data","id":"other","event":"1"}"#, 4)
                .is_empty()
        );
    }

    #[test]
    fn publish_frames_send_each_event_as_a_string_and_resolve_once() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        let frames = sent(
            &conn
                .publish(
                    "p1",
                    "/default/chat",
                    &[json!({"a": 1}), json!("b")],
                    &key(),
                    0,
                )
                .unwrap(),
        );
        assert_eq!(frames[0]["type"], "publish");
        assert_eq!(frames[0]["channel"], "/default/chat");
        assert_eq!(frames[0]["events"], json!(["{\"a\":1}", "\"b\""]));
        let actions = conn.received(r#"{"type":"publish_success","id":"p1","successful":[{"identifier":"x","index":0}],"failed":[]}"#, 1);
        let got = events(&actions);
        let [EventsEvent::Published { id, result }] = got.as_slice() else {
            panic!()
        };
        assert_eq!(id, "p1");
        assert_eq!(result.successful.len(), 1);
        assert!(
            conn.received(r#"{"type":"publish_success","id":"p1"}"#, 2)
                .is_empty()
        );
        assert!(!conn.has_operations());
    }

    #[test]
    fn publishes_are_batches_of_one_to_five() {
        let mut conn = connection();
        assert_eq!(
            conn.publish("p1", "/default/chat", &vec![json!(1); 6], &key(), 0)
                .unwrap_err()
                .code,
            INVALID_BATCH
        );
        assert_eq!(
            conn.publish("p1", "/default/chat", &[], &key(), 0)
                .unwrap_err()
                .code,
            INVALID_BATCH
        );
        assert_eq!(
            conn.publish("p1", "/default/*", &[json!(1)], &key(), 0)
                .unwrap_err()
                .code,
            INVALID_CHANNEL
        );
        assert!(
            conn.publish("p1", "/default/chat", &vec![json!(1); 5], &key(), 0)
                .is_ok()
        );
    }

    #[test]
    fn ids_are_validated_and_unique() {
        let mut conn = connection();
        assert_eq!(
            conn.subscribe("bad id", "/default/*", &key(), 0)
                .unwrap_err()
                .code,
            INVALID_ID
        );
        assert_eq!(
            conn.subscribe(&"x".repeat(129), "/default/*", &key(), 0)
                .unwrap_err()
                .code,
            INVALID_ID
        );
        conn.subscribe("a-b_c+1", "/default/*", &key(), 0).unwrap();
        assert_eq!(
            conn.publish("a-b_c+1", "/default/x", &[json!(1)], &key(), 0)
                .unwrap_err()
                .code,
            INVALID_ID
        );
    }

    #[test]
    fn operation_errors_fail_only_that_operation() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("s1", "/default/*", &key(), 0).unwrap();
        conn.publish("p1", "/default/x", &[json!(1)], &key(), 0)
            .unwrap();
        conn.subscribe("s2", "/default/*", &key(), 0).unwrap();
        let sub = events(&conn.received(r#"{"type":"subscribe_error","id":"s1","errors":[{"errorType":"UnauthorizedException","message":"no"}]}"#, 1));
        assert!(
            matches!(&sub[0], EventsEvent::Failed { id, error } if id == "s1" && error.code == UNAUTHORIZED)
        );
        let publish = events(&conn.received(r#"{"type":"publish_error","id":"p1","errors":[{"errorType":"BadRequest","message":"m"}]}"#, 1));
        assert!(
            matches!(&publish[0], EventsEvent::Failed { id, error } if id == "p1" && error.code == PUBLISH_FAILED && error.message == "BadRequest: m")
        );
        let generic = events(&conn.received(
            r#"{"type":"error","id":"s2","errors":[{"errorType":"X","message":"y"}]}"#,
            1,
        ));
        assert!(
            matches!(&generic[0], EventsEvent::Failed { error, .. } if error.code == SUBSCRIBE_FAILED)
        );
        assert!(!conn.is_closed());
    }

    #[test]
    fn unsubscribing_sends_unsubscribe_and_cancels_once() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("s1", "/default/*", &key(), 0).unwrap();
        conn.received(r#"{"type":"subscribe_success","id":"s1"}"#, 1);
        let actions = conn.unsubscribe("s1");
        assert_eq!(
            sent(&actions),
            vec![json!({"type": "unsubscribe", "id": "s1"})]
        );
        assert_eq!(
            events(&actions),
            vec![EventsEvent::Cancelled { id: "s1".into() }]
        );
        assert!(
            conn.received(r#"{"type":"unsubscribe_success","id":"s1"}"#, 2)
                .is_empty()
        );
        assert!(conn.unsubscribe("s1").is_empty());
        let mut queued = connection();
        queued.subscribe("s1", "/default/*", &key(), 0).unwrap();
        assert!(sent(&queued.unsubscribe("s1")).is_empty());
    }

    #[test]
    fn timeouts_fail_the_connection_or_the_operation() {
        let mut conn = connection();
        conn.opened();
        conn.subscribe("s1", "/default/*", &key(), 0).unwrap();
        let actions = conn.tick(ACK_TIMEOUT_MS);
        assert_eq!(closes(&actions), 1);
        assert!(
            matches!(&events(&actions)[0], EventsEvent::Failed { error, .. } if error.code == TIMEOUT)
        );

        let mut conn = connection();
        ready(&mut conn, 1_000);
        conn.received(r#"{"type":"ka"}"#, 600);
        assert!(conn.tick(1_599).is_empty());
        let actions = conn.tick(1_600);
        assert!(
            matches!(events(&actions).last(), Some(EventsEvent::Disconnected { error: Some(e) }) if e.code == CONNECTION_LOST)
        );

        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("s1", "/default/*", &key(), 10).unwrap();
        conn.publish("p1", "/default/x", &[json!(1)], &key(), 10)
            .unwrap();
        let actions = conn.tick(10 + OPERATION_TIMEOUT_MS);
        assert_eq!(
            sent(&actions),
            vec![json!({"type": "unsubscribe", "id": "s1"})]
        );
        assert_eq!(events(&actions).len(), 2);
        assert!(!conn.is_closed());
    }

    #[test]
    fn connection_errors_and_garbage_close_the_socket() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("s1", "/default/*", &key(), 0).unwrap();
        let actions = conn.received(
            r#"{"type":"error","errors":[{"errorType":"UnauthorizedException","message":"no"}]}"#,
            1,
        );
        assert_eq!(closes(&actions), 1);
        assert!(
            matches!(&events(&actions)[0], EventsEvent::Failed { error, .. } if error.code == UNAUTHORIZED)
        );
        let mut conn = connection();
        let actions = conn.received("{", 1);
        assert!(
            matches!(events(&actions).last(), Some(EventsEvent::Disconnected { error: Some(e) }) if e.code == PARSE_ERROR)
        );
        let mut conn = connection();
        let actions = conn.received(
            r#"{"type":"connection_error","errors":[{"errorType":"X","message":"y"}]}"#,
            1,
        );
        assert!(
            matches!(events(&actions).last(), Some(EventsEvent::Disconnected { error: Some(e) }) if e.code == CONNECTION_FAILED)
        );
    }

    #[test]
    fn a_connection_error_with_an_id_still_fails_the_connection() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("s1", "/default/*", &key(), 0).unwrap();
        let actions = conn.received(
            r#"{"type":"connection_error","id":"s1","errors":[{"errorType":"UnauthorizedException","message":"no"}]}"#,
            1,
        );
        assert_eq!(closes(&actions), 1);
        assert!(
            matches!(&events(&actions)[0], EventsEvent::Failed { id, error } if id == "s1" && error.code == UNAUTHORIZED)
        );
        assert!(conn.is_closed());
    }

    #[test]
    fn every_operation_resolves_exactly_once_across_a_disconnect() {
        let mut conn = connection();
        let mut log = conn.opened();
        log.extend(conn.subscribe("queued", "/default/*", &key(), 0).unwrap());
        log.extend(
            conn.publish("queued-publish", "/default/x", &[json!(1)], &key(), 0)
                .unwrap(),
        );
        log.extend(conn.received(
            r#"{"type":"connection_ack","connectionTimeoutMs":300000}"#,
            1,
        ));
        log.extend(conn.subscribe("active", "/default/*", &key(), 1).unwrap());
        log.extend(conn.received(r#"{"type":"subscribe_success","id":"active"}"#, 2));
        log.extend(
            conn.publish("done", "/default/x", &[json!(1)], &key(), 2)
                .unwrap(),
        );
        log.extend(conn.received(
            r#"{"type":"publish_success","id":"done","successful":[],"failed":[]}"#,
            3,
        ));
        log.extend(
            conn.subscribe("cancelled", "/default/*", &key(), 3)
                .unwrap(),
        );
        log.extend(conn.unsubscribe("cancelled"));
        log.extend(conn.closed(1006));
        log.extend(conn.closed(1006));
        log.extend(conn.close());
        log.extend(conn.tick(i64::MAX));
        log.extend(conn.received(r#"{"type":"publish_success","id":"queued-publish"}"#, 4));

        let mut terminals: HashMap<String, usize> = HashMap::new();
        let mut disconnects = 0;
        for event in events(&log) {
            match event {
                EventsEvent::Published { id, .. }
                | EventsEvent::Failed { id, .. }
                | EventsEvent::Cancelled { id } => {
                    *terminals.entry(id).or_default() += 1;
                }
                EventsEvent::Disconnected { .. } => disconnects += 1,
                _ => {}
            }
        }
        for id in ["queued", "queued-publish", "active", "done", "cancelled"] {
            assert_eq!(terminals.get(id), Some(&1), "{id}");
        }
        assert_eq!(disconnects, 1);
        assert_eq!(
            conn.subscribe("again", "/default/*", &key(), 5)
                .unwrap_err()
                .code,
            CONNECTION_CLOSED
        );
    }

    #[test]
    fn closing_cancels_everything_once() {
        let mut conn = connection();
        ready(&mut conn, 300_000);
        conn.subscribe("s1", "/default/*", &key(), 0).unwrap();
        conn.publish("p1", "/default/x", &[json!(1)], &key(), 0)
            .unwrap();
        let actions = conn.close();
        assert_eq!(closes(&actions), 1);
        assert_eq!(
            events(&actions),
            vec![
                EventsEvent::Cancelled { id: "s1".into() },
                EventsEvent::Cancelled { id: "p1".into() },
                EventsEvent::Disconnected { error: None },
            ]
        );
        assert!(conn.close().is_empty() && conn.closed(1000).is_empty());
    }

    #[test]
    fn debug_never_prints_credentials_frames_or_events() {
        let mut conn = connection();
        conn.opened();
        let secret = Authorization::ApiKey("da2-secret-key".into());
        conn.subscribe("s1", "/default/*", &secret, 0).unwrap();
        conn.publish("p1", "/default/chat", &[json!("private-event")], &secret, 0)
            .unwrap();
        let mut actions = conn.received(r#"{"type":"connection_ack"}"#, 1);
        actions.extend(conn.received(
            r#"{"type":"data","id":"s1","event":"\"private-message\""}"#,
            2,
        ));
        actions.extend(
            conn.publish("p2", "/default/chat", &[json!("private-event")], &iam(), 3)
                .unwrap(),
        );
        let printed = format!("{conn:?} {actions:?}");
        for leak in [
            "da2-secret-key",
            "private-event",
            "private-message",
            "session-token-example",
            "wJalr",
        ] {
            assert!(!printed.contains(leak), "{leak} in {printed}");
        }
        assert!(printed.contains("Send(<") && printed.contains("Data { id: \"s1\", .. }"));
    }
}
