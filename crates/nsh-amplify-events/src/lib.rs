//! AppSync Events: a Sans-I/O `aws-appsync-event-ws` pub/sub state machine and the HTTP `/event` publisher.

pub mod auth;
pub mod client;
pub mod endpoint;
pub mod error;
pub mod live;
pub mod publish;
pub mod realtime;
pub mod validate;

pub use crate::{
    auth::{AuthMode, Authorization},
    client::{EventsClient, EventsConfig, HttpSend, REQUEST_TIMEOUT_MS},
    endpoint::{EventsEndpoint, SocketRequest, connect_request},
    live::{ChannelHandlers, EventsRealtime, EventsSubscription, ReconnectOptions, RefreshAuth},
    publish::{
        PublishFailure, PublishResult, PublishSuccess, build_publish_request,
        parse_publish_response, publish,
    },
    realtime::{Action, EventsConnection, EventsEvent},
    validate::{MAX_BATCH, validate_channel, validate_id},
};
