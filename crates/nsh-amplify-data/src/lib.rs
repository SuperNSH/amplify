//! AppSync GraphQL over HTTPS and a Sans-I/O `graphql-ws` Real-Time state machine.

pub mod auth;
pub mod client;
pub mod endpoint;
pub mod error;
pub mod graphql;
pub mod live;
pub mod realtime;

pub use crate::{
    auth::{AuthMode, Authorization},
    client::{DataClient, DataConfig, HttpSend, REQUEST_TIMEOUT_MS},
    endpoint::{ConnectAuthTransport, RealtimeEndpoint, SocketRequest, connect_request},
    graphql::{
        GraphQLError, GraphQLRequest, GraphQLResponse, build_request, graphql, parse_response,
    },
    live::{DataRealtime, DataSubscription, ReconnectOptions, RefreshAuth, SubscriptionHandlers},
    realtime::{Action, RealtimeConnection, RealtimeEvent},
};
