use nsh_amplify_core::{AmplifyError, EventsOutputs};
use serde_json::Value;

use crate::{
    auth::{AuthMode, Authorization},
    endpoint::{EventsEndpoint, SocketRequest, connect_request},
    publish::{self, PublishResult},
    realtime::EventsConnection,
};

/// `custom.events` in `amplify_outputs.json`.
#[derive(Clone, PartialEq, Eq)]
pub struct EventsConfig {
    pub url: String,
    pub region: String,
    pub api_key: Option<String>,
    pub default_auth_mode: AuthMode,
}

impl std::fmt::Debug for EventsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventsConfig")
            .field("url", &self.url)
            .field("region", &self.region)
            .field("default_auth_mode", &self.default_auth_mode)
            .finish_non_exhaustive()
    }
}

impl EventsConfig {
    pub fn from_outputs(outputs: &EventsOutputs) -> Result<Self, AmplifyError> {
        Ok(Self {
            url: outputs.url.clone(),
            region: outputs.aws_region.clone(),
            api_key: outputs.api_key.clone(),
            default_auth_mode: AuthMode::parse(&outputs.default_authorization_type)?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct EventsClient {
    config: EventsConfig,
    endpoint: EventsEndpoint,
}

impl EventsClient {
    pub fn new(config: EventsConfig) -> Result<Self, AmplifyError> {
        let endpoint = EventsEndpoint::from_http_url(&config.url)?;
        Ok(Self { config, endpoint })
    }

    pub fn config(&self) -> &EventsConfig {
        &self.config
    }

    pub fn endpoint(&self) -> &EventsEndpoint {
        &self.endpoint
    }

    /// The configured API key as an `Authorization`, if the outputs carry one.
    pub fn api_key(&self) -> Option<Authorization> {
        self.config.api_key.clone().map(Authorization::ApiKey)
    }

    /// Publishes 1 to 5 events over HTTP POST `/event`.
    pub async fn publish(
        &self,
        channel: &str,
        events: &[Value],
        auth: &Authorization,
    ) -> Result<PublishResult, AmplifyError> {
        publish::publish(&self.endpoint, channel, events, auth).await
    }

    /// The handshake to open and a fresh state machine to drive over it.
    pub fn connect(
        &self,
        auth: &Authorization,
        unix_ms: i64,
    ) -> Result<(SocketRequest, EventsConnection), AmplifyError> {
        let request = connect_request(&self.endpoint, auth, unix_ms)?;
        Ok((
            request,
            EventsConnection::new(self.endpoint.clone(), unix_ms),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outputs() -> EventsOutputs {
        EventsOutputs {
            url: "https://abc.appsync-api.us-east-1.amazonaws.com/event".into(),
            aws_region: "us-east-1".into(),
            default_authorization_type: "API_KEY".into(),
            api_key: Some("da2-fakefixturekey".into()),
        }
    }

    #[test]
    fn config_reads_custom_events() {
        let config = EventsConfig::from_outputs(&outputs()).unwrap();
        assert_eq!(config.default_auth_mode, AuthMode::ApiKey);
        assert!(!format!("{config:?}").contains("da2-fakefixturekey"));
    }

    #[test]
    fn a_client_opens_sockets_with_no_custom_headers() {
        let client = EventsClient::new(EventsConfig::from_outputs(&outputs()).unwrap()).unwrap();
        let (request, mut conn) = client.connect(&client.api_key().unwrap(), 0).unwrap();
        assert_eq!(request.protocols[0], "aws-appsync-event-ws");
        assert!(request.to_websocket_request().headers.is_empty());
        assert!(!conn.opened().is_empty());
    }
}
