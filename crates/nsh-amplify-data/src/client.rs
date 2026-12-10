use nsh_amplify_core::{AmplifyError, DataOutputs};

use crate::{
    auth::{AuthMode, Authorization},
    endpoint::{ConnectAuthTransport, RealtimeEndpoint, SocketRequest, connect_request},
    graphql::{self, GraphQLRequest, GraphQLResponse},
    realtime::RealtimeConnection,
};

/// The `data` block of `amplify_outputs.json`.
#[derive(Clone, PartialEq, Eq)]
pub struct DataConfig {
    pub url: String,
    pub region: String,
    pub api_key: Option<String>,
    pub default_auth_mode: AuthMode,
}

impl std::fmt::Debug for DataConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataConfig")
            .field("url", &self.url)
            .field("region", &self.region)
            .field("default_auth_mode", &self.default_auth_mode)
            .finish_non_exhaustive()
    }
}

impl DataConfig {
    pub fn from_outputs(outputs: &DataOutputs) -> Result<Self, AmplifyError> {
        Ok(Self {
            url: outputs.url.clone(),
            region: outputs.aws_region.clone(),
            api_key: outputs.api_key.clone(),
            default_auth_mode: AuthMode::parse(&outputs.default_authorization_type)?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct DataClient {
    config: DataConfig,
    endpoint: RealtimeEndpoint,
}

impl DataClient {
    pub fn new(config: DataConfig) -> Result<Self, AmplifyError> {
        let endpoint = RealtimeEndpoint::from_graphql_url(&config.url)?;
        Ok(Self { config, endpoint })
    }

    pub fn config(&self) -> &DataConfig {
        &self.config
    }

    pub fn endpoint(&self) -> &RealtimeEndpoint {
        &self.endpoint
    }

    /// The configured API key as an `Authorization`, if the outputs carry one.
    pub fn api_key(&self) -> Option<Authorization> {
        self.config.api_key.clone().map(Authorization::ApiKey)
    }

    pub async fn graphql(
        &self,
        request: &GraphQLRequest,
        auth: &Authorization,
    ) -> Result<GraphQLResponse, AmplifyError> {
        graphql::graphql(&self.config.url, auth, request).await
    }

    /// The handshake to open and a fresh state machine to drive over it.
    pub fn connect(
        &self,
        auth: &Authorization,
        transport: ConnectAuthTransport,
        unix_ms: i64,
    ) -> Result<(SocketRequest, RealtimeConnection), AmplifyError> {
        let request = connect_request(&self.endpoint, auth, transport, unix_ms)?;
        Ok((
            request,
            RealtimeConnection::new(self.endpoint.clone(), unix_ms),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outputs() -> DataOutputs {
        DataOutputs {
            aws_region: "us-east-1".into(),
            url: "https://abc.appsync-api.us-east-1.amazonaws.com/graphql".into(),
            api_key: Some("da2-fakefixturekey".into()),
            default_authorization_type: "API_KEY".into(),
            authorization_types: vec!["AWS_IAM".into()],
        }
    }

    #[test]
    fn config_reads_the_data_outputs() {
        let config = DataConfig::from_outputs(&outputs()).unwrap();
        assert_eq!(config.default_auth_mode, AuthMode::ApiKey);
        assert_eq!(config.region, "us-east-1");
        assert!(!format!("{config:?}").contains("da2-fakefixturekey"));
    }

    #[test]
    fn a_client_opens_sockets_with_no_custom_headers() {
        let client = DataClient::new(DataConfig::from_outputs(&outputs()).unwrap()).unwrap();
        let auth = client.api_key().unwrap();
        let (request, mut conn) = client
            .connect(&auth, ConnectAuthTransport::Subprotocol, 0)
            .unwrap();
        assert_eq!(request.protocols[0], "graphql-ws");
        assert!(request.to_websocket_request().headers.is_empty());
        assert_eq!(conn.next_deadline(), Some(crate::realtime::ACK_TIMEOUT_MS));
        assert!(!conn.opened().is_empty());
    }
}
