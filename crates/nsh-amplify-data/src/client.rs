use std::rc::Rc;

use nsh_amplify_core::{
    AmplifyError, DataOutputs, HttpRequest, HttpResponse, LocalFuture, Retry, RetryPolicy,
    SessionProvider, now_unix_ms, send_with_retry, with_timeout,
};

use crate::{
    auth::{AuthMode, Authorization},
    endpoint::{ConnectAuthTransport, RealtimeEndpoint, SocketRequest, connect_request},
    error::{INVALID_AUTH_MODE, MISSING_CREDENTIALS},
    graphql::{self, GraphQLRequest, GraphQLResponse},
    live::RefreshAuth,
    realtime::RealtimeConnection,
};

pub const REQUEST_TIMEOUT_MS: u64 = 30_000;

pub type HttpSend =
    Rc<dyn Fn(HttpRequest) -> LocalFuture<'static, Result<HttpResponse, AmplifyError>>>;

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

#[derive(Clone)]
pub struct DataClient {
    config: DataConfig,
    endpoint: RealtimeEndpoint,
    provider: Option<Rc<dyn SessionProvider>>,
    send: HttpSend,
    timeout_ms: u64,
    retry: RetryPolicy,
}

impl std::fmt::Debug for DataClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DataClient {
    pub fn new(config: DataConfig) -> Result<Self, AmplifyError> {
        let endpoint = RealtimeEndpoint::from_graphql_url(&config.url)?;
        Ok(Self {
            config,
            endpoint,
            provider: None,
            send: Rc::new(|request| Box::pin(nsh_amplify_core::send(request))),
            timeout_ms: REQUEST_TIMEOUT_MS,
            retry: RetryPolicy::default(),
        })
    }

    pub fn with_auth(mut self, provider: Rc<dyn SessionProvider>) -> Self {
        self.provider = Some(provider);
        self
    }

    pub fn with_transport(mut self, send: HttpSend) -> Self {
        self.send = send;
        self
    }

    pub fn with_request_timeout(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    pub async fn authorization(
        &self,
        mode: Option<AuthMode>,
    ) -> Result<Authorization, AmplifyError> {
        let mode = mode.unwrap_or(self.config.default_auth_mode);
        derive(mode, &self.config, self.provider.as_deref()).await
    }

    pub(crate) fn refresher(&self, mode: AuthMode) -> Option<RefreshAuth> {
        let provider = Rc::clone(self.provider.as_ref()?);
        if !matches!(mode, AuthMode::UserPool | AuthMode::Iam) {
            return None;
        }
        let config = self.config.clone();
        Some(Rc::new(move || {
            let provider = Rc::clone(&provider);
            let config = config.clone();
            Box::pin(async move { derive(mode, &config, Some(provider.as_ref())).await })
        }))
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
        let kind = if request
            .query
            .split(|c: char| !c.is_ascii_alphabetic())
            .any(|word| word == "mutation")
        {
            Retry::Throttled
        } else {
            Retry::Idempotent
        };
        let attempts = async {
            let response = send_with_retry(&self.retry, kind, || async {
                let http = graphql::build_request(&self.config.url, auth, request, now_unix_ms())?;
                (self.send)(http).await
            })
            .await?;
            graphql::parse_response(response.status(), &response.body)
        };
        with_timeout(attempts, self.timeout_ms).await
    }

    pub async fn graphql_with_auth(
        &self,
        request: &GraphQLRequest,
        mode: Option<AuthMode>,
    ) -> Result<GraphQLResponse, AmplifyError> {
        let auth = with_timeout(self.authorization(mode), self.timeout_ms).await?;
        self.graphql(request, &auth).await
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

async fn derive(
    mode: AuthMode,
    config: &DataConfig,
    provider: Option<&dyn SessionProvider>,
) -> Result<Authorization, AmplifyError> {
    let missing = |what: &str| {
        AmplifyError::new(
            MISSING_CREDENTIALS,
            format!("{} needs {what}", mode.as_str()),
        )
    };
    let session = || async {
        let provider = provider.ok_or_else(|| missing("an auth provider; call with_auth"))?;
        provider.provider_session(false).await
    };
    match mode {
        AuthMode::ApiKey => config
            .api_key
            .clone()
            .map(Authorization::ApiKey)
            .ok_or_else(|| missing("an api_key in amplify_outputs")),
        AuthMode::UserPool => session()
            .await?
            .access_token
            .map(Authorization::UserPool)
            .ok_or_else(|| missing("a signed-in user")),
        AuthMode::Iam => {
            let session = session().await?;
            match session.credentials {
                Some(credentials) => Ok(Authorization::Iam {
                    credentials,
                    region: config.region.clone(),
                }),
                None => Err(session
                    .credentials_error
                    .unwrap_or_else(|| missing("AWS credentials"))),
            }
        }
        AuthMode::Lambda | AuthMode::Oidc => Err(AmplifyError::new(
            INVALID_AUTH_MODE,
            format!("pass the {} token yourself", mode.as_str()),
        )),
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
