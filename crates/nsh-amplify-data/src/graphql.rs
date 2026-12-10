use nsh_amplify_core::{AmplifyError, error::PARSE_ERROR, now_unix_ms, send};
use nsh_core::platform::{HttpBody, HttpRequest};
use serde_json::{Map, Value};

use crate::{
    auth::{Authorization, http_headers},
    error::{GRAPHQL_ERROR, HTTP_ERROR, UNAUTHORIZED},
};

#[derive(Clone, PartialEq)]
pub struct GraphQLRequest {
    pub query: String,
    pub variables: Value,
    pub operation_name: Option<String>,
}

// Variables (and literals inlined in the query) are user data; Debug shows neither.
impl std::fmt::Debug for GraphQLRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphQLRequest")
            .field("operation_name", &self.operation_name)
            .field("query_len", &self.query.len())
            .finish_non_exhaustive()
    }
}

impl GraphQLRequest {
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            variables: Value::Object(Map::new()),
            operation_name: None,
        }
    }

    pub fn with_variables(mut self, variables: Value) -> Self {
        self.variables = variables;
        self
    }

    /// The JSON body; also the `data` string a Real-Time `start` carries.
    pub fn body(&self) -> String {
        let mut body = Map::new();
        body.insert("query".to_owned(), Value::from(self.query.as_str()));
        body.insert("variables".to_owned(), self.variables.clone());
        if let Some(name) = &self.operation_name {
            body.insert("operationName".to_owned(), Value::from(name.as_str()));
        }
        Value::Object(body).to_string()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct GraphQLError {
    pub message: String,
    pub error_type: Option<String>,
    pub raw: Value,
}

impl GraphQLError {
    pub(crate) fn list(value: Option<&Value>) -> Vec<Self> {
        let Some(Value::Array(items)) = value else {
            return Vec::new();
        };
        items
            .iter()
            .map(|raw| Self {
                message: raw
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                error_type: raw
                    .get("errorType")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                raw: raw.clone(),
            })
            .collect()
    }

    /// `errorType: message` of the first error, for an `AmplifyError` message.
    pub(crate) fn summary(errors: &[Self]) -> String {
        match errors.first() {
            Some(first) => match &first.error_type {
                Some(kind) => format!("{kind}: {}", first.message),
                None => first.message.clone(),
            },
            None => "no error detail".to_owned(),
        }
    }

    pub(crate) fn is_unauthorized(errors: &[Self]) -> bool {
        errors.iter().any(|error| {
            matches!(error.error_type.as_deref(), Some(kind) if kind.contains("Unauthorized"))
        })
    }
}

/// A 2xx answer. `errors` may be non-empty next to partial `data`.
#[derive(Clone, PartialEq)]
pub struct GraphQLResponse {
    pub data: Value,
    pub errors: Vec<GraphQLError>,
}

// `data` is the message body; Debug shows only the errors.
impl std::fmt::Debug for GraphQLResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphQLResponse")
            .field("errors", &self.errors)
            .finish_non_exhaustive()
    }
}

pub fn build_request(
    url: &str,
    auth: &Authorization,
    request: &GraphQLRequest,
    unix_ms: i64,
) -> Result<HttpRequest, AmplifyError> {
    let body = request.body().into_bytes();
    let mut http = HttpRequest::new("POST", url);
    http.headers = http_headers(auth, url, &body, unix_ms)?;
    http.body = HttpBody::Bytes(body);
    Ok(http)
}

pub fn parse_response(status: u16, body: &[u8]) -> Result<GraphQLResponse, AmplifyError> {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let errors = GraphQLError::list(parsed.as_ref().and_then(|value| value.get("errors")));
    if status == 401
        || status == 403
        || ((200..300).contains(&status)
            && GraphQLError::is_unauthorized(&errors)
            && data_of(&parsed).is_null())
    {
        return Err(AmplifyError::new(
            UNAUTHORIZED,
            format!("HTTP {status}: {}", GraphQLError::summary(&errors)),
        ));
    }
    if !(200..300).contains(&status) {
        return Err(AmplifyError::new(
            HTTP_ERROR,
            format!("HTTP {status}: {}", GraphQLError::summary(&errors)),
        ));
    }
    let Some(Value::Object(_)) = parsed else {
        return Err(AmplifyError::new(
            PARSE_ERROR,
            format!("HTTP {status} body is not a JSON object"),
        ));
    };
    let data = data_of(&parsed);
    if data.is_null() && !errors.is_empty() {
        return Err(AmplifyError::new(
            GRAPHQL_ERROR,
            GraphQLError::summary(&errors),
        ));
    }
    Ok(GraphQLResponse { data, errors })
}

fn data_of(parsed: &Option<Value>) -> Value {
    parsed
        .as_ref()
        .and_then(|value| value.get("data"))
        .cloned()
        .unwrap_or(Value::Null)
}

pub async fn graphql(
    url: &str,
    auth: &Authorization,
    request: &GraphQLRequest,
) -> Result<GraphQLResponse, AmplifyError> {
    let http = build_request(url, auth, request, now_unix_ms())?;
    let response = send(http).await?;
    parse_response(response.status(), &response.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::iam;
    use serde_json::json;

    const URL: &str = "https://abc.appsync-api.us-east-1.amazonaws.com/graphql";

    #[test]
    fn the_body_carries_query_variables_and_operation_name() {
        let mut request = GraphQLRequest::new("query Q { a }").with_variables(json!({"id": "1"}));
        assert_eq!(
            serde_json::from_str::<Value>(&request.body()).unwrap(),
            json!({"query": "query Q { a }", "variables": {"id": "1"}})
        );
        request.operation_name = Some("Q".into());
        assert_eq!(
            serde_json::from_str::<Value>(&request.body()).unwrap()["operationName"],
            "Q"
        );
    }

    #[test]
    fn requests_are_json_posts_to_the_endpoint() {
        let request = GraphQLRequest::new("{ a }");
        let http =
            build_request(URL, &Authorization::ApiKey("da2-key".into()), &request, 0).unwrap();
        assert_eq!(http.method, "POST");
        assert_eq!(http.url, URL);
        assert_eq!(http.body, HttpBody::Bytes(request.body().into_bytes()));
        assert!(
            http.headers
                .iter()
                .any(|(k, v)| k == "x-api-key" && v == "da2-key")
        );
        assert!(!http.headers.iter().any(
            |(k, _)| k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length")
        ));
    }

    #[test]
    fn iam_requests_sign_the_exact_body() {
        let request = GraphQLRequest::new("{ a }");
        let http = build_request(URL, &iam(), &request, 1_700_000_000_000).unwrap();
        let expected =
            http_headers(&iam(), URL, request.body().as_bytes(), 1_700_000_000_000).unwrap();
        assert_eq!(http.headers, expected);
    }

    #[test]
    fn data_resolves_with_partial_errors_kept() {
        let ok = parse_response(200, br#"{"data":{"a":1}}"#).unwrap();
        assert_eq!(ok.data, json!({"a": 1}));
        assert!(ok.errors.is_empty());
        let partial = parse_response(
            200,
            br#"{"data":{"a":null},"errors":[{"message":"m","errorType":"T"}]}"#,
        )
        .unwrap();
        assert_eq!(partial.errors[0].error_type.as_deref(), Some("T"));
    }

    #[test]
    fn errors_without_data_are_a_graphql_error() {
        let error = parse_response(
            200,
            br#"{"data":null,"errors":[{"message":"bad field","errorType":"ValidationError"}]}"#,
        )
        .unwrap_err();
        assert_eq!(error.code, GRAPHQL_ERROR);
        assert_eq!(error.message, "ValidationError: bad field");
    }

    #[test]
    fn auth_failures_are_unauthorized() {
        let body = br#"{"errors":[{"errorType":"UnauthorizedException","message":"You are not authorized"}]}"#;
        assert_eq!(parse_response(401, body).unwrap_err().code, UNAUTHORIZED);
        assert_eq!(parse_response(403, b"").unwrap_err().code, UNAUTHORIZED);
        assert_eq!(
            parse_response(
                200,
                br#"{"data":null,"errors":[{"errorType":"Unauthorized","message":"no"}]}"#
            )
            .unwrap_err()
            .code,
            UNAUTHORIZED
        );
    }

    #[test]
    fn other_statuses_and_bodies_fail_with_codes() {
        let error = parse_response(500, b"boom").unwrap_err();
        assert_eq!(error.code, HTTP_ERROR);
        assert_eq!(error.message, "HTTP 500: no error detail");
        assert_eq!(
            parse_response(200, b"not json").unwrap_err().code,
            PARSE_ERROR
        );
        assert_eq!(parse_response(200, b"[1]").unwrap_err().code, PARSE_ERROR);
    }

    #[test]
    fn debug_never_prints_variables_or_data() {
        let request = GraphQLRequest::new("query Q { a }")
            .with_variables(serde_json::json!({"note": "private-variable"}));
        let response = parse_response(200, br#"{"data":{"a":"private-data"}}"#).unwrap();
        let printed = format!("{request:?} {response:?}");
        assert!(!printed.contains("private-variable") && !printed.contains("private-data"));
    }
}
