use nsh_amplify_core::{AmplifyError, error::PARSE_ERROR, now_unix_ms, send};
use nsh_core::platform::{HttpBody, HttpRequest};
use serde_json::{Value, json};

use crate::{
    auth::{Authorization, http_headers},
    endpoint::EventsEndpoint,
    error::{HTTP_ERROR, UNAUTHORIZED},
    validate::{validate_batch, validate_channel},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishSuccess {
    pub identifier: String,
    pub index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishFailure {
    pub identifier: String,
    pub index: usize,
    pub code: Option<String>,
    pub message: String,
}

/// Per-event outcomes; a publish can partly succeed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PublishResult {
    pub successful: Vec<PublishSuccess>,
    pub failed: Vec<PublishFailure>,
}

impl PublishResult {
    pub(crate) fn from_json(value: &Value) -> Self {
        let items = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        let identifier = |item: &Value| {
            item.get("identifier")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let index = |item: &Value| {
            item.get("index")
                .and_then(Value::as_u64)
                .unwrap_or_default() as usize
        };
        Self {
            successful: items("successful")
                .iter()
                .map(|item| PublishSuccess {
                    identifier: identifier(item),
                    index: index(item),
                })
                .collect(),
            failed: items("failed")
                .iter()
                .map(|item| PublishFailure {
                    identifier: identifier(item),
                    index: index(item),
                    code: match item.get("code") {
                        Some(Value::String(code)) => Some(code.clone()),
                        Some(Value::Number(code)) => Some(code.to_string()),
                        _ => None,
                    },
                    message: item
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                })
                .collect(),
        }
    }
}

/// Each event travels as its own JSON string.
pub(crate) fn encode_events(events: &[Value]) -> Result<Vec<String>, AmplifyError> {
    validate_batch(events.len())?;
    Ok(events.iter().map(Value::to_string).collect())
}

/// `errorType: message` of a frame's or body's first error; `Unauthorized*` becomes `events/unauthorized`.
pub(crate) fn errors_error(errors: Option<&Value>, code: &str) -> AmplifyError {
    let first = errors
        .and_then(Value::as_array)
        .and_then(|items| items.first());
    let kind = first
        .and_then(|error| error.get("errorType"))
        .and_then(Value::as_str);
    let message = first
        .and_then(|error| error.get("message"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let unauthorized = errors.and_then(Value::as_array).is_some_and(|items| {
        items.iter().any(|error| {
            error
                .get("errorType")
                .and_then(Value::as_str)
                .is_some_and(|kind| kind.contains("Unauthorized"))
        })
    });
    let code = if unauthorized { UNAUTHORIZED } else { code };
    let summary = match (kind, first) {
        (Some(kind), _) => format!("{kind}: {message}"),
        (None, Some(_)) => message.to_owned(),
        (None, None) => "no error detail".to_owned(),
    };
    AmplifyError::new(code, summary)
}

pub fn build_publish_request(
    endpoint: &EventsEndpoint,
    channel: &str,
    events: &[Value],
    auth: &Authorization,
    unix_ms: i64,
) -> Result<HttpRequest, AmplifyError> {
    validate_channel(channel, false)?;
    let body = json!({"channel": channel, "events": encode_events(events)?})
        .to_string()
        .into_bytes();
    let mut http = HttpRequest::new("POST", endpoint.http_url.as_str());
    http.headers = http_headers(auth, &endpoint.http_url, &body, unix_ms)?;
    http.body = HttpBody::Bytes(body);
    Ok(http)
}

pub fn parse_publish_response(status: u16, body: &[u8]) -> Result<PublishResult, AmplifyError> {
    let parsed: Option<Value> = serde_json::from_slice(body).ok();
    let errors = parsed.as_ref().and_then(|value| value.get("errors"));
    if status == 401 || status == 403 {
        let mut error = errors_error(errors, UNAUTHORIZED);
        error.code = UNAUTHORIZED.to_owned();
        error.message = format!("HTTP {status}: {}", error.message);
        return Err(error);
    }
    if !(200..300).contains(&status) {
        let mut error = errors_error(errors, HTTP_ERROR);
        error.message = format!("HTTP {status}: {}", error.message);
        return Err(error);
    }
    match parsed {
        Some(value @ Value::Object(_)) => Ok(PublishResult::from_json(&value)),
        _ => Err(AmplifyError::new(
            PARSE_ERROR,
            format!("HTTP {status} body is not a JSON object"),
        )),
    }
}

pub async fn publish(
    endpoint: &EventsEndpoint,
    channel: &str,
    events: &[Value],
    auth: &Authorization,
) -> Result<PublishResult, AmplifyError> {
    let http = build_publish_request(endpoint, channel, events, auth, now_unix_ms())?;
    let response = send(http).await?;
    parse_publish_response(response.status(), &response.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::tests::iam,
        error::{INVALID_BATCH, INVALID_CHANNEL},
    };

    fn endpoint() -> EventsEndpoint {
        EventsEndpoint::from_http_url("https://abc.appsync-api.us-east-1.amazonaws.com/event")
            .unwrap()
    }

    #[test]
    fn the_body_holds_each_event_as_a_json_string() {
        let events = [json!({"text": "hi"}), json!(7)];
        let http = build_publish_request(
            &endpoint(),
            "/default/chat",
            &events,
            &Authorization::ApiKey("k".into()),
            0,
        )
        .unwrap();
        assert_eq!(http.method, "POST");
        assert_eq!(
            http.url,
            "https://abc.appsync-api.us-east-1.amazonaws.com/event"
        );
        let HttpBody::Bytes(body) = &http.body else {
            panic!()
        };
        assert_eq!(
            serde_json::from_slice::<Value>(body).unwrap(),
            json!({"channel": "/default/chat", "events": ["{\"text\":\"hi\"}", "7"]})
        );
        assert!(
            http.headers
                .iter()
                .any(|(k, v)| k == "x-api-key" && v == "k")
        );
        assert!(!http.headers.iter().any(
            |(k, _)| k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length")
        ));
    }

    #[test]
    fn iam_publishes_sign_the_exact_body() {
        let events = [json!({"a": 1})];
        let http = build_publish_request(
            &endpoint(),
            "/default/chat",
            &events,
            &iam(),
            1_700_000_000_000,
        )
        .unwrap();
        let HttpBody::Bytes(body) = &http.body else {
            panic!()
        };
        assert_eq!(
            http.headers,
            http_headers(&iam(), &endpoint().http_url, body, 1_700_000_000_000).unwrap()
        );
    }

    #[test]
    fn publishes_take_one_to_five_events_on_a_concrete_channel() {
        let auth = Authorization::ApiKey("k".into());
        let six = vec![json!(1); 6];
        assert_eq!(
            build_publish_request(&endpoint(), "/default/chat", &six, &auth, 0)
                .unwrap_err()
                .code,
            INVALID_BATCH
        );
        assert_eq!(
            build_publish_request(&endpoint(), "/default/chat", &[], &auth, 0)
                .unwrap_err()
                .code,
            INVALID_BATCH
        );
        assert_eq!(
            build_publish_request(&endpoint(), "/default/*", &[json!(1)], &auth, 0)
                .unwrap_err()
                .code,
            INVALID_CHANNEL
        );
        assert!(
            build_publish_request(&endpoint(), "/default/chat", &vec![json!(1); 5], &auth, 0)
                .is_ok()
        );
    }

    #[test]
    fn responses_report_each_event() {
        let result = parse_publish_response(
            200,
            br#"{"successful":[{"identifier":"a","index":0}],"failed":[{"identifier":"b","index":1,"code":400,"message":"too big"}]}"#,
        )
        .unwrap();
        assert_eq!(
            result.successful,
            vec![PublishSuccess {
                identifier: "a".into(),
                index: 0
            }]
        );
        assert_eq!(result.failed[0].code.as_deref(), Some("400"));
        assert_eq!(result.failed[0].message, "too big");
    }

    #[test]
    fn failed_publishes_have_codes() {
        let error = parse_publish_response(
            401,
            br#"{"errors":[{"errorType":"UnauthorizedException","message":"no"}]}"#,
        )
        .unwrap_err();
        assert_eq!(error.code, UNAUTHORIZED);
        assert_eq!(error.message, "HTTP 401: UnauthorizedException: no");
        assert_eq!(
            parse_publish_response(500, b"").unwrap_err().code,
            HTTP_ERROR
        );
        assert_eq!(
            parse_publish_response(200, b"nope").unwrap_err().code,
            PARSE_ERROR
        );
    }
}
