use nsh_amplify_core::{AmplifyError, AwsCredentials, SigV4Request, sign_request};
use serde_json::{Map, Value};

use crate::error::{INVALID_AUTH_MODE, MISSING_CREDENTIALS};

const SERVICE: &str = "appsync";
const JSON: &str = "application/json";
// AppSync rebuilds the canonical request from these exact header values.
const IAM_ACCEPT: &str = "application/json, text/javascript";
const IAM_CONTENT_ENCODING: &str = "amz-1.0";
const IAM_CONTENT_TYPE: &str = "application/json; charset=UTF-8";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    ApiKey,
    UserPool,
    Iam,
    Lambda,
    Oidc,
}

impl AuthMode {
    pub fn parse(value: &str) -> Result<Self, AmplifyError> {
        match value {
            "API_KEY" => Ok(Self::ApiKey),
            "AMAZON_COGNITO_USER_POOLS" => Ok(Self::UserPool),
            "AWS_IAM" => Ok(Self::Iam),
            "AWS_LAMBDA" => Ok(Self::Lambda),
            "OPENID_CONNECT" => Ok(Self::Oidc),
            other => Err(AmplifyError::new(
                INVALID_AUTH_MODE,
                format!("unknown authorization type `{other}`"),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "API_KEY",
            Self::UserPool => "AMAZON_COGNITO_USER_POOLS",
            Self::Iam => "AWS_IAM",
            Self::Lambda => "AWS_LAMBDA",
            Self::Oidc => "OPENID_CONNECT",
        }
    }
}

/// What a request is authorized with. Tokens are sent raw, without a `Bearer` prefix.
#[derive(Clone, PartialEq, Eq)]
pub enum Authorization {
    ApiKey(String),
    UserPool(String),
    Oidc(String),
    Lambda(String),
    Iam {
        credentials: AwsCredentials,
        region: String,
    },
}

impl std::fmt::Debug for Authorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Authorization({})", self.mode().as_str())
    }
}

impl Authorization {
    pub fn mode(&self) -> AuthMode {
        match self {
            Self::ApiKey(_) => AuthMode::ApiKey,
            Self::UserPool(_) => AuthMode::UserPool,
            Self::Oidc(_) => AuthMode::Oidc,
            Self::Lambda(_) => AuthMode::Lambda,
            Self::Iam { .. } => AuthMode::Iam,
        }
    }

    fn token(&self) -> Result<Option<&str>, AmplifyError> {
        let token = match self {
            Self::ApiKey(value)
            | Self::UserPool(value)
            | Self::Oidc(value)
            | Self::Lambda(value) => value,
            Self::Iam { credentials, .. } => {
                if credentials.access_key_id.is_empty() || credentials.secret_access_key.is_empty()
                {
                    return Err(missing(AuthMode::Iam));
                }
                return Ok(None);
            }
        };
        if token.is_empty() {
            return Err(missing(self.mode()));
        }
        Ok(Some(token))
    }
}

fn missing(mode: AuthMode) -> AmplifyError {
    AmplifyError::new(
        MISSING_CREDENTIALS,
        format!("{} needs a non-empty credential", mode.as_str()),
    )
}

/// Headers for a GraphQL HTTPS POST of `body` to `url`. Never `Host` or `Content-Length`.
pub fn http_headers(
    auth: &Authorization,
    url: &str,
    body: &[u8],
    unix_ms: i64,
) -> Result<Vec<(String, String)>, AmplifyError> {
    let mut headers = vec![
        ("accept".to_owned(), JSON.to_owned()),
        ("content-type".to_owned(), JSON.to_owned()),
    ];
    match (auth, auth.token()?) {
        (Authorization::ApiKey(_), Some(key)) => {
            headers.push(("x-api-key".to_owned(), key.to_owned()))
        }
        (_, Some(token)) => headers.push(("authorization".to_owned(), token.to_owned())),
        (
            Authorization::Iam {
                credentials,
                region,
            },
            None,
        ) => {
            let signed = sign_request(
                credentials,
                &SigV4Request {
                    method: "POST",
                    url,
                    region,
                    service: SERVICE,
                    headers: &headers,
                    payload: body,
                    unix_ms,
                },
            )?;
            headers.push(("x-amz-date".to_owned(), signed.amz_date));
            if let Some(token) = signed.security_token {
                headers.push(("x-amz-security-token".to_owned(), token));
            }
            headers.push(("authorization".to_owned(), signed.authorization));
        }
        (_, None) => unreachable!("only IAM has no token"),
    }
    Ok(headers)
}

/// The Real-Time authorization object: the handshake `header` and each `start`'s
/// `extensions.authorization`. IAM signs a POST of `body` to `sign_url`.
pub fn header_object(
    auth: &Authorization,
    host: &str,
    sign_url: &str,
    body: &[u8],
    unix_ms: i64,
) -> Result<Map<String, Value>, AmplifyError> {
    let mut object = Map::new();
    object.insert("host".to_owned(), Value::from(host));
    match (auth, auth.token()?) {
        (Authorization::ApiKey(_), Some(key)) => {
            object.insert("x-api-key".to_owned(), Value::from(key));
        }
        (_, Some(token)) => {
            object.insert("Authorization".to_owned(), Value::from(token));
        }
        (
            Authorization::Iam {
                credentials,
                region,
            },
            None,
        ) => {
            let headers = vec![
                ("accept".to_owned(), IAM_ACCEPT.to_owned()),
                (
                    "content-encoding".to_owned(),
                    IAM_CONTENT_ENCODING.to_owned(),
                ),
                ("content-type".to_owned(), IAM_CONTENT_TYPE.to_owned()),
            ];
            let signed = sign_request(
                credentials,
                &SigV4Request {
                    method: "POST",
                    url: sign_url,
                    region,
                    service: SERVICE,
                    headers: &headers,
                    payload: body,
                    unix_ms,
                },
            )?;
            for (name, value) in headers {
                object.insert(name, Value::from(value));
            }
            object.insert("host".to_owned(), Value::from(signed.host));
            object.insert("x-amz-date".to_owned(), Value::from(signed.amz_date));
            if let Some(token) = signed.security_token {
                object.insert("X-Amz-Security-Token".to_owned(), Value::from(token));
            }
            object.insert(
                "Authorization".to_owned(),
                Value::from(signed.authorization),
            );
        }
        (_, None) => unreachable!("only IAM has no token"),
    }
    Ok(object)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn iam() -> Authorization {
        Authorization::Iam {
            credentials: AwsCredentials {
                access_key_id: "AKIDEXAMPLE".to_owned(),
                secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned(),
                session_token: Some("session-token-example".to_owned()),
                expiration_unix_ms: None,
            },
            region: "us-east-1".to_owned(),
        }
    }

    const URL: &str = "https://abc.appsync-api.us-east-1.amazonaws.com/graphql";
    const HOST: &str = "abc.appsync-api.us-east-1.amazonaws.com";

    fn find<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn auth_modes_round_trip_their_amplify_names() {
        for name in [
            "API_KEY",
            "AMAZON_COGNITO_USER_POOLS",
            "AWS_IAM",
            "AWS_LAMBDA",
            "OPENID_CONNECT",
        ] {
            assert_eq!(AuthMode::parse(name).unwrap().as_str(), name);
        }
        assert_eq!(AuthMode::parse("NONE").unwrap_err().code, INVALID_AUTH_MODE);
    }

    #[test]
    fn api_key_goes_in_x_api_key() {
        let headers =
            http_headers(&Authorization::ApiKey("da2-key".into()), URL, b"{}", 0).unwrap();
        assert_eq!(find(&headers, "x-api-key"), Some("da2-key"));
        assert_eq!(find(&headers, "authorization"), None);
        assert_eq!(find(&headers, "content-type"), Some("application/json"));
    }

    #[test]
    fn token_modes_send_the_raw_token_as_authorization() {
        for auth in [
            Authorization::UserPool("jwt-user".into()),
            Authorization::Oidc("jwt-oidc".into()),
            Authorization::Lambda("lambda-token".into()),
        ] {
            let headers = http_headers(&auth, URL, b"{}", 0).unwrap();
            let expected = match &auth {
                Authorization::UserPool(t) | Authorization::Oidc(t) | Authorization::Lambda(t) => {
                    t.clone()
                }
                _ => unreachable!(),
            };
            assert_eq!(find(&headers, "authorization"), Some(expected.as_str()));
            assert_eq!(find(&headers, "x-api-key"), None);
        }
    }

    #[test]
    fn iam_signs_for_appsync_and_sends_the_session_token() {
        let headers = http_headers(&iam(), URL, b"{\"query\":\"q\"}", 1_700_000_000_000).unwrap();
        let authorization = find(&headers, "authorization").unwrap();
        assert!(authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
        assert!(authorization.contains("/us-east-1/appsync/aws4_request"));
        assert!(find(&headers, "x-amz-date").is_some());
        assert_eq!(
            find(&headers, "x-amz-security-token"),
            Some("session-token-example")
        );
    }

    #[test]
    fn http_headers_never_carry_forbidden_browser_headers() {
        for auth in [
            Authorization::ApiKey("k".into()),
            Authorization::UserPool("t".into()),
            iam(),
        ] {
            let headers = http_headers(&auth, URL, b"{}", 0).unwrap();
            assert!(find(&headers, "host").is_none());
            assert!(find(&headers, "content-length").is_none());
        }
    }

    #[test]
    fn empty_credentials_fail_with_a_code_that_names_no_secret() {
        for auth in [
            Authorization::ApiKey(String::new()),
            Authorization::UserPool(String::new()),
            Authorization::Oidc(String::new()),
            Authorization::Lambda(String::new()),
        ] {
            assert_eq!(
                http_headers(&auth, URL, b"{}", 0).unwrap_err().code,
                MISSING_CREDENTIALS
            );
        }
        let Authorization::Iam {
            mut credentials,
            region,
        } = iam()
        else {
            unreachable!()
        };
        credentials.secret_access_key.clear();
        let error = header_object(
            &Authorization::Iam {
                credentials,
                region,
            },
            HOST,
            URL,
            b"{}",
            0,
        )
        .unwrap_err();
        assert_eq!(error.code, MISSING_CREDENTIALS);
        assert!(!error.message.contains("AKIDEXAMPLE"));
    }

    #[test]
    fn debug_never_prints_a_credential() {
        let printed = format!(
            "{:?} {:?}",
            Authorization::ApiKey("da2-secret".into()),
            iam()
        );
        assert!(!printed.contains("da2-secret"));
        assert!(!printed.contains("wJalr"));
        assert!(!printed.contains("session-token"));
    }

    #[test]
    fn header_object_for_api_key_and_tokens() {
        let object = header_object(
            &Authorization::ApiKey("da2-key".into()),
            HOST,
            URL,
            b"{}",
            0,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string(&object).unwrap(),
            format!(r#"{{"host":"{HOST}","x-api-key":"da2-key"}}"#)
        );
        let object =
            header_object(&Authorization::UserPool("jwt".into()), HOST, URL, b"{}", 0).unwrap();
        assert_eq!(
            serde_json::to_string(&object).unwrap(),
            format!(r#"{{"Authorization":"jwt","host":"{HOST}"}}"#)
        );
    }

    #[test]
    fn header_object_for_iam_has_the_documented_keys() {
        let object = header_object(
            &iam(),
            HOST,
            &format!("https://{HOST}/graphql/connect"),
            b"{}",
            0,
        )
        .unwrap();
        for key in [
            "accept",
            "content-encoding",
            "content-type",
            "host",
            "x-amz-date",
            "X-Amz-Security-Token",
            "Authorization",
        ] {
            assert!(object.contains_key(key), "missing {key}");
        }
        assert_eq!(object["accept"], IAM_ACCEPT);
        assert_eq!(object["content-encoding"], "amz-1.0");
        assert_eq!(object["content-type"], "application/json; charset=UTF-8");
        assert_eq!(object["host"], HOST);
    }
}
