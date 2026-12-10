use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nsh_amplify_core::{AmplifyError, HttpRequest};
use serde_json::Value as JsonValue;

use crate::error::INVALID_RESPONSE;

pub(crate) const USER_POOLS_TARGET: &str = "AWSCognitoIdentityProviderService";
pub(crate) const IDENTITY_TARGET: &str = "AWSCognitoIdentityService";

// Cognito caps access and ID tokens at one day; anything larger is a broken reply.
const MAX_EXPIRES_IN_SECS: i64 = 86_400;

/// The DNS suffix of the region's AWS partition.
pub(crate) fn aws_domain(region: &str) -> &'static str {
    if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    }
}

/// The identity-pool `Logins` key for a user pool.
pub(crate) fn user_pool_provider(region: &str, user_pool_id: &str) -> String {
    format!("cognito-idp.{region}.{}/{user_pool_id}", aws_domain(region))
}

/// A Cognito JSON-RPC call. No Host, Content-Length or credentials mode: browsers own those.
pub(crate) fn cognito_request(
    service: &str,
    region: &str,
    target: &str,
    action: &str,
    body: &JsonValue,
) -> HttpRequest {
    HttpRequest::post(
        format!("https://{service}.{region}.{}/", aws_domain(region)),
        body.to_string().into_bytes(),
    )
    .header("Content-Type", "application/x-amz-json-1.1")
    .header("X-Amz-Target", format!("{target}.{action}"))
    .header("Cache-Control", "no-store")
}

pub(crate) fn user_pools_request(region: &str, action: &str, body: &JsonValue) -> HttpRequest {
    cognito_request("cognito-idp", region, USER_POOLS_TARGET, action, body)
}

pub(crate) fn identity_request(region: &str, action: &str, body: &JsonValue) -> HttpRequest {
    cognito_request("cognito-identity", region, IDENTITY_TARGET, action, body)
}

pub(crate) struct Tokens {
    pub access_token: String,
    pub id_token: String,
    pub refresh_token: Option<String>,
    pub expires_in_secs: i64,
}

pub(crate) fn authentication_result(reply: &JsonValue) -> Result<Tokens, AmplifyError> {
    let result = reply
        .get("AuthenticationResult")
        .ok_or_else(|| missing("AuthenticationResult"))?;
    let string = |name: &str| {
        result
            .get(name)
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
    };
    Ok(Tokens {
        access_token: string("AccessToken").ok_or_else(|| missing("AccessToken"))?,
        id_token: string("IdToken").ok_or_else(|| missing("IdToken"))?,
        refresh_token: string("RefreshToken").filter(|token| !token.is_empty()),
        expires_in_secs: result
            .get("ExpiresIn")
            .and_then(JsonValue::as_i64)
            .filter(|secs| (1..=MAX_EXPIRES_IN_SECS).contains(secs))
            .ok_or_else(|| missing("ExpiresIn"))?,
    })
}

pub(crate) fn required_string<'a>(
    value: &'a JsonValue,
    name: &str,
) -> Result<&'a str, AmplifyError> {
    value
        .get(name)
        .and_then(JsonValue::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| missing(name))
}

pub(crate) fn missing(field: &str) -> AmplifyError {
    AmplifyError::new(INVALID_RESPONSE, format!("the reply has no usable {field}"))
}

/// The claims of a JWT, unverified: Cognito signed it and only the server checks it.
pub(crate) fn jwt_claims(token: &str) -> Option<JsonValue> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
pub(crate) fn fake_jwt(claims: &JsonValue) -> String {
    format!(
        "eyJhbGciOiJub25lIn0.{}.c2ln",
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requests_carry_the_target_and_no_browser_owned_headers() {
        let request = user_pools_request("us-east-1", "InitiateAuth", &json!({ "a": 1 }));
        assert_eq!(request.url, "https://cognito-idp.us-east-1.amazonaws.com/");
        assert_eq!(request.method, "POST");
        let header = |name: &str| {
            request
                .headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(
            header("X-Amz-Target"),
            Some("AWSCognitoIdentityProviderService.InitiateAuth")
        );
        assert_eq!(header("Content-Type"), Some("application/x-amz-json-1.1"));
        assert!(request.headers.iter().all(|(n, _)| {
            !n.eq_ignore_ascii_case("host") && !n.eq_ignore_ascii_case("content-length")
        }));
        let identity = identity_request("eu-west-1", "GetId", &json!({}));
        assert_eq!(
            identity.url,
            "https://cognito-identity.eu-west-1.amazonaws.com/"
        );
        assert!(
            identity
                .headers
                .iter()
                .any(|(_, v)| v == "AWSCognitoIdentityService.GetId")
        );
    }

    #[test]
    fn china_regions_use_their_partition_domain() {
        let request = user_pools_request("cn-north-1", "InitiateAuth", &json!({}));
        assert_eq!(
            request.url,
            "https://cognito-idp.cn-north-1.amazonaws.com.cn/"
        );
        assert_eq!(
            user_pool_provider("cn-north-1", "cn-north-1_X"),
            "cognito-idp.cn-north-1.amazonaws.com.cn/cn-north-1_X"
        );
        assert_eq!(
            user_pool_provider("us-east-1", "us-east-1_X"),
            "cognito-idp.us-east-1.amazonaws.com/us-east-1_X"
        );
    }

    #[test]
    fn an_authentication_result_needs_both_tokens_and_a_lifetime() {
        let tokens = authentication_result(&json!({ "AuthenticationResult": {
            "AccessToken": "a", "IdToken": "i", "RefreshToken": "r", "ExpiresIn": 3600, "TokenType": "Bearer"
        }}))
        .unwrap();
        assert_eq!(tokens.expires_in_secs, 3600);
        assert_eq!(tokens.refresh_token.as_deref(), Some("r"));
        let refreshed = authentication_result(&json!({ "AuthenticationResult": {
            "AccessToken": "a", "IdToken": "i", "ExpiresIn": 3600
        }}))
        .unwrap();
        assert!(refreshed.refresh_token.is_none());
        let empty = authentication_result(&json!({ "AuthenticationResult": {
            "AccessToken": "a", "IdToken": "i", "RefreshToken": "", "ExpiresIn": 60
        }}))
        .unwrap();
        assert!(empty.refresh_token.is_none());
        for reply in [
            json!({}),
            json!({ "AuthenticationResult": { "IdToken": "i", "ExpiresIn": 1 } }),
            json!({ "AuthenticationResult": { "AccessToken": "a", "IdToken": "i", "ExpiresIn": "1" } }),
            json!({ "AuthenticationResult": { "AccessToken": "a", "IdToken": "i", "ExpiresIn": 86_401 } }),
            json!({ "AuthenticationResult": { "AccessToken": "a", "IdToken": "i", "ExpiresIn": i64::MAX } }),
        ] {
            assert_eq!(
                authentication_result(&reply).err().unwrap().code,
                INVALID_RESPONSE
            );
        }
    }

    #[test]
    fn jwt_claims_read_the_payload_with_or_without_padding() {
        let token = fake_jwt(&json!({ "sub": "s1", "username": "alice" }));
        assert_eq!(jwt_claims(&token).unwrap()["sub"], "s1");
        let padded = format!("h.{}==.s", URL_SAFE_NO_PAD.encode(r#"{"a":1}"#));
        assert_eq!(jwt_claims(&padded).unwrap()["a"], 1);
        assert!(jwt_claims("not-a-jwt").is_none());
    }
}
