//! Scrubs secrets out of text that may reach a log: presigned URLs carry live
//! credentials in their query, and engine errors quote the URL they refused.

use serde_json::Value as JsonValue;

/// Lower-cased field names whose values are secrets or message bodies.
const SECRET_KEYS: [&str; 14] = [
    "accesstoken",
    "apikey",
    "authorization",
    "body",
    "custom",
    "idtoken",
    "password",
    "refreshtoken",
    "secretaccesskey",
    "secretblock",
    "securitytoken",
    "sessiontoken",
    "signature",
    "x-amz-security-token",
];

/// Query names whose values are credentials, matched without regard to case.
const SECRET_PARAMS: [&str; 5] = [
    "x-amz-security-token=",
    "x-amz-signature=",
    "x-amz-credential=",
    "signature=",
    "awsaccesskeyid=",
];

// No angle brackets: downstream redactors split words on them, and redacting twice
// must change nothing.
const REDACTED: &str = "[redacted]";

/// `url` without userinfo or fragment, its query replaced by `?[redacted]`.
pub fn redact_url(url: &str) -> String {
    let url = url.split('#').next().unwrap_or(url);
    let (url, query) = match url.split_once('?') {
        Some((base, _)) => (base, format!("?{REDACTED}")),
        None => (url, String::new()),
    };
    let Some((scheme, rest)) = url.split_once("://") else {
        return format!("{url}{query}");
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(authority_end);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{scheme}://{host}{path}{query}")
}

/// `text` with every URL in it passed through [`redact_url`] and any stray
/// credential query parameter's value replaced.
pub fn redact_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let start = rest[..at]
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |(i, c)| i + c.len_utf8());
        let end = rest[at..].find(ends_url).map_or(rest.len(), |i| at + i);
        out.push_str(&rest[..start]);
        out.push_str(&redact_url(&rest[start..end]));
        rest = &rest[end..];
    }
    out.push_str(rest);
    redact_params(&out)
}

/// A copy of `value` that is safe to log: secret fields and URL queries are replaced.
pub fn redact_secrets(value: &JsonValue) -> JsonValue {
    let secret = |name: &str| SECRET_KEYS.contains(&name.to_ascii_lowercase().as_str());
    match value {
        JsonValue::String(text) => JsonValue::String(redact_text(text)),
        JsonValue::Array(items) => match items.as_slice() {
            [JsonValue::String(name), JsonValue::String(_)] if secret(name) => {
                JsonValue::Array(vec![name.clone().into(), REDACTED.into()])
            }
            _ => JsonValue::Array(items.iter().map(redact_secrets).collect()),
        },
        JsonValue::Object(fields) => JsonValue::Object(
            fields
                .iter()
                .map(|(name, item)| {
                    let item = if secret(name) && !item.is_null() {
                        REDACTED.into()
                    } else {
                        redact_secrets(item)
                    };
                    (name.clone(), item)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn ends_url(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`')
}

fn redact_params(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let starts_param = at == 0 || !lower.as_bytes()[at - 1].is_ascii_alphanumeric();
        let hit = SECRET_PARAMS
            .iter()
            .find(|key| starts_param && lower[at..].starts_with(*key))
            .map(|key| key.len());
        match hit {
            Some(len) => {
                out.push_str(&text[at..at + len]);
                out.push_str(REDACTED);
                at += len;
                at += text[at..]
                    .find(|c: char| c == '&' || ends_url(c))
                    .unwrap_or(text.len() - at);
            }
            None => {
                let next = text[at..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&text[at..at + next]);
                at += next;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRESIGNED: &str = "https://user:pw@bucket.s3.us-east-1.amazonaws.com/photos/a.jpg?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIAEXAMPLE%2F20240305%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Security-Token=live-session-token&X-Amz-Signature=deadbeef#frag";

    #[test]
    fn a_url_keeps_scheme_host_and_path_and_marks_its_query() {
        assert_eq!(
            redact_url(PRESIGNED),
            "https://bucket.s3.us-east-1.amazonaws.com/photos/a.jpg?[redacted]"
        );
        assert_eq!(redact_url("https://h.test"), "https://h.test");
        assert_eq!(redact_url("not a url?x=1"), "not a url?[redacted]");
    }

    #[test]
    fn urls_inside_text_lose_their_secrets() {
        let text = redact_text(&format!(
            "fetch GET {PRESIGNED} is not granted: add `bucket.s3.us-east-1.amazonaws.com` to capabilities.network"
        ));
        for secret in [
            "live-session-token",
            "deadbeef",
            "ASIAEXAMPLE",
            "pw@",
            "frag",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert!(text.starts_with(
            "fetch GET https://bucket.s3.us-east-1.amazonaws.com/photos/a.jpg?[redacted] is not granted"
        ));
        assert!(text.ends_with("to capabilities.network"));
        assert_eq!(redact_text(&text), text);
    }

    #[test]
    fn secret_fields_header_pairs_and_urls_are_replaced_in_a_value() {
        let value = serde_json::json!({
            "username": "alice",
            "Password": "hunter2",
            "nested": [{ "refreshToken": "live-refresh", "expiresAtMs": 1, "idToken": null }],
            "headers": [["X-Amz-Security-Token", "live-session-token"], ["Host", "h.test"]],
            "url": "https://h.test/a?X-Amz-Signature=deadbeef",
        });
        assert_eq!(
            redact_secrets(&value),
            serde_json::json!({
                "username": "alice",
                "Password": "[redacted]",
                "nested": [{ "refreshToken": "[redacted]", "expiresAtMs": 1, "idToken": null }],
                "headers": [["X-Amz-Security-Token", "[redacted]"], ["Host", "h.test"]],
                "url": "https://h.test/a?[redacted]",
            })
        );
    }

    #[test]
    fn a_stray_credential_parameter_is_masked() {
        let text = redact_text("bad query X-Amz-Signature=abc123&x-amz-security-token=tok other");
        assert_eq!(
            text,
            "bad query X-Amz-Signature=[redacted]&x-amz-security-token=[redacted] other"
        );
        assert_eq!(redact_text("no secrets, ünïcode"), "no secrets, ünïcode");
        assert_eq!(
            redact_text("ühttps://h.test/?a=1"),
            "ühttps://h.test/?[redacted]"
        );
    }
}
