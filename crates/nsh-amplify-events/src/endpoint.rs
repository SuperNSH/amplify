use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nsh_amplify_core::AmplifyError;
use nsh_core::websocket::WebSocketRequest;
use url::Url;

use crate::{
    auth::{Authorization, header_object},
    error::INVALID_ENDPOINT,
};

pub const PROTOCOL: &str = "aws-appsync-event-ws";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventsEndpoint {
    /// `https://.../event`: the HTTP publish URL and the URL every IAM signature covers.
    pub http_url: String,
    pub realtime_url: String,
    /// The Events API's authority, which every authorization object names.
    pub host: String,
}

impl EventsEndpoint {
    /// `https://x.appsync-api.r.amazonaws.com/event` maps to
    /// `wss://x.appsync-realtime-api.r.amazonaws.com/event/realtime`; custom domains keep their host.
    pub fn from_http_url(http_url: &str) -> Result<Self, AmplifyError> {
        let invalid = || {
            AmplifyError::new(
                INVALID_ENDPOINT,
                format!("`{http_url}` is not an http(s) Events endpoint"),
            )
        };
        let parsed = Url::parse(http_url).map_err(|_| invalid())?;
        let scheme = match parsed.scheme() {
            "https" => "wss",
            "http" => "ws",
            _ => return Err(invalid()),
        };
        let host = parsed.host_str().ok_or_else(invalid)?;
        let host = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let path = parsed.path().trim_end_matches('/');
        let appsync = host.contains(".appsync-api.")
            && (host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn"));
        let realtime_host = if appsync {
            host.replacen(".appsync-api.", ".appsync-realtime-api.", 1)
        } else {
            host.clone()
        };
        Ok(Self {
            http_url: format!("{}://{host}{path}", parsed.scheme()),
            realtime_url: format!("{scheme}://{realtime_host}{path}/realtime"),
            host,
        })
    }
}

/// A WebSocket handshake with no custom headers, so it runs unchanged in browsers.
#[derive(Clone, PartialEq, Eq)]
pub struct SocketRequest {
    pub url: String,
    pub protocols: Vec<String>,
}

// The `header-` subprotocol carries the credential; Debug hides it and any URL query.
impl std::fmt::Debug for SocketRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = match self.url.split_once('?') {
            Some((base, _)) => format!("{base}?<redacted>"),
            None => self.url.clone(),
        };
        let protocols: Vec<&str> = self
            .protocols
            .iter()
            .map(|p| {
                if p.starts_with("header-") {
                    "header-<redacted>"
                } else {
                    p.as_str()
                }
            })
            .collect();
        f.debug_struct("SocketRequest")
            .field("url", &url)
            .field("protocols", &protocols)
            .finish()
    }
}

impl SocketRequest {
    pub fn to_websocket_request(&self) -> WebSocketRequest {
        WebSocketRequest {
            url: self.url.clone(),
            protocols: self.protocols.clone(),
            headers: Vec::new(),
        }
    }
}

/// Events authenticates the handshake only through the `header-<base64url-no-pad>` subprotocol.
pub fn connect_request(
    endpoint: &EventsEndpoint,
    auth: &Authorization,
    unix_ms: i64,
) -> Result<SocketRequest, AmplifyError> {
    let header = header_object(auth, &endpoint.host, &endpoint.http_url, b"{}", unix_ms)?;
    let json = serde_json::to_string(&header).expect("a JSON map always serializes");
    Ok(SocketRequest {
        url: endpoint.realtime_url.clone(),
        protocols: vec![
            PROTOCOL.to_owned(),
            format!("header-{}", URL_SAFE_NO_PAD.encode(json.as_bytes())),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::iam;
    use serde_json::{Value, json};

    const HTTP: &str = "https://abc.appsync-api.us-east-1.amazonaws.com/event";
    const IAM_CONNECT_SUBPROTOCOL: &str = "header-eyJBdXRob3JpemF0aW9uIjoiQVdTNC1ITUFDLVNIQTI1NiBDcmVkZW50aWFsPUFLSURFWEFNUExFLzIwMjMxMTE0L3VzLWVhc3QtMS9hcHBzeW5jL2F3czRfcmVxdWVzdCwgU2lnbmVkSGVhZGVycz1hY2NlcHQ7Y29udGVudC1lbmNvZGluZztjb250ZW50LXR5cGU7aG9zdDt4LWFtei1kYXRlO3gtYW16LXNlY3VyaXR5LXRva2VuLCBTaWduYXR1cmU9YjIwMWNiNDYxYmE0MTJkMTJhZWI4MDBhNGE2MDdlMmZlMTRhNjI0YzQzMzMxMTA4MWM0ZTdmOTUyNTg1Yjg4YyIsIlgtQW16LVNlY3VyaXR5LVRva2VuIjoic2Vzc2lvbi10b2tlbi1leGFtcGxlIiwiYWNjZXB0IjoiYXBwbGljYXRpb24vanNvbiwgdGV4dC9qYXZhc2NyaXB0IiwiY29udGVudC1lbmNvZGluZyI6ImFtei0xLjAiLCJjb250ZW50LXR5cGUiOiJhcHBsaWNhdGlvbi9qc29uOyBjaGFyc2V0PVVURi04IiwiaG9zdCI6ImFiYy5hcHBzeW5jLWFwaS51cy1lYXN0LTEuYW1hem9uYXdzLmNvbSIsIngtYW16LWRhdGUiOiIyMDIzMTExNFQyMjEzMjBaIn0";

    #[test]
    fn appsync_hosts_map_to_the_realtime_host() {
        let endpoint = EventsEndpoint::from_http_url(HTTP).unwrap();
        assert_eq!(
            endpoint.realtime_url,
            "wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/event/realtime"
        );
        assert_eq!(endpoint.host, "abc.appsync-api.us-east-1.amazonaws.com");
        assert_eq!(endpoint.http_url, HTTP);
    }

    #[test]
    fn custom_domains_keep_their_host() {
        let endpoint = EventsEndpoint::from_http_url("https://events.example.test/event/").unwrap();
        assert_eq!(
            endpoint.realtime_url,
            "wss://events.example.test/event/realtime"
        );
        assert_eq!(endpoint.http_url, "https://events.example.test/event");
        assert_eq!(
            EventsEndpoint::from_http_url("wss://x/event")
                .unwrap_err()
                .code,
            INVALID_ENDPOINT
        );
    }

    #[test]
    fn china_partition_hosts_map_to_the_realtime_host() {
        let endpoint = EventsEndpoint::from_http_url(
            "https://abc.appsync-api.cn-north-1.amazonaws.com.cn/event",
        )
        .unwrap();
        assert_eq!(
            endpoint.realtime_url,
            "wss://abc.appsync-realtime-api.cn-north-1.amazonaws.com.cn/event/realtime"
        );
    }

    fn decode(protocol: &str) -> Value {
        let encoded = protocol.strip_prefix("header-").unwrap();
        assert!(!encoded.contains(['=', '+', '/']));
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap()
    }

    #[test]
    fn the_handshake_carries_auth_only_in_the_subprotocol() {
        let endpoint = EventsEndpoint::from_http_url(HTTP).unwrap();
        let request =
            connect_request(&endpoint, &Authorization::ApiKey("da2-key".into()), 0).unwrap();
        assert_eq!(request.url, endpoint.realtime_url);
        assert!(!request.url.contains('?'));
        assert_eq!(request.protocols[0], "aws-appsync-event-ws");
        assert_eq!(
            decode(&request.protocols[1]),
            json!({"host": endpoint.host, "x-api-key": "da2-key"})
        );
        assert!(request.to_websocket_request().headers.is_empty());
    }

    // Shared with the TSX package's tests: both must build byte-identical handshakes.
    #[test]
    fn handshake_vectors_match_the_tsx_package() {
        let request = connect_request(
            &EventsEndpoint::from_http_url(HTTP).unwrap(),
            &Authorization::ApiKey("da2-key".into()),
            0,
        )
        .unwrap();
        assert_eq!(
            request.protocols,
            vec![
                "aws-appsync-event-ws".to_owned(),
                "header-eyJob3N0IjoiYWJjLmFwcHN5bmMtYXBpLnVzLWVhc3QtMS5hbWF6b25hd3MuY29tIiwieC1hcGkta2V5IjoiZGEyLWtleSJ9".to_owned(),
            ]
        );
        let signed = connect_request(
            &EventsEndpoint::from_http_url(HTTP).unwrap(),
            &iam(),
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(signed.protocols[1], IAM_CONNECT_SUBPROTOCOL);
    }

    #[test]
    fn iam_handshakes_sign_an_empty_object_to_event() {
        let endpoint = EventsEndpoint::from_http_url(HTTP).unwrap();
        let request = connect_request(&endpoint, &iam(), 1_700_000_000_000).unwrap();
        let expected =
            header_object(&iam(), &endpoint.host, HTTP, b"{}", 1_700_000_000_000).unwrap();
        assert_eq!(decode(&request.protocols[1]), Value::Object(expected));
    }

    #[test]
    fn debug_never_prints_the_handshake_credential() {
        let endpoint = EventsEndpoint::from_http_url(HTTP).unwrap();
        let request = connect_request(&endpoint, &iam(), 1_700_000_000_000).unwrap();
        let printed = format!("{request:?}");
        assert!(!printed.contains("eyJ"), "{printed}");
        assert!(printed.contains("aws-appsync-event-ws") && printed.contains("header-<redacted>"));
    }
}
