use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use nsh_amplify_core::AmplifyError;
use nsh_core::websocket::WebSocketRequest;
use url::Url;

use crate::{
    auth::{Authorization, header_object},
    error::INVALID_ENDPOINT,
};

pub const PROTOCOL: &str = "graphql-ws";

/// Where the handshake authorization travels. Both work in browsers; neither uses headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectAuthTransport {
    /// `Sec-WebSocket-Protocol: graphql-ws, header-<base64url-no-pad>`.
    #[default]
    Subprotocol,
    /// `?header=<base64>&payload=e30=`.
    Query,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealtimeEndpoint {
    pub graphql_url: String,
    pub realtime_url: String,
    /// The GraphQL API's authority, which the handshake authorization names.
    pub host: String,
}

impl RealtimeEndpoint {
    /// `https://x.appsync-api.r.amazonaws.com/graphql` maps to `wss://x.appsync-realtime-api...`;
    /// a custom domain's Real-Time endpoint lives under `/graphql/realtime`.
    pub fn from_graphql_url(graphql_url: &str) -> Result<Self, AmplifyError> {
        let parsed = Url::parse(graphql_url).map_err(|_| invalid(graphql_url))?;
        let scheme = match parsed.scheme() {
            "https" => "wss",
            "http" => "ws",
            _ => return Err(invalid(graphql_url)),
        };
        let host = authority(&parsed).ok_or_else(|| invalid(graphql_url))?;
        let path = parsed.path().trim_end_matches('/');
        let appsync = host.contains(".appsync-api.")
            && (host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn"));
        let realtime_url = if appsync {
            let realtime_host = host.replacen(".appsync-api.", ".appsync-realtime-api.", 1);
            format!("{scheme}://{realtime_host}{path}")
        } else {
            format!("{scheme}://{host}{path}/realtime")
        };
        Ok(Self {
            graphql_url: format!("{}://{host}{path}", parsed.scheme()),
            realtime_url,
            host,
        })
    }

    pub fn connect_sign_url(&self) -> String {
        format!("{}/connect", self.graphql_url)
    }
}

fn invalid(url: &str) -> AmplifyError {
    AmplifyError::new(
        INVALID_ENDPOINT,
        format!("`{url}` is not an http(s) GraphQL endpoint"),
    )
}

pub(crate) fn authority(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// A WebSocket handshake with no custom headers, so it runs unchanged in browsers.
#[derive(Clone, PartialEq, Eq)]
pub struct SocketRequest {
    pub url: String,
    pub protocols: Vec<String>,
}

// The `header-` subprotocol (and the query-auth URL) carries the credential; Debug shows neither.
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

pub fn connect_request(
    endpoint: &RealtimeEndpoint,
    auth: &Authorization,
    transport: ConnectAuthTransport,
    unix_ms: i64,
) -> Result<SocketRequest, AmplifyError> {
    let header = header_object(
        auth,
        &endpoint.host,
        &endpoint.connect_sign_url(),
        b"{}",
        unix_ms,
    )?;
    let json = serde_json::to_string(&header).expect("a JSON map always serializes");
    Ok(match transport {
        ConnectAuthTransport::Subprotocol => SocketRequest {
            url: endpoint.realtime_url.clone(),
            protocols: vec![
                PROTOCOL.to_owned(),
                format!("header-{}", URL_SAFE_NO_PAD.encode(json.as_bytes())),
            ],
        },
        ConnectAuthTransport::Query => SocketRequest {
            url: format!(
                "{}?header={}&payload=e30=",
                endpoint.realtime_url,
                STANDARD.encode(json.as_bytes())
            ),
            protocols: vec![PROTOCOL.to_owned()],
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::iam;
    use serde_json::Value;

    const GRAPHQL: &str = "https://abc.appsync-api.us-east-1.amazonaws.com/graphql";
    const IAM_CONNECT_SUBPROTOCOL: &str = "header-eyJBdXRob3JpemF0aW9uIjoiQVdTNC1ITUFDLVNIQTI1NiBDcmVkZW50aWFsPUFLSURFWEFNUExFLzIwMjMxMTE0L3VzLWVhc3QtMS9hcHBzeW5jL2F3czRfcmVxdWVzdCwgU2lnbmVkSGVhZGVycz1hY2NlcHQ7Y29udGVudC1lbmNvZGluZztjb250ZW50LXR5cGU7aG9zdDt4LWFtei1kYXRlO3gtYW16LXNlY3VyaXR5LXRva2VuLCBTaWduYXR1cmU9ZTA3ZTliNDkzZDRlYjg4NTgwMmI4ZWQ5MDFhMWUzN2E0YzBiNDEyNGU1OWU3MGFmYTM5ZWNkZGU4ZDVmY2E4OCIsIlgtQW16LVNlY3VyaXR5LVRva2VuIjoic2Vzc2lvbi10b2tlbi1leGFtcGxlIiwiYWNjZXB0IjoiYXBwbGljYXRpb24vanNvbiwgdGV4dC9qYXZhc2NyaXB0IiwiY29udGVudC1lbmNvZGluZyI6ImFtei0xLjAiLCJjb250ZW50LXR5cGUiOiJhcHBsaWNhdGlvbi9qc29uOyBjaGFyc2V0PVVURi04IiwiaG9zdCI6ImFiYy5hcHBzeW5jLWFwaS51cy1lYXN0LTEuYW1hem9uYXdzLmNvbSIsIngtYW16LWRhdGUiOiIyMDIzMTExNFQyMjEzMjBaIn0";

    #[test]
    fn appsync_hosts_map_to_the_realtime_host() {
        let endpoint = RealtimeEndpoint::from_graphql_url(GRAPHQL).unwrap();
        assert_eq!(
            endpoint.realtime_url,
            "wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/graphql"
        );
        assert_eq!(endpoint.host, "abc.appsync-api.us-east-1.amazonaws.com");
        assert_eq!(endpoint.connect_sign_url(), format!("{GRAPHQL}/connect"));
    }

    #[test]
    fn custom_domains_use_the_realtime_path() {
        let endpoint =
            RealtimeEndpoint::from_graphql_url("https://api.example.test/graphql").unwrap();
        assert_eq!(
            endpoint.realtime_url,
            "wss://api.example.test/graphql/realtime"
        );
        assert_eq!(endpoint.host, "api.example.test");
        let local = RealtimeEndpoint::from_graphql_url("http://127.0.0.1:20002/graphql").unwrap();
        assert_eq!(local.realtime_url, "ws://127.0.0.1:20002/graphql/realtime");
        assert_eq!(local.host, "127.0.0.1:20002");
    }

    #[test]
    fn china_partition_hosts_map_to_the_realtime_host() {
        let endpoint = RealtimeEndpoint::from_graphql_url(
            "https://abc.appsync-api.cn-north-1.amazonaws.com.cn/graphql",
        )
        .unwrap();
        assert_eq!(
            endpoint.realtime_url,
            "wss://abc.appsync-realtime-api.cn-north-1.amazonaws.com.cn/graphql"
        );
    }

    #[test]
    fn non_http_urls_are_invalid_endpoints() {
        for bad in ["wss://abc/graphql", "not a url", "ftp://x/graphql"] {
            assert_eq!(
                RealtimeEndpoint::from_graphql_url(bad).unwrap_err().code,
                INVALID_ENDPOINT
            );
        }
    }

    fn decode_protocol(protocol: &str) -> Value {
        let encoded = protocol.strip_prefix("header-").unwrap();
        assert!(!encoded.contains(['=', '+', '/']));
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap()
    }

    #[test]
    fn subprotocol_auth_is_graphql_ws_then_base64url_header() {
        let endpoint = RealtimeEndpoint::from_graphql_url(GRAPHQL).unwrap();
        let request = connect_request(
            &endpoint,
            &Authorization::ApiKey("da2-key".into()),
            ConnectAuthTransport::Subprotocol,
            0,
        )
        .unwrap();
        assert_eq!(request.url, endpoint.realtime_url);
        assert_eq!(request.protocols.len(), 2);
        assert_eq!(request.protocols[0], "graphql-ws");
        assert_eq!(
            decode_protocol(&request.protocols[1]),
            serde_json::json!({"host": "abc.appsync-api.us-east-1.amazonaws.com", "x-api-key": "da2-key"})
        );
        assert!(request.to_websocket_request().headers.is_empty());
    }

    #[test]
    fn query_auth_is_standard_base64_with_empty_payload() {
        let endpoint = RealtimeEndpoint::from_graphql_url(GRAPHQL).unwrap();
        let request = connect_request(
            &endpoint,
            &Authorization::UserPool("jwt".into()),
            ConnectAuthTransport::Query,
            0,
        )
        .unwrap();
        assert_eq!(request.protocols, vec!["graphql-ws".to_owned()]);
        let json = r#"{"Authorization":"jwt","host":"abc.appsync-api.us-east-1.amazonaws.com"}"#;
        assert_eq!(
            request.url,
            format!(
                "{}?header={}&payload=e30=",
                endpoint.realtime_url,
                STANDARD.encode(json)
            )
        );
        assert!(request.to_websocket_request().headers.is_empty());
    }

    // Shared with the TSX package's tests: both must build byte-identical handshakes.
    #[test]
    fn handshake_vectors_match_the_tsx_package() {
        let endpoint = RealtimeEndpoint::from_graphql_url(GRAPHQL).unwrap();
        let key = connect_request(
            &endpoint,
            &Authorization::ApiKey("da2-key".into()),
            ConnectAuthTransport::Subprotocol,
            0,
        )
        .unwrap();
        assert_eq!(
            key.protocols[1],
            "header-eyJob3N0IjoiYWJjLmFwcHN5bmMtYXBpLnVzLWVhc3QtMS5hbWF6b25hd3MuY29tIiwieC1hcGkta2V5IjoiZGEyLWtleSJ9"
        );
        let signed = connect_request(
            &endpoint,
            &iam(),
            ConnectAuthTransport::Subprotocol,
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(signed.protocols[1], IAM_CONNECT_SUBPROTOCOL);
        let jwt = connect_request(
            &endpoint,
            &Authorization::UserPool("jwt".into()),
            ConnectAuthTransport::Query,
            0,
        )
        .unwrap();
        assert_eq!(
            jwt.url,
            "wss://abc.appsync-realtime-api.us-east-1.amazonaws.com/graphql?header=eyJBdXRob3JpemF0aW9uIjoiand0IiwiaG9zdCI6ImFiYy5hcHBzeW5jLWFwaS51cy1lYXN0LTEuYW1hem9uYXdzLmNvbSJ9&payload=e30="
        );
    }

    #[test]
    fn iam_connect_signs_graphql_connect_with_an_empty_object() {
        let endpoint = RealtimeEndpoint::from_graphql_url(GRAPHQL).unwrap();
        let request = connect_request(
            &endpoint,
            &iam(),
            ConnectAuthTransport::Subprotocol,
            1_700_000_000_000,
        )
        .unwrap();
        let header = decode_protocol(&request.protocols[1]);
        assert_eq!(header["host"], "abc.appsync-api.us-east-1.amazonaws.com");
        assert_eq!(header["content-encoding"], "amz-1.0");
        assert!(
            header["Authorization"]
                .as_str()
                .unwrap()
                .contains("/appsync/aws4_request")
        );
        let expected = header_object(
            &iam(),
            &endpoint.host,
            &format!("{GRAPHQL}/connect"),
            b"{}",
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(header, Value::Object(expected));
    }

    #[test]
    fn debug_never_prints_the_handshake_credential() {
        let endpoint = RealtimeEndpoint::from_graphql_url(GRAPHQL).unwrap();
        let secret = Authorization::UserPool("jwt-secret-token".into());
        for transport in [
            ConnectAuthTransport::Subprotocol,
            ConnectAuthTransport::Query,
        ] {
            let request = connect_request(&endpoint, &secret, transport, 0).unwrap();
            let encoded = request
                .url
                .split_once("header=")
                .map_or("", |(_, rest)| rest);
            let printed = format!("{request:?}");
            assert!(!printed.contains("jwt-secret-token"));
            assert!(!printed.contains("eyJ"), "{printed}");
            assert!(encoded.is_empty() || !printed.contains(encoded));
            assert!(printed.contains("graphql-ws"));
        }
    }
}
