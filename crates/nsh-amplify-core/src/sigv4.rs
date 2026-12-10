use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::error::{AmplifyError, INVALID_ARGUMENT};

#[derive(Clone, PartialEq, Eq)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub expiration_unix_ms: Option<i64>,
}

impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("expiration_unix_ms", &self.expiration_unix_ms)
            .finish_non_exhaustive()
    }
}

/// No Debug: the payload is a message body, which never reaches a log.
#[derive(Clone, Copy)]
pub struct SigV4Request<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub headers: &'a [(String, String)],
    pub payload: &'a [u8],
    pub unix_ms: i64,
}

/// What to attach to the request. `host` went into the signature but is never
/// sent as a header: the platform derives it from the URL.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    pub authorization: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub security_token: Option<String>,
    pub host: String,
}

impl std::fmt::Debug for SignedHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedHeaders")
            .field("amz_date", &self.amz_date)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl SignedHeaders {
    pub fn to_headers(&self) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Authorization".to_owned(), self.authorization.clone()),
            ("X-Amz-Date".to_owned(), self.amz_date.clone()),
        ];
        if let Some(token) = &self.security_token {
            headers.push(("X-Amz-Security-Token".to_owned(), token.clone()));
        }
        headers
    }
}

const SIGNER_HEADERS: [&str; 5] = [
    "host",
    "content-length",
    "authorization",
    "x-amz-date",
    "x-amz-security-token",
];

pub fn sign_request(
    creds: &AwsCredentials,
    req: &SigV4Request<'_>,
) -> Result<SignedHeaders, AmplifyError> {
    if creds.access_key_id.is_empty() || creds.secret_access_key.is_empty() {
        return Err(invalid("the credentials have no access key or secret"));
    }
    if creds.session_token.as_deref() == Some("") {
        return Err(invalid("the credentials have an empty session token"));
    }
    if req.region.is_empty() || req.service.is_empty() {
        return Err(invalid("a SigV4 request needs a region and a service"));
    }
    let amz_date = amz_date(req.unix_ms)?;
    let date = &amz_date[..8];
    let canonical = canonical_request(req, &amz_date, creds.session_token.as_deref())?;
    let scope = format!("{date}/{}/{}/aws4_request", req.region, req.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.text.as_bytes()))
    );
    let mut key = hmac(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    for part in [req.region, req.service, "aws4_request"] {
        key = hmac(&key, part.as_bytes());
    }
    let signature = hex::encode(hmac(&key, string_to_sign.as_bytes()));
    Ok(SignedHeaders {
        authorization: format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={}, Signature={signature}",
            creds.access_key_id, canonical.signed_headers
        ),
        amz_date,
        content_sha256: canonical.payload_hash,
        security_token: creds.session_token.clone(),
        host: canonical.host,
    })
}

#[derive(Clone, PartialEq, Eq)]
pub struct CanonicalRequest {
    pub text: String,
    pub signed_headers: String,
    pub payload_hash: String,
    pub host: String,
}

/// No `text`: it holds the session token and every signed header value.
impl std::fmt::Debug for CanonicalRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CanonicalRequest")
            .field("signed_headers", &self.signed_headers)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

pub fn canonical_request(
    req: &SigV4Request<'_>,
    amz_date: &str,
    session_token: Option<&str>,
) -> Result<CanonicalRequest, AmplifyError> {
    let target = Target::parse(req.url)?;
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in req.headers {
        let name = name.to_ascii_lowercase();
        if SIGNER_HEADERS.contains(&name.as_str()) {
            return Err(invalid(format!(
                "the `{name}` header is set by the signer or the platform"
            )));
        }
        headers.entry(name).or_default().push(collapse(value));
    }
    headers.insert("host".to_owned(), vec![target.host.clone()]);
    headers.insert("x-amz-date".to_owned(), vec![amz_date.to_owned()]);
    if let Some(token) = session_token {
        headers.insert("x-amz-security-token".to_owned(), vec![token.to_owned()]);
    }
    let payload_hash = match headers.get("x-amz-content-sha256") {
        Some(values) => values.join(","),
        None => hex::encode(Sha256::digest(req.payload)),
    };
    let signed_headers = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let header_lines: String = headers
        .iter()
        .map(|(name, values)| format!("{name}:{}\n", values.join(",")))
        .collect();
    let text = format!(
        "{}\n{}\n{}\n{header_lines}\n{signed_headers}\n{payload_hash}",
        req.method.to_ascii_uppercase(),
        if is_s3(req.service) {
            s3_path(target.path)
        } else {
            canonical_path(target.path)
        },
        canonical_query(target.query),
    );
    Ok(CanonicalRequest {
        text,
        signed_headers,
        payload_hash,
        host: target.host,
    })
}

struct Target<'a> {
    host: String,
    path: &'a str,
    query: &'a str,
}

impl<'a> Target<'a> {
    // Split by hand: a URL parser would re-encode the path before it is signed.
    fn parse(url: &'a str) -> Result<Self, AmplifyError> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| invalid("the URL has no scheme"))?;
        let scheme = scheme.to_ascii_lowercase();
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let authority = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        let mut host = authority.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "https" | "wss" => Some(":443"),
            "http" | "ws" => Some(":80"),
            _ => None,
        };
        if let Some(port) = default_port.filter(|port| host.ends_with(port)) {
            host.truncate(host.len() - port.len());
        }
        if host.is_empty() {
            return Err(invalid("the URL has no host"));
        }
        let rest = &rest[authority_end..];
        let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        Ok(Self { host, path, query })
    }
}

fn is_s3(service: &str) -> bool {
    matches!(service, "s3" | "s3-object-lambda")
}

// Everything but S3 signs the wire path normalized and then encoded again (AWS's
// "encode twice"): `/a%20b` signs as `/a%2520b`, as botocore and the JS SDK do.
fn canonical_path(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(segment),
        }
    }
    let mut out = String::from("/");
    out.push_str(
        &segments
            .iter()
            .map(|segment| uri_encode(segment.as_bytes()))
            .collect::<Vec<_>>()
            .join("/"),
    );
    if !segments.is_empty() && path.ends_with('/') {
        out.push('/');
    }
    out
}

// S3 keys are signed as sent: no dot or slash normalization, each segment encoded once.
fn s3_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    path.split('/')
        .map(|segment| uri_encode(&percent_decode(segment)))
        .collect::<Vec<_>>()
        .join("/")
}

fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                uri_encode(&percent_decode(name)),
                uri_encode(&percent_decode(value)),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn uri_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%' && at + 2 < bytes.len())
            .then(|| std::str::from_utf8(&bytes[at + 1..at + 3]).ok())
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    out
}

fn collapse(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// `YYYYMMDDTHHMMSSZ` for a Unix millisecond time, with no clock read.
pub fn amz_date(unix_ms: i64) -> Result<String, AmplifyError> {
    if unix_ms < 0 {
        return Err(invalid("the signing time is before 1970"));
    }
    let secs = unix_ms / 1000;
    let (year, month, day) = civil_from_days(secs / 86_400);
    let rem = secs % 86_400;
    Ok(format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

/// Days since 1970-01-01 to a (year, month, day) civil date (Hinnant's algorithm).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn invalid(message: impl Into<String>) -> AmplifyError {
    AmplifyError::new(INVALID_ARGUMENT, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds() -> AwsCredentials {
        AwsCredentials {
            access_key_id: "AKIDEXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned(),
            session_token: None,
            expiration_unix_ms: None,
        }
    }

    fn request<'a>(url: &'a str, headers: &'a [(String, String)]) -> SigV4Request<'a> {
        SigV4Request {
            method: "GET",
            url,
            region: "us-east-1",
            service: "service",
            headers,
            payload: b"",
            unix_ms: 1_440_938_160_000,
        }
    }

    #[test]
    fn amz_date_formats_known_instants() {
        assert_eq!(amz_date(1_440_938_160_000).unwrap(), "20150830T123600Z");
        assert_eq!(amz_date(0).unwrap(), "19700101T000000Z");
        assert_eq!(amz_date(951_782_400_000).unwrap(), "20000229T000000Z");
        assert_eq!(amz_date(-1).unwrap_err().code, INVALID_ARGUMENT);
    }

    #[test]
    fn default_ports_drop_and_others_stay_in_the_host() {
        let signed = sign_request(
            &creds(),
            &request("https://Example.AmazonAWS.com:443/", &[]),
        )
        .unwrap();
        assert_eq!(signed.host, "example.amazonaws.com");
        let signed =
            sign_request(&creds(), &request("http://127.0.0.1:8080/x?y=1#frag", &[])).unwrap();
        assert_eq!(signed.host, "127.0.0.1:8080");
    }

    #[test]
    fn a_wire_path_is_encoded_again_outside_s3_but_a_query_is_not() {
        let canonical = canonical_request(
            &request("https://h.test/a%20b/?k=a%20b&k2=%E1%88%B4", &[]),
            "20150830T123600Z",
            None,
        )
        .unwrap();
        let lines: Vec<&str> = canonical.text.lines().collect();
        assert_eq!(lines[1], "/a%2520b/");
        assert_eq!(lines[2], "k=a%20b&k2=%E1%88%B4");
    }

    #[test]
    fn s3_signs_the_key_encoded_once_and_unnormalized() {
        let mut req = request(
            "https://b.s3.amazonaws.com/a%20b//c/../d%2Fe.txt?x-id=1",
            &[],
        );
        req.service = "s3";
        let canonical = canonical_request(&req, "20150830T123600Z", None).unwrap();
        let lines: Vec<&str> = canonical.text.lines().collect();
        assert_eq!(lines[1], "/a%20b//c/../d%2Fe.txt");
        req.url = "https://b.s3.amazonaws.com/photo (1).jpg";
        let canonical = canonical_request(&req, "20150830T123600Z", None).unwrap();
        assert_eq!(canonical.text.lines().nth(1), Some("/photo%20%281%29.jpg"));
        req.url = "https://b.s3.amazonaws.com";
        let canonical = canonical_request(&req, "20150830T123600Z", None).unwrap();
        assert_eq!(canonical.text.lines().nth(1), Some("/"));
    }

    #[test]
    fn canonical_request_debug_hides_the_token_and_header_values() {
        let headers = vec![("x-api-key".to_owned(), "api-key-secret".to_owned())];
        let canonical = canonical_request(
            &request("https://h.test/", &headers),
            "20150830T123600Z",
            Some("session-secret"),
        )
        .unwrap();
        assert!(canonical.text.contains("session-secret"));
        let text = format!("{canonical:?}");
        assert!(!text.contains("session-secret") && !text.contains("api-key-secret"));
        assert!(text.contains("x-amz-security-token"));
    }

    #[test]
    fn an_empty_session_token_is_refused() {
        let mut empty = creds();
        empty.session_token = Some(String::new());
        let error = sign_request(&empty, &request("https://h.test/", &[])).unwrap_err();
        assert_eq!(error.code, INVALID_ARGUMENT);
    }

    #[test]
    fn signer_owned_and_browser_forbidden_headers_are_refused() {
        for name in [
            "Host",
            "Content-Length",
            "X-Amz-Date",
            "Authorization",
            "x-amz-security-token",
        ] {
            let headers = vec![(name.to_owned(), "v".to_owned())];
            let error = sign_request(&creds(), &request("https://h.test/", &headers)).unwrap_err();
            assert_eq!(error.code, INVALID_ARGUMENT, "{name}");
        }
    }

    #[test]
    fn the_headers_to_attach_never_include_host_or_content_length() {
        let mut with_token = creds();
        with_token.session_token = Some("token".to_owned());
        let signed = sign_request(&with_token, &request("https://h.test/", &[])).unwrap();
        let names: Vec<String> = signed.to_headers().into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            vec!["Authorization", "X-Amz-Date", "X-Amz-Security-Token"]
        );
        assert!(
            signed
                .authorization
                .contains("SignedHeaders=host;x-amz-date;x-amz-security-token")
        );
    }

    #[test]
    fn a_supplied_content_sha256_is_the_payload_hash() {
        let headers = vec![(
            "x-amz-content-sha256".to_owned(),
            "UNSIGNED-PAYLOAD".to_owned(),
        )];
        let signed = sign_request(&creds(), &request("https://h.test/", &headers)).unwrap();
        assert_eq!(signed.content_sha256, "UNSIGNED-PAYLOAD");
        let signed = sign_request(&creds(), &request("https://h.test/", &[])).unwrap();
        assert_eq!(
            signed.content_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn credentials_debug_hides_the_secret_and_the_token() {
        let mut with_token = creds();
        with_token.session_token = Some("session-secret".to_owned());
        let text = format!("{with_token:?}");
        assert!(text.contains("AKIDEXAMPLE"));
        assert!(!text.contains("EXAMPLEKEY") && !text.contains("session-secret"));
        let signed = sign_request(&with_token, &request("https://h.test/", &[])).unwrap();
        assert!(!format!("{signed:?}").contains("session-secret"));
    }

    #[test]
    fn bad_inputs_are_invalid_arguments() {
        let mut empty = creds();
        empty.secret_access_key.clear();
        assert_eq!(
            sign_request(&empty, &request("https://h.test/", &[]))
                .unwrap_err()
                .code,
            INVALID_ARGUMENT
        );
        assert_eq!(
            sign_request(&creds(), &request("h.test/", &[]))
                .unwrap_err()
                .code,
            INVALID_ARGUMENT
        );
        assert_eq!(
            sign_request(&creds(), &request("https:///x", &[]))
                .unwrap_err()
                .code,
            INVALID_ARGUMENT
        );
        let mut no_region = request("https://h.test/", &[]);
        no_region.region = "";
        assert_eq!(
            sign_request(&creds(), &no_region).unwrap_err().code,
            INVALID_ARGUMENT
        );
    }
}
