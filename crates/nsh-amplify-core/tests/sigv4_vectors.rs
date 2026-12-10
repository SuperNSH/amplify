//! The AWS SigV4 test suite (aws4_testsuite/, Apache-2.0, via botocore):
//! each `.req` must produce its `.creq` and `.authz` exactly.

use nsh_amplify_core::sigv4::{AwsCredentials, SigV4Request, canonical_request, sign_request};

const UNIX_MS: i64 = 1_440_938_160_000; // 20150830T123600Z

macro_rules! vector {
    ($path:literal) => {
        (
            $path,
            include_str!(concat!("aws4_testsuite/", $path, ".req")),
            include_str!(concat!("aws4_testsuite/", $path, ".creq")),
            include_str!(concat!("aws4_testsuite/", $path, ".authz")),
        )
    };
}

const VECTORS: &[(&str, &str, &str, &str)] = &[
    vector!("get-header-key-duplicate/get-header-key-duplicate"),
    vector!("get-header-value-order/get-header-value-order"),
    vector!("get-header-value-trim/get-header-value-trim"),
    vector!("get-unreserved/get-unreserved"),
    vector!("get-utf8/get-utf8"),
    vector!("get-vanilla/get-vanilla"),
    vector!("get-vanilla-empty-query-key/get-vanilla-empty-query-key"),
    vector!("get-vanilla-query/get-vanilla-query"),
    vector!("get-vanilla-query-order-encoded/get-vanilla-query-order-encoded"),
    vector!("get-vanilla-query-order-key/get-vanilla-query-order-key"),
    vector!("get-vanilla-query-order-key-case/get-vanilla-query-order-key-case"),
    vector!("get-vanilla-query-order-value/get-vanilla-query-order-value"),
    vector!("get-vanilla-query-unreserved/get-vanilla-query-unreserved"),
    vector!("get-vanilla-utf8-query/get-vanilla-utf8-query"),
    vector!("get-vanilla-with-session-token/get-vanilla-with-session-token"),
    vector!("normalize-path/get-relative/get-relative"),
    vector!("normalize-path/get-relative-relative/get-relative-relative"),
    vector!("normalize-path/get-slash/get-slash"),
    vector!("normalize-path/get-slash-dot-slash/get-slash-dot-slash"),
    vector!("normalize-path/get-slash-pointless-dot/get-slash-pointless-dot"),
    vector!("normalize-path/get-slashes/get-slashes"),
    vector!("normalize-path/get-space/get-space"),
    vector!("normalize-path/get-special-character/get-special-character"),
    vector!("post-header-key-case/post-header-key-case"),
    vector!("post-header-key-sort/post-header-key-sort"),
    vector!("post-header-value-case/post-header-value-case"),
    vector!("post-sts-header-before/post-sts-header-before"),
    vector!("post-vanilla/post-vanilla"),
    vector!("post-vanilla-empty-query-value/post-vanilla-empty-query-value"),
    vector!("post-vanilla-query/post-vanilla-query"),
    vector!("post-x-www-form-urlencoded/post-x-www-form-urlencoded"),
    vector!("post-x-www-form-urlencoded-parameters/post-x-www-form-urlencoded-parameters"),
];

struct Parsed {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    token: Option<String>,
    body: Vec<u8>,
}

// Host, X-Amz-Date and the token come from the URL, the clock and the credentials.
fn parse(req: &str) -> Parsed {
    let req = req.replace("\r\n", "\n");
    let (head, body) = req.split_once("\n\n").unwrap_or((&req, ""));
    let mut lines = head.lines();
    let request_line = lines.next().unwrap();
    let (method, rest) = request_line.split_once(' ').unwrap();
    let target = rest.strip_suffix(" HTTP/1.1").unwrap();
    let mut host = String::new();
    let mut headers = Vec::new();
    let mut token = None;
    for line in lines {
        let (name, value) = line.split_once(':').unwrap();
        match name.to_ascii_lowercase().as_str() {
            "host" => host = value.trim().to_owned(),
            "x-amz-date" => assert_eq!(value.trim(), "20150830T123600Z"),
            "x-amz-security-token" => token = Some(value.trim().to_owned()),
            _ => headers.push((name.to_owned(), value.to_owned())),
        }
    }
    Parsed {
        method: method.to_owned(),
        url: format!("https://{host}{target}"),
        headers,
        token,
        body: body.as_bytes().to_vec(),
    }
}

#[test]
fn every_suite_vector_matches_its_canonical_request_and_authorization() {
    for (name, req, creq, authz) in VECTORS {
        let mut parsed = parse(req);
        // get-vanilla-with-session-token keeps its token only in the expected output.
        if let Some(token) = creq
            .lines()
            .find_map(|l| l.strip_prefix("x-amz-security-token:"))
        {
            parsed.token = Some(token.to_owned());
        }
        let creds = AwsCredentials {
            access_key_id: "AKIDEXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned(),
            session_token: parsed.token.clone(),
            expiration_unix_ms: None,
        };
        let request = SigV4Request {
            method: &parsed.method,
            url: &parsed.url,
            region: "us-east-1",
            service: "service",
            headers: &parsed.headers,
            payload: &parsed.body,
            unix_ms: UNIX_MS,
        };
        let canonical =
            canonical_request(&request, "20150830T123600Z", parsed.token.as_deref()).unwrap();
        assert_eq!(
            canonical.text,
            creq.replace("\r\n", "\n").trim_end(),
            "{name}: canonical request"
        );
        let signed = sign_request(&creds, &request).unwrap();
        assert_eq!(
            signed.authorization,
            authz.trim_end(),
            "{name}: authorization"
        );
        assert_eq!(signed.amz_date, "20150830T123600Z");
        assert_eq!(signed.host, "example.amazonaws.com");
    }
}
