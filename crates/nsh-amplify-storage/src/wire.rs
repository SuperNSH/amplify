use std::{collections::BTreeMap, ops::Range, time::Duration};

use jiff::Timestamp;
use nsh_amplify_core::{
    error::{AmplifyError, INVALID_ARGUMENT, PARSE_ERROR},
    partition::aws_domain,
    sigv4::AwsCredentials,
};
use nsh_core::{element::HttpResponse, platform::HttpRequest};
use rusty_s3::{
    Bucket, Credentials, S3Action, UrlStyle,
    actions::{CompleteMultipartUploadResponse, CreateMultipartUpload, ListObjectsV2, ListParts},
};

use crate::config::BucketConfig;

pub const NO_BUCKET: &str = "storage/no-bucket";
pub const INVALID_PATH: &str = "storage/invalid-path";
pub const NO_IDENTITY_ID: &str = "storage/no-identity-id";
pub const NO_CREDENTIALS: &str = "storage/no-credentials";
pub const CREDENTIALS_EXPIRED: &str = "storage/credentials-expired";
/// S3 refused the request's time window: the presigned URL expired, or the device clock
/// is wrong; retrying re-signs it.
pub const URL_EXPIRED: &str = "storage/url-expired";
pub const UNAUTHORIZED: &str = "storage/unauthorized";
pub const NOT_FOUND: &str = "storage/not-found";
pub const CANCELED: &str = "storage/canceled";
pub const UNKNOWN: &str = "storage/unknown";
pub const PAUSED: &str = "storage/paused";
pub const FILE_ERROR: &str = "storage/file-error";

/// S3's smallest part except the last; uploads up to this size go in one PUT.
pub const MIN_PART_SIZE: usize = 5 * 1024 * 1024;
pub const MAX_PARTS: usize = 10_000;
pub const DEFAULT_CHUNK_SIZE: u64 = 5 * 1024 * 1024;
pub const MAX_COPY_SIZE: u64 = 5 * 1024 * 1024 * 1024;
pub const COPY_PART_SIZE: u64 = 512 * 1024 * 1024;
pub const DEFAULT_URL_EXPIRES: Duration = Duration::from_secs(900);
pub const MAX_URL_EXPIRES: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How long the presigned URL behind each direct request stays valid.
pub const REQUEST_EXPIRES: Duration = Duration::from_secs(300);

/// A signed request ready for `fetch`. Auth lives in the query string, so the
/// headers never need `Host`, `Authorization` or `Content-Length`.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Request {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

// The URL query holds the signature and session token, header values may be user
// metadata, and the body is the user's file: Debug shows none of them.
impl std::fmt::Debug for S3Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("S3Request")
            .field("method", &self.method)
            .field("url", &redact_url(&self.url))
            .field("header_names", &header_names)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// `url` without its query string, which for a presigned URL is the credential.
pub fn redact_url(url: &str) -> String {
    match url.split_once('?') {
        Some((base, _)) => format!("{base}?<redacted>"),
        None => url.to_owned(),
    }
}

/// `text` with every URL query and every SigV4 query parameter replaced by `<redacted>`.
pub fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut word = String::new();
    for c in text.chars() {
        if c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`') {
            out.push_str(&redact_word(&word));
            word.clear();
            out.push(c);
        } else {
            word.push(c);
        }
    }
    out.push_str(&redact_word(&word));
    out
}

fn redact_word(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    let signed = [
        "x-amz-security-token=",
        "x-amz-signature=",
        "x-amz-credential=",
    ]
    .iter()
    .any(|name| lower.contains(name));
    match word.split_once('?') {
        Some((base, _)) if base.contains("://") => format!("{base}?<redacted>"),
        _ if signed => "<redacted>".to_owned(),
        _ => word.to_owned(),
    }
}

impl S3Request {
    pub fn into_http(self) -> HttpRequest {
        let mut request = HttpRequest::new(self.method, self.url);
        for (name, value) in self.headers {
            request = request.header(name, value);
        }
        // why: a PUT without any body can go out without Content-Length, which S3 refuses
        if !self.body.is_empty() || self.method == "PUT" {
            request = request.body(self.body);
        }
        request
    }
}

/// Signs every S3 action at one injected instant; never reads the system clock.
#[derive(Debug, Clone)]
pub struct S3Signer {
    bucket: Bucket,
    credentials: Credentials,
    time: Timestamp,
}

impl S3Signer {
    pub fn new(
        config: &BucketConfig,
        credentials: &AwsCredentials,
        unix_ms: i64,
    ) -> Result<S3Signer, AmplifyError> {
        let region = &config.aws_region;
        let endpoint = format!("https://s3.{region}.{}", aws_domain(region))
            .parse()
            .map_err(|_| {
                AmplifyError::new(INVALID_ARGUMENT, "the bucket region makes no valid URL")
            })?;
        let bucket = Bucket::new(
            endpoint,
            UrlStyle::VirtualHost,
            config.bucket_name.clone(),
            config.aws_region.clone(),
        )
        .map_err(|_| AmplifyError::new(INVALID_ARGUMENT, "the bucket name makes no valid host"))?;
        let credentials = match credentials
            .session_token
            .as_deref()
            .filter(|token| !token.is_empty())
        {
            Some(token) => Credentials::new_with_token(
                credentials.access_key_id.clone(),
                credentials.secret_access_key.clone(),
                token,
            ),
            None => Credentials::new(
                credentials.access_key_id.clone(),
                credentials.secret_access_key.clone(),
            ),
        };
        let time = Timestamp::from_millisecond(unix_ms)
            .map_err(|_| AmplifyError::new(INVALID_ARGUMENT, "unix_ms is out of range"))?;
        Ok(S3Signer {
            bucket,
            credentials,
            time,
        })
    }

    pub fn presign_get(&self, key: &str, expires_in: Duration) -> String {
        self.bucket
            .get_object(Some(&self.credentials), key)
            .sign_with_time(expires_in, &self.time)
            .into()
    }

    pub fn get_object(&self, key: &str) -> S3Request {
        let url = self.presign_get(key, REQUEST_EXPIRES);
        request("GET", url, Vec::new(), Vec::new())
    }

    pub fn get_range(&self, key: &str, range: Range<u64>, etag: Option<&str>) -> S3Request {
        let mut request = self.get_object(key);
        request
            .headers
            .push(("Range".to_owned(), byte_range(&range)));
        if let Some(etag) = etag {
            request
                .headers
                .push(("If-Match".to_owned(), etag.to_owned()));
        }
        request
    }

    pub fn list_parts(&self, key: &str, upload_id: &str, marker: Option<u16>) -> S3Request {
        let mut action = ListParts::new(&self.bucket, Some(&self.credentials), key, upload_id);
        if let Some(marker) = marker {
            action.set_part_number_marker(marker);
        }
        let url = action.sign_with_time(REQUEST_EXPIRES, &self.time);
        request("GET", url.into(), Vec::new(), Vec::new())
    }

    pub fn copy_object(&self, key: &str, copy_source: &str) -> S3Request {
        let mut action = self.bucket.put_object(Some(&self.credentials), key);
        action
            .headers_mut()
            .insert("x-amz-copy-source", copy_source.to_owned());
        let url = action.sign_with_time(REQUEST_EXPIRES, &self.time);
        let headers = vec![("x-amz-copy-source".to_owned(), copy_source.to_owned())];
        request("PUT", url.into(), headers, Vec::new())
    }

    pub fn upload_part_copy(
        &self,
        key: &str,
        part_number: u16,
        upload_id: &str,
        copy_source: &str,
        range: Range<u64>,
        etag: Option<&str>,
    ) -> S3Request {
        let mut headers = vec![
            ("x-amz-copy-source".to_owned(), copy_source.to_owned()),
            ("x-amz-copy-source-range".to_owned(), byte_range(&range)),
        ];
        if let Some(etag) = etag {
            headers.push(("x-amz-copy-source-if-match".to_owned(), etag.to_owned()));
        }
        let mut action =
            self.bucket
                .upload_part(Some(&self.credentials), key, part_number, upload_id);
        for (name, value) in &headers {
            action.headers_mut().insert(name.clone(), value.clone());
        }
        let url = action.sign_with_time(REQUEST_EXPIRES, &self.time);
        request("PUT", url.into(), headers, Vec::new())
    }

    pub fn head_object(&self, key: &str) -> S3Request {
        let url = self
            .bucket
            .head_object(Some(&self.credentials), key)
            .sign_with_time(REQUEST_EXPIRES, &self.time);
        request("HEAD", url.into(), Vec::new(), Vec::new())
    }

    pub fn delete_object(&self, key: &str) -> S3Request {
        let url = self
            .bucket
            .delete_object(Some(&self.credentials), key)
            .sign_with_time(REQUEST_EXPIRES, &self.time);
        request("DELETE", url.into(), Vec::new(), Vec::new())
    }

    pub fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        metadata: &BTreeMap<String, String>,
    ) -> S3Request {
        let mut action = self.bucket.put_object(Some(&self.credentials), key);
        let headers = sign_metadata(action.headers_mut(), content_type, metadata);
        let url = action.sign_with_time(REQUEST_EXPIRES, &self.time);
        request("PUT", url.into(), headers, body)
    }

    pub fn list_objects(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        max_keys: Option<usize>,
        continuation_token: Option<&str>,
    ) -> S3Request {
        let mut action: ListObjectsV2<'_> = self.bucket.list_objects_v2(Some(&self.credentials));
        action.with_prefix(prefix.to_owned());
        if let Some(delimiter) = delimiter {
            action.with_delimiter(delimiter.to_owned());
        }
        if let Some(max_keys) = max_keys {
            action.with_max_keys(max_keys);
        }
        if let Some(token) = continuation_token {
            action.with_continuation_token(token.to_owned());
        }
        let url = action.sign_with_time(REQUEST_EXPIRES, &self.time);
        request("GET", url.into(), Vec::new(), Vec::new())
    }

    pub fn create_multipart(
        &self,
        key: &str,
        content_type: &str,
        metadata: &BTreeMap<String, String>,
    ) -> S3Request {
        let mut action: CreateMultipartUpload<'_> = self
            .bucket
            .create_multipart_upload(Some(&self.credentials), key);
        let headers = sign_metadata(action.headers_mut(), content_type, metadata);
        let url = action.sign_with_time(REQUEST_EXPIRES, &self.time);
        request("POST", url.into(), headers, Vec::new())
    }

    pub fn upload_part(
        &self,
        key: &str,
        part_number: u16,
        upload_id: &str,
        body: Vec<u8>,
    ) -> S3Request {
        let url = self
            .bucket
            .upload_part(Some(&self.credentials), key, part_number, upload_id)
            .sign_with_time(REQUEST_EXPIRES, &self.time);
        request("PUT", url.into(), Vec::new(), body)
    }

    pub fn complete_multipart(&self, key: &str, upload_id: &str, etags: &[String]) -> S3Request {
        let action = self.bucket.complete_multipart_upload(
            Some(&self.credentials),
            key,
            upload_id,
            etags.iter().map(String::as_str),
        );
        let url = action.sign_with_time(REQUEST_EXPIRES, &self.time);
        let body = action.body().into_bytes();
        request("POST", url.into(), Vec::new(), body)
    }

    pub fn abort_multipart(&self, key: &str, upload_id: &str) -> S3Request {
        let url = self
            .bucket
            .abort_multipart_upload(Some(&self.credentials), key, upload_id)
            .sign_with_time(REQUEST_EXPIRES, &self.time);
        request("DELETE", url.into(), Vec::new(), Vec::new())
    }
}

fn request(
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> S3Request {
    S3Request {
        method,
        url,
        headers,
        body,
    }
}

// x-amz-meta-* must be signed or S3 rejects the request; Content-Type may stay unsigned.
fn sign_metadata(
    signed: &mut rusty_s3::Map<'_>,
    content_type: &str,
    metadata: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let mut headers = vec![("Content-Type".to_owned(), content_type.to_owned())];
    for (name, value) in metadata {
        let name = format!("x-amz-meta-{}", name.to_ascii_lowercase());
        signed.insert(name.clone(), value.clone());
        headers.push((name, value.clone()));
    }
    headers
}

/// The part byte ranges for an upload of `total` bytes: 5 MiB parts, larger when
/// 10,000 parts would not cover it.
pub fn part_ranges(total: usize) -> Vec<Range<usize>> {
    let size = MIN_PART_SIZE.max(total.div_ceil(MAX_PARTS));
    (0..total)
        .step_by(size)
        .map(|start| start..(start + size).min(total))
        .collect()
}

fn byte_range(range: &Range<u64>) -> String {
    format!("bytes={}-{}", range.start, range.end.saturating_sub(1))
}

pub fn ranges(total: u64, min_size: u64) -> Vec<Range<u64>> {
    let size = min_size.max(total.div_ceil(MAX_PARTS as u64)).max(1);
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < total {
        let end = total.min(start.saturating_add(size));
        ranges.push(start..end);
        start = end;
    }
    ranges
}

pub fn copy_source(bucket_name: &str, key: &str) -> String {
    let mut source = format!("{bucket_name}/");
    for byte in key.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~/".contains(&byte) {
            source.push(char::from(byte));
        } else {
            source.push_str(&format!("%{byte:02X}"));
        }
    }
    source
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadedPart {
    pub number: u16,
    pub size: u64,
    pub etag: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartsPage {
    pub parts: Vec<UploadedPart>,
    pub next_marker: Option<u16>,
}

pub fn parse_parts_page(body: &str) -> Result<PartsPage, AmplifyError> {
    let page = ListParts::parse_response(body)
        .map_err(|_| AmplifyError::new(PARSE_ERROR, "the ListParts answer is not valid XML"))?;
    Ok(PartsPage {
        parts: page
            .parts
            .into_iter()
            .map(|part| UploadedPart {
                number: part.number,
                size: part.size,
                etag: part.etag,
            })
            .collect(),
        next_marker: page.next_part_number_marker,
    })
}

pub fn parse_copy(body: &str, key: &str) -> Result<String, AmplifyError> {
    if body.contains("<Error>") {
        return Err(map_s3_error(200, body, key));
    }
    xml_text(body, "ETag")
        .map(|etag| {
            etag.replace("&quot;", "\"")
                .replace("&#34;", "\"")
                .replace("&amp;", "&")
        })
        .ok_or_else(|| AmplifyError::new(PARSE_ERROR, "the copy answer has no ETag"))
}

/// Clamps a presigned URL lifetime to S3's 7 days and to the credentials' expiry.
pub fn url_expiry(
    requested: Duration,
    credentials: &AwsCredentials,
    unix_ms: i64,
) -> Result<Duration, AmplifyError> {
    if requested.as_secs() == 0 || requested > MAX_URL_EXPIRES {
        return Err(AmplifyError::new(
            INVALID_ARGUMENT,
            "expires_in must be between 1 second and 7 days",
        ));
    }
    let requested = Duration::from_secs(requested.as_secs());
    let Some(expiration) = credentials.expiration_unix_ms else {
        return Ok(requested);
    };
    let left = u64::try_from((expiration - unix_ms) / 1000).unwrap_or(0);
    if left == 0 {
        return Err(AmplifyError::new(
            CREDENTIALS_EXPIRED,
            "the credentials have expired",
        ));
    }
    Ok(requested.min(Duration::from_secs(left)))
}

pub fn ensure_fresh(credentials: &AwsCredentials, unix_ms: i64) -> Result<(), AmplifyError> {
    match credentials.expiration_unix_ms {
        Some(expiration) if expiration <= unix_ms => Err(AmplifyError::new(
            CREDENTIALS_EXPIRED,
            "the credentials have expired",
        )),
        _ => Ok(()),
    }
}

/// Maps a failed S3 answer to a stable code; the S3 error code rides in `native_code`.
pub fn map_s3_error(status: u16, body: &str, key: &str) -> AmplifyError {
    let s3_code = xml_text(body, "Code");
    let message = xml_text(body, "Message").unwrap_or_default();
    let code = match (status, s3_code.as_deref()) {
        (_, Some("ExpiredToken" | "TokenRefreshRequired")) => CREDENTIALS_EXPIRED,
        (_, Some("RequestExpired" | "RequestTimeTooSkewed")) => URL_EXPIRED,
        (_, Some("AccessDenied"))
            if message.starts_with("Request has expired")
                || message.starts_with("Request is not yet valid") =>
        {
            URL_EXPIRED
        }
        (_, Some("NoSuchKey" | "NoSuchUpload" | "NoSuchBucket")) | (404, _) => NOT_FOUND,
        (_, Some("AccessDenied" | "InvalidAccessKeyId")) | (401 | 403, _) => UNAUTHORIZED,
        _ => UNKNOWN,
    };
    AmplifyError {
        code: code.to_owned(),
        message: format!("S3 answered {status} for {key}"),
        native_code: s3_code,
    }
}

pub fn ensure_ok(response: HttpResponse, key: &str) -> Result<HttpResponse, AmplifyError> {
    if response.ok() {
        Ok(response)
    } else {
        Err(map_s3_error(response.status(), &response.text(), key))
    }
}

fn xml_text(body: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&format!("</{tag}>"))? + start;
    Some(body[start..end].trim().to_owned()).filter(|text| !text.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectProperties {
    pub path: String,
    pub size: Option<u64>,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub version_id: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ObjectProperties {
    pub fn from_headers(path: &str, headers: &[(String, String)]) -> ObjectProperties {
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone())
        };
        let metadata = headers
            .iter()
            .filter_map(|(name, value)| {
                let name = name.to_ascii_lowercase();
                name.strip_prefix("x-amz-meta-")
                    .map(|key| (key.to_owned(), value.clone()))
            })
            .collect();
        ObjectProperties {
            path: path.to_owned(),
            size: header("content-length").and_then(|value| value.parse().ok()),
            content_type: header("content-type"),
            etag: header("etag"),
            last_modified: header("last-modified"),
            version_id: header("x-amz-version-id"),
            metadata,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListItem {
    pub path: String,
    pub size: Option<u64>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListPage {
    pub items: Vec<ListItem>,
    pub excluded_subpaths: Vec<String>,
    pub next_token: Option<String>,
}

pub fn parse_list_page(body: &str) -> Result<ListPage, AmplifyError> {
    let page = ListObjectsV2::parse_response(body)
        .map_err(|_| AmplifyError::new(PARSE_ERROR, "the ListObjectsV2 answer is not valid XML"))?;
    Ok(ListPage {
        items: page
            .contents
            .into_iter()
            .map(|item| ListItem {
                path: item.key,
                size: item.size,
                etag: item.etag,
                last_modified: item.last_modified,
            })
            .collect(),
        excluded_subpaths: page.common_prefixes.into_iter().map(|p| p.prefix).collect(),
        next_token: page.next_continuation_token,
    })
}

pub fn parse_upload_id(body: &str) -> Result<String, AmplifyError> {
    CreateMultipartUpload::parse_response(body)
        .map(|response| response.upload_id().to_owned())
        .map_err(|_| {
            AmplifyError::new(
                PARSE_ERROR,
                "the CreateMultipartUpload answer has no UploadId",
            )
        })
}

/// S3 can answer CompleteMultipartUpload with 200 and an `<Error>` body.
pub fn parse_complete(body: &str, key: &str) -> Result<String, AmplifyError> {
    if body.contains("<Error>") {
        return Err(map_s3_error(200, body, key));
    }
    CompleteMultipartUploadResponse::parse(body)
        .map(|response| response.etag().to_owned())
        .map_err(|_| {
            AmplifyError::new(
                PARSE_ERROR,
                "the CompleteMultipartUpload answer has no ETag",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2013-05-24T00:00:00Z, the date of AWS's published SigV4 examples.
    const T0: i64 = 1_369_353_600_000;

    fn bucket() -> BucketConfig {
        BucketConfig {
            name: "media".to_owned(),
            bucket_name: "examplebucket".to_owned(),
            aws_region: "us-east-1".to_owned(),
            paths: BTreeMap::new(),
        }
    }

    fn creds(token: Option<&str>) -> AwsCredentials {
        AwsCredentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            session_token: token.map(str::to_owned),
            expiration_unix_ms: None,
        }
    }

    fn signer(token: Option<&str>) -> S3Signer {
        S3Signer::new(&bucket(), &creds(token), T0).unwrap()
    }

    fn query(url: &str) -> BTreeMap<String, String> {
        let url = url::Url::parse(url).unwrap();
        url.query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    #[test]
    fn presigned_get_matches_the_parity_vector() {
        let url = signer(None).presign_get("test.txt", Duration::from_secs(86400));
        assert_eq!(
            url,
            "https://examplebucket.s3.us-east-1.amazonaws.com/test.txt\
             ?X-Amz-Algorithm=AWS4-HMAC-SHA256\
             &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
             &X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\
             &X-Amz-Signature=PARITY_SIGNATURE"
                .replace("PARITY_SIGNATURE", PARITY_SIGNATURE)
        );
    }

    // Shared with tsx/storage's presigner; both must produce it byte for byte.
    const PARITY_SIGNATURE: &str =
        "762f4fcbacec730d460b0e337f554e569e4fe98643baefad7af1276fe3084e7f";

    #[test]
    fn the_signing_time_is_the_injected_one() {
        let later = S3Signer::new(&bucket(), &creds(None), T0 + 86_400_000).unwrap();
        let q = query(&later.presign_get("a", Duration::from_secs(60)));
        assert_eq!(q["X-Amz-Date"], "20130525T000000Z");
        assert_eq!(q["X-Amz-Expires"], "60");
    }

    #[test]
    fn session_tokens_ride_in_the_query() {
        let q = query(&signer(Some("synthetic-session-token")).presign_get("a", REQUEST_EXPIRES));
        assert_eq!(q["X-Amz-Security-Token"], "synthetic-session-token");
        let q = query(&signer(Some("")).presign_get("a", REQUEST_EXPIRES));
        assert!(!q.contains_key("X-Amz-Security-Token"));
    }

    #[test]
    fn keys_are_percent_encoded_in_the_path() {
        let url = signer(None).presign_get("public/my photo+1é.jpg", REQUEST_EXPIRES);
        assert!(url.starts_with(
            "https://examplebucket.s3.us-east-1.amazonaws.com/public/my%20photo%2B1%C3%A9.jpg?"
        ));
    }

    #[test]
    fn requests_never_carry_forbidden_or_auth_headers() {
        let s = signer(Some("t"));
        let mut metadata = BTreeMap::new();
        metadata.insert("Owner".to_owned(), "unit".to_owned());
        let requests = [
            s.get_object("k"),
            s.head_object("k"),
            s.delete_object("k"),
            s.put_object("k", b"hi".to_vec(), "text/plain", &metadata),
            s.list_objects("p/", Some("/"), Some(10), Some("tok")),
            s.create_multipart("k", "text/plain", &metadata),
            s.upload_part("k", 1, "up", b"x".to_vec()),
            s.complete_multipart("k", "up", &["\"e1\"".to_owned()]),
            s.abort_multipart("k", "up"),
        ];
        for request in &requests {
            for (name, _) in &request.headers {
                let name = name.to_ascii_lowercase();
                assert!(name != "host" && name != "content-length" && name != "authorization");
            }
            assert!(request.url.contains("X-Amz-Signature="));
        }
        let methods: Vec<&str> = requests.iter().map(|r| r.method).collect();
        assert_eq!(
            methods,
            [
                "GET", "HEAD", "DELETE", "PUT", "GET", "POST", "PUT", "POST", "DELETE"
            ]
        );
    }

    #[test]
    fn put_signs_metadata_and_sends_the_same_headers() {
        let mut metadata = BTreeMap::new();
        metadata.insert("Owner".to_owned(), "unit".to_owned());
        let request = signer(None).put_object("k", b"hi".to_vec(), "text/plain", &metadata);
        assert_eq!(
            request.headers,
            vec![
                ("Content-Type".to_owned(), "text/plain".to_owned()),
                ("x-amz-meta-owner".to_owned(), "unit".to_owned()),
            ]
        );
        assert_eq!(
            query(&request.url)["X-Amz-SignedHeaders"],
            "host;x-amz-meta-owner"
        );
        assert_eq!(request.body, b"hi");
    }

    #[test]
    fn list_carries_prefix_delimiter_page_size_and_token() {
        let q = query(
            &signer(None)
                .list_objects("public/", Some("/"), Some(25), Some("next-1"))
                .url,
        );
        assert_eq!(q["list-type"], "2");
        assert_eq!(q["prefix"], "public/");
        assert_eq!(q["delimiter"], "/");
        assert_eq!(q["max-keys"], "25");
        assert_eq!(q["continuation-token"], "next-1");
        let q = query(&signer(None).list_objects("public/", None, None, None).url);
        assert!(!q.contains_key("delimiter") && !q.contains_key("max-keys"));
    }

    #[test]
    fn multipart_requests_address_the_upload() {
        let s = signer(None);
        assert!(
            query(&s.create_multipart("k", "a/b", &BTreeMap::new()).url).contains_key("uploads")
        );
        let q = query(&s.upload_part("k", 3, "up-1", vec![1]).url);
        assert_eq!(
            (q["partNumber"].as_str(), q["uploadId"].as_str()),
            ("3", "up-1")
        );
        let complete = s.complete_multipart("k", "up-1", &["\"a\"".to_owned(), "\"b\"".to_owned()]);
        let body = String::from_utf8(complete.body).unwrap();
        assert!(body.contains("<PartNumber>1</PartNumber>"));
        assert!(body.contains("<PartNumber>2</PartNumber>"));
        assert_eq!(
            query(&s.abort_multipart("k", "up-1").url)["uploadId"],
            "up-1"
        );
    }

    #[test]
    fn parts_are_5_mib_until_10000_would_not_cover_the_upload() {
        assert!(part_ranges(0).is_empty());
        assert_eq!(part_ranges(10), vec![0..10]);
        let ranges = part_ranges(MIN_PART_SIZE * 2 + 1);
        assert_eq!(
            ranges,
            vec![
                0..MIN_PART_SIZE,
                MIN_PART_SIZE..MIN_PART_SIZE * 2,
                MIN_PART_SIZE * 2..MIN_PART_SIZE * 2 + 1
            ]
        );
        let huge = MIN_PART_SIZE * MAX_PARTS + 1;
        let size = huge.div_ceil(MAX_PARTS);
        assert_eq!(part_ranges(huge).len(), huge.div_ceil(size));
        assert!(part_ranges(huge).len() <= MAX_PARTS);
    }

    #[test]
    fn url_expiry_is_bounded_by_s3_and_the_credentials() {
        let mut c = creds(None);
        assert_eq!(
            url_expiry(Duration::from_secs(900), &c, T0).unwrap(),
            Duration::from_secs(900)
        );
        assert_eq!(
            url_expiry(Duration::ZERO, &c, T0).unwrap_err().code,
            INVALID_ARGUMENT
        );
        assert_eq!(
            url_expiry(MAX_URL_EXPIRES + Duration::from_secs(1), &c, T0)
                .unwrap_err()
                .code,
            INVALID_ARGUMENT
        );
        c.expiration_unix_ms = Some(T0 + 120_000);
        assert_eq!(
            url_expiry(Duration::from_secs(900), &c, T0).unwrap(),
            Duration::from_secs(120)
        );
        c.expiration_unix_ms = Some(T0 + 500);
        assert_eq!(
            url_expiry(Duration::from_secs(900), &c, T0)
                .unwrap_err()
                .code,
            CREDENTIALS_EXPIRED
        );
    }

    #[test]
    fn expired_credentials_are_refused_before_signing() {
        let mut c = creds(None);
        assert!(ensure_fresh(&c, T0).is_ok());
        c.expiration_unix_ms = Some(T0);
        assert_eq!(ensure_fresh(&c, T0).unwrap_err().code, CREDENTIALS_EXPIRED);
    }

    #[test]
    fn s3_errors_map_to_stable_codes() {
        let body = |code: &str| {
            format!("<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>m</Message></Error>")
        };
        let cases = [
            (404, String::new(), NOT_FOUND, None),
            (404, body("NoSuchKey"), NOT_FOUND, Some("NoSuchKey")),
            (
                403,
                body("AccessDenied"),
                UNAUTHORIZED,
                Some("AccessDenied"),
            ),
            (403, String::new(), UNAUTHORIZED, None),
            (
                400,
                body("ExpiredToken"),
                CREDENTIALS_EXPIRED,
                Some("ExpiredToken"),
            ),
            (
                403,
                body("RequestExpired"),
                URL_EXPIRED,
                Some("RequestExpired"),
            ),
            (500, body("InternalError"), UNKNOWN, Some("InternalError")),
            (503, "not xml".to_owned(), UNKNOWN, None),
        ];
        for (status, text, code, native) in cases {
            let error = map_s3_error(status, &text, "public/a");
            assert_eq!(error.code, code, "{status} {text}");
            assert_eq!(error.native_code.as_deref(), native);
            assert_eq!(error.message, format!("S3 answered {status} for public/a"));
        }
    }

    #[test]
    fn properties_come_from_headers() {
        let headers = vec![
            ("Content-Length".to_owned(), "11".to_owned()),
            ("content-type".to_owned(), "text/plain".to_owned()),
            ("ETag".to_owned(), "\"abc\"".to_owned()),
            (
                "Last-Modified".to_owned(),
                "Fri, 24 May 2013 00:00:00 GMT".to_owned(),
            ),
            ("X-Amz-Meta-Owner".to_owned(), "unit".to_owned()),
            ("x-amz-version-id".to_owned(), "v1".to_owned()),
        ];
        let properties = ObjectProperties::from_headers("public/a.txt", &headers);
        assert_eq!(properties.size, Some(11));
        assert_eq!(properties.content_type.as_deref(), Some("text/plain"));
        assert_eq!(properties.etag.as_deref(), Some("\"abc\""));
        assert_eq!(properties.version_id.as_deref(), Some("v1"));
        assert_eq!(properties.metadata["owner"], "unit");
    }

    #[test]
    fn list_pages_parse() {
        let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>examplebucket</Name><Prefix>public/</Prefix><KeyCount>2</KeyCount><MaxKeys>2</MaxKeys>
  <Delimiter>/</Delimiter><IsTruncated>true</IsTruncated><EncodingType>url</EncodingType>
  <Contents><Key>public/a%20b.txt</Key><LastModified>2013-05-24T00:00:00.000Z</LastModified>
    <ETag>&quot;e1&quot;</ETag><Size>11</Size><StorageClass>STANDARD</StorageClass></Contents>
  <CommonPrefixes><Prefix>public/sub/</Prefix></CommonPrefixes>
  <NextContinuationToken>next-2</NextContinuationToken>
</ListBucketResult>"#;
        let page = parse_list_page(body).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].path, "public/a b.txt");
        assert_eq!(page.items[0].size, Some(11));
        assert_eq!(page.items[0].etag.as_deref(), Some("\"e1\""));
        assert_eq!(page.excluded_subpaths, vec!["public/sub/".to_owned()]);
        assert_eq!(page.next_token.as_deref(), Some("next-2"));
        assert_eq!(parse_list_page("nope").unwrap_err().code, PARSE_ERROR);
    }

    #[test]
    fn multipart_answers_parse() {
        let created = r#"<?xml version="1.0" encoding="UTF-8"?>
<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Bucket>examplebucket</Bucket><Key>k</Key><UploadId>up-1</UploadId>
</InitiateMultipartUploadResult>"#;
        assert_eq!(parse_upload_id(created).unwrap(), "up-1");
        assert_eq!(parse_upload_id("<x/>").unwrap_err().code, PARSE_ERROR);

        let done = r#"<?xml version="1.0" encoding="UTF-8"?>
<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Location>https://examplebucket.s3.amazonaws.com/k</Location><Bucket>examplebucket</Bucket>
  <Key>k</Key><ETag>"etag-2"</ETag>
</CompleteMultipartUploadResult>"#;
        assert_eq!(parse_complete(done, "k").unwrap(), "\"etag-2\"");
        let failed = "<Error><Code>InternalError</Code></Error>";
        let error = parse_complete(failed, "k").unwrap_err();
        assert_eq!(error.code, UNKNOWN);
        assert_eq!(error.native_code.as_deref(), Some("InternalError"));
    }

    #[test]
    fn into_http_keeps_method_url_headers_and_body() {
        let request = signer(None)
            .put_object("k", b"hi".to_vec(), "text/plain", &BTreeMap::new())
            .into_http();
        assert_eq!(request.method, "PUT");
        assert!(
            request
                .url
                .starts_with("https://examplebucket.s3.us-east-1.amazonaws.com/k?")
        );
        assert_eq!(
            request.headers,
            vec![("Content-Type".to_owned(), "text/plain".to_owned())]
        );
    }

    #[test]
    fn debug_never_prints_the_signature_token_metadata_or_body() {
        let mut metadata = BTreeMap::new();
        metadata.insert("owner".to_owned(), "private-meta-value".to_owned());
        let request = signer(Some("synthetic-session-token")).put_object(
            "k",
            b"file-bytes-secret".to_vec(),
            "text/plain",
            &metadata,
        );
        let printed = format!("{request:?}");
        for secret in [
            "synthetic-session-token",
            "X-Amz-Signature",
            "private-meta-value",
            "file-bytes-secret",
            "102, 105",
        ] {
            assert!(!printed.contains(secret), "{secret} in {printed}");
        }
        assert!(printed.contains("examplebucket.s3.us-east-1.amazonaws.com/k?<redacted>"));
        assert!(printed.contains("x-amz-meta-owner") && printed.contains("body_len: 17"));
    }

    #[test]
    fn redaction_strips_url_queries_and_bare_sigv4_parameters() {
        let url = signer(Some("synthetic-session-token")).presign_get("a.txt", REQUEST_EXPIRES);
        let message = format!("fetch GET {url} is not granted (\"{url}\")");
        let redacted = redact_urls(&message);
        assert!(!redacted.contains("synthetic-session-token"));
        assert!(!redacted.contains("X-Amz-Signature"));
        assert_eq!(
            redacted,
            "fetch GET https://examplebucket.s3.us-east-1.amazonaws.com/a.txt?<redacted> is not granted \
             (\"https://examplebucket.s3.us-east-1.amazonaws.com/a.txt?<redacted>\")"
        );
        assert_eq!(
            redact_urls("bad X-Amz-Security-Token=tok&x=1 here"),
            "bad <redacted> here"
        );
        assert_eq!(redact_urls("offline"), "offline");
        assert_eq!(redact_url("https://h/p"), "https://h/p");
    }
    #[test]
    fn clock_skew_and_expiry_answers_on_access_denied_are_url_expired() {
        let body = |code: &str, message: &str| {
            format!("<Error><Code>{code}</Code><Message>{message}</Message></Error>")
        };
        let cases = [
            ("AccessDenied", "Request has expired"),
            ("AccessDenied", "Request is not yet valid"),
            (
                "RequestTimeTooSkewed",
                "The difference between the request time and the current time is too large.",
            ),
        ];
        for (code, message) in cases {
            let error = map_s3_error(403, &body(code, message), "public/a");
            assert_eq!(error.code, URL_EXPIRED, "{code}: {message}");
            assert_eq!(error.native_code.as_deref(), Some(code));
        }
        let denied = map_s3_error(403, &body("AccessDenied", "Access Denied"), "public/a");
        assert_eq!(denied.code, UNAUTHORIZED);
    }

    #[test]
    fn sub_second_lifetimes_truncate_to_whole_seconds() {
        assert_eq!(
            url_expiry(Duration::from_millis(1500), &creds(None), T0).unwrap(),
            Duration::from_secs(1)
        );
    }
}
