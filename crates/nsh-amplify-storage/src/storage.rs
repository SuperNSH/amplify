use std::{cell::Cell, collections::BTreeMap, future::Future, pin::Pin, rc::Rc, time::Duration};

use nsh_amplify_core::{
    config::{AmplifyOutputs, StorageOutputs},
    error::{AmplifyError, INVALID_ARGUMENT},
    transport::with_timeout,
};
use nsh_core::{element::HttpResponse, platform::HttpRequest};

use crate::{
    config::{self, BucketConfig, Permission},
    paths::{self, Location, StorageSession},
    wire::{
        self, CANCELED, DEFAULT_URL_EXPIRES, ListItem, MIN_PART_SIZE, NO_CREDENTIALS,
        ObjectProperties, S3Request, S3Signer, UNKNOWN, redact_url, redact_urls,
    },
};

pub type SessionFuture = Pin<Box<dyn Future<Output = Result<StorageSession, AmplifyError>>>>;
pub type SendFuture = Pin<Box<dyn Future<Output = Result<HttpResponse, AmplifyError>>>>;

/// Stops an upload at the next request boundary; the upload then resolves `storage/canceled`.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Rc<Cell<bool>>);

impl CancelToken {
    pub fn new() -> CancelToken {
        CancelToken::default()
    }

    pub fn cancel(&self) {
        self.0.set(true);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.get()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    pub transferred_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Clone, Default)]
pub struct UploadOptions {
    pub bucket: Option<String>,
    pub content_type: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub on_progress: Option<Rc<dyn Fn(TransferProgress)>>,
    pub cancel: Option<CancelToken>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadResult {
    pub path: String,
    pub etag: Option<String>,
    pub size: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DownloadResult {
    pub body: Vec<u8>,
    pub properties: ObjectProperties,
}

// The body is the user's file; Debug shows only its length.
impl std::fmt::Debug for DownloadResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadResult")
            .field("body_len", &self.body.len())
            .field("properties", &self.properties)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetUrlOptions {
    pub bucket: Option<String>,
    pub expires_in: Duration,
    pub validate_object_existence: bool,
}

impl Default for GetUrlOptions {
    fn default() -> GetUrlOptions {
        GetUrlOptions {
            bucket: None,
            expires_in: DEFAULT_URL_EXPIRES,
            validate_object_existence: false,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct UrlResult {
    pub url: String,
    pub expires_at_unix_ms: i64,
}

// A presigned URL is a bearer credential; Debug drops its query string.
impl std::fmt::Debug for UrlResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UrlResult")
            .field("url", &redact_url(&self.url))
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListOptions {
    pub bucket: Option<String>,
    pub page_size: Option<usize>,
    pub next_token: Option<String>,
    /// Follows every continuation token and ignores `page_size` and `next_token`.
    pub list_all: bool,
    /// Lists one level: deeper keys come back as `excluded_subpaths`.
    pub exclude_subpaths: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListOutput {
    pub items: Vec<ListItem>,
    pub excluded_subpaths: Vec<String>,
    pub next_token: Option<String>,
}

/// How long a request may go unanswered, before the time its body needs.
const REQUEST_TIMEOUT_MS: u64 = 30_000;
/// A download's size is unknown, and S3 may take minutes to assemble a multipart upload.
const LONG_TIMEOUT_MS: u64 = 600_000;

/// Amplify Gen 2 Storage over S3 presigned requests and NSH `fetch`.
#[derive(Clone)]
pub struct AmplifyStorage {
    outputs: Rc<StorageOutputs>,
    session: Option<Rc<dyn Fn() -> SessionFuture>>,
    send: Rc<dyn Fn(HttpRequest) -> SendFuture>,
    clock: Rc<dyn Fn() -> i64>,
    request_timeout_ms: u64,
}

struct Call {
    bucket: BucketConfig,
    session: StorageSession,
    key: String,
    /// The request is allowed when the session holds any one of these.
    actions: &'static [Permission],
}

impl AmplifyStorage {
    pub fn new(outputs: StorageOutputs) -> AmplifyStorage {
        AmplifyStorage {
            outputs: Rc::new(outputs),
            session: None,
            send: Rc::new(|request| Box::pin(nsh_amplify_core::transport::send(request))),
            clock: Rc::new(nsh_amplify_core::transport::now_unix_ms),
            request_timeout_ms: REQUEST_TIMEOUT_MS,
        }
    }

    /// Supplies fresh Identity Pool credentials and identity for every operation.
    pub fn with_session(mut self, session: impl Fn() -> SessionFuture + 'static) -> AmplifyStorage {
        self.session = Some(Rc::new(session));
        self
    }

    pub fn with_transport(
        mut self,
        send: impl Fn(HttpRequest) -> SendFuture + 'static,
    ) -> AmplifyStorage {
        self.send = Rc::new(send);
        self
    }

    pub fn with_clock(mut self, clock: impl Fn() -> i64 + 'static) -> AmplifyStorage {
        self.clock = Rc::new(clock);
        self
    }

    /// How long a request may go unanswered, before the time its body needs; the default is 30 seconds.
    pub fn with_request_timeout(mut self, timeout: Duration) -> AmplifyStorage {
        self.request_timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        self
    }

    /// Fails with `storage/no-bucket` when the outputs have no storage section.
    pub fn from_outputs(outputs: &AmplifyOutputs) -> Result<AmplifyStorage, AmplifyError> {
        config::storage_outputs(outputs).map(AmplifyStorage::new)
    }

    pub fn outputs(&self) -> &StorageOutputs {
        &self.outputs
    }

    pub async fn upload_data(
        &self,
        path: &str,
        data: Vec<u8>,
        options: UploadOptions,
    ) -> Result<UploadResult, AmplifyError> {
        check_metadata_names(&options.metadata)?;
        let mut call = self
            .prepare(path, options.bucket.as_deref(), &[Permission::Write])
            .await?;
        let total = data.len() as u64;
        let content_type = options
            .content_type
            .clone()
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let cancelled = || {
            options
                .cancel
                .as_ref()
                .is_some_and(CancelToken::is_cancelled)
        };
        let progress = |transferred_bytes: u64| {
            if let Some(on_progress) = &options.on_progress {
                on_progress(TransferProgress {
                    transferred_bytes,
                    total_bytes: total,
                });
            }
        };
        if cancelled() {
            return Err(canceled(&call.key));
        }
        if data.len() <= MIN_PART_SIZE {
            let request = self.signer(&mut call).await?.0.put_object(
                &call.key,
                data,
                &content_type,
                &options.metadata,
            );
            let response = wire::ensure_ok(self.fetch(request).await?, &call.key)?;
            progress(total);
            return Ok(UploadResult {
                path: call.key,
                etag: response.header("etag").map(str::to_owned),
                size: total,
            });
        }

        let request = self.signer(&mut call).await?.0.create_multipart(
            &call.key,
            &content_type,
            &options.metadata,
        );
        let response = wire::ensure_ok(self.fetch(request).await?, &call.key)?;
        let upload_id = wire::parse_upload_id(&response.text())?;
        let outcome = self
            .upload_parts(&mut call, &upload_id, &data, &cancelled, &progress)
            .await;
        match outcome {
            Ok(etag) => Ok(UploadResult {
                path: call.key,
                etag: Some(etag),
                size: total,
            }),
            Err(error) => {
                // Best effort: the upload's own error matters more than a failed abort.
                if let Ok((signer, _)) = self.signer(&mut call).await {
                    let _ = self
                        .fetch(signer.abort_multipart(&call.key, &upload_id))
                        .await;
                }
                Err(error)
            }
        }
    }

    async fn upload_parts(
        &self,
        call: &mut Call,
        upload_id: &str,
        data: &[u8],
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64),
    ) -> Result<String, AmplifyError> {
        let mut etags = Vec::new();
        for (index, range) in wire::part_ranges(data.len()).into_iter().enumerate() {
            if cancelled() {
                return Err(canceled(&call.key));
            }
            let part_number = u16::try_from(index + 1).unwrap_or(u16::MAX);
            let end = range.end;
            let request = self.signer(call).await?.0.upload_part(
                &call.key,
                part_number,
                upload_id,
                data[range].to_vec(),
            );
            let response = wire::ensure_ok(self.fetch(request).await?, &call.key)?;
            let etag = response.header("etag").ok_or_else(|| {
                AmplifyError::new(
                    UNKNOWN,
                    format!("part {part_number} came back without an ETag; the bucket CORS must expose ETag"),
                )
            })?;
            etags.push(etag.to_owned());
            progress(end as u64);
        }
        if cancelled() {
            return Err(canceled(&call.key));
        }
        let request = self
            .signer(call)
            .await?
            .0
            .complete_multipart(&call.key, upload_id, &etags);
        let response = wire::ensure_ok(
            self.fetch_within(request, LONG_TIMEOUT_MS).await?,
            &call.key,
        )?;
        wire::parse_complete(&response.text(), &call.key)
    }

    pub async fn download_data(
        &self,
        path: &str,
        bucket: Option<&str>,
    ) -> Result<DownloadResult, AmplifyError> {
        let mut call = self.prepare(path, bucket, &[Permission::Get]).await?;
        let request = self.signer(&mut call).await?.0.get_object(&call.key);
        let response = wire::ensure_ok(
            self.fetch_within(request, LONG_TIMEOUT_MS).await?,
            &call.key,
        )?;
        let properties = ObjectProperties::from_headers(&call.key, &response.head.headers);
        Ok(DownloadResult {
            body: response.body,
            properties,
        })
    }

    /// Amplify documents `getProperties` under `list`, but S3 itself needs `s3:GetObject` for HEAD.
    pub async fn get_properties(
        &self,
        path: &str,
        bucket: Option<&str>,
    ) -> Result<ObjectProperties, AmplifyError> {
        let mut call = self
            .prepare(path, bucket, &[Permission::List, Permission::Get])
            .await?;
        self.head(&mut call).await
    }

    async fn head(&self, call: &mut Call) -> Result<ObjectProperties, AmplifyError> {
        let request = self.signer(call).await?.0.head_object(&call.key);
        let response = wire::ensure_ok(self.fetch(request).await?, &call.key)?;
        Ok(ObjectProperties::from_headers(
            &call.key,
            &response.head.headers,
        ))
    }

    /// A presigned GET URL, valid for `expires_in` or until the credentials expire.
    pub async fn get_url(
        &self,
        path: &str,
        options: GetUrlOptions,
    ) -> Result<UrlResult, AmplifyError> {
        let mut call = self
            .prepare(path, options.bucket.as_deref(), &[Permission::Get])
            .await?;
        let (signer, now) = self.signer(&mut call).await?;
        let expires_in = wire::url_expiry(options.expires_in, &call.session.credentials, now)?;
        if options.validate_object_existence {
            self.head(&mut call).await?;
        }
        Ok(UrlResult {
            url: signer.presign_get(&call.key, expires_in),
            expires_at_unix_ms: now + i64::try_from(expires_in.as_millis()).unwrap_or(i64::MAX),
        })
    }

    pub async fn remove(&self, path: &str, bucket: Option<&str>) -> Result<String, AmplifyError> {
        let mut call = self.prepare(path, bucket, &[Permission::Delete]).await?;
        let request = self.signer(&mut call).await?.0.delete_object(&call.key);
        wire::ensure_ok(self.fetch(request).await?, &call.key)?;
        Ok(call.key)
    }

    pub async fn list(&self, path: &str, options: ListOptions) -> Result<ListOutput, AmplifyError> {
        let mut call = self
            .prepare(path, options.bucket.as_deref(), &[Permission::List])
            .await?;
        let delimiter = options.exclude_subpaths.then_some("/");
        let mut output = ListOutput::default();
        let mut token = if options.list_all {
            None
        } else {
            options.next_token.clone()
        };
        let page_size = if options.list_all {
            None
        } else {
            options.page_size
        };
        loop {
            let request = self.signer(&mut call).await?.0.list_objects(
                &call.key,
                delimiter,
                page_size,
                token.as_deref(),
            );
            let response = wire::ensure_ok(self.fetch(request).await?, &call.key)?;
            let page = wire::parse_list_page(&response.text())?;
            output.items.extend(page.items);
            output.excluded_subpaths.extend(page.excluded_subpaths);
            token = page.next_token;
            if !options.list_all || token.is_none() {
                break;
            }
        }
        output.next_token = token;
        Ok(output)
    }

    /// The prefixes the current session may reach in a bucket, from its Gen 2 rules.
    pub async fn list_locations(
        &self,
        bucket: Option<&str>,
    ) -> Result<Vec<Location>, AmplifyError> {
        let bucket = config::bucket(&self.outputs, bucket)?;
        let session = self.session().await?;
        Ok(paths::locations(&bucket, &session))
    }

    async fn session(&self) -> Result<StorageSession, AmplifyError> {
        let provider = self.session.as_ref().ok_or_else(|| {
            AmplifyError::new(
                NO_CREDENTIALS,
                "storage has no session provider; call with_session",
            )
        })?;
        provider().await
    }

    async fn prepare(
        &self,
        path: &str,
        bucket: Option<&str>,
        actions: &'static [Permission],
    ) -> Result<Call, AmplifyError> {
        let bucket = config::bucket(&self.outputs, bucket)?;
        let session = self.session().await?;
        wire::ensure_fresh(&session.credentials, (self.clock)())?;
        let key = paths::resolve_path(path, session.identity_id.as_deref())?;
        check_any(&bucket, &session, &key, actions)?;
        Ok(Call {
            bucket,
            session,
            key,
            actions,
        })
    }

    /// A signer for the next request at the current instant; each presigned URL lives only
    /// REQUEST_EXPIRES, so one instant per operation would expire mid-upload or mid-list.
    async fn signer(&self, call: &mut Call) -> Result<(S3Signer, i64), AmplifyError> {
        let mut now = (self.clock)();
        if wire::ensure_fresh(&call.session.credentials, now).is_err() {
            let session = self.session().await?;
            now = (self.clock)();
            wire::ensure_fresh(&session.credentials, now)?;
            check_any(&call.bucket, &session, &call.key, call.actions)?;
            call.session = session;
        }
        let signer = S3Signer::new(&call.bucket, &call.session.credentials, now)?;
        Ok((signer, now))
    }

    async fn fetch(&self, request: S3Request) -> Result<HttpResponse, AmplifyError> {
        let timeout_ms = deadline_ms(self.request_timeout_ms, request.body.len());
        self.fetch_within(request, timeout_ms).await
    }

    async fn fetch_within(
        &self,
        request: S3Request,
        timeout_ms: u64,
    ) -> Result<HttpResponse, AmplifyError> {
        // A runtime error can quote the presigned URL, whose query carries the session token.
        with_timeout((self.send)(request.into_http()), timeout_ms)
            .await
            .map_err(|mut error| {
                error.message = redact_urls(&error.message);
                error
            })
    }
}

fn check_any(
    bucket: &BucketConfig,
    session: &StorageSession,
    key: &str,
    actions: &[Permission],
) -> Result<(), AmplifyError> {
    let mut denied = None;
    for &action in actions {
        match paths::check_access(bucket, session, key, action) {
            Ok(()) => return Ok(()),
            Err(error) => denied = denied.or(Some(error)),
        }
    }
    Err(denied.expect("every call names at least one action"))
}

/// Two keys that differ only by case sign one header twice, which S3 refuses.
fn check_metadata_names(metadata: &BTreeMap<String, String>) -> Result<(), AmplifyError> {
    let mut names: Vec<String> = metadata
        .keys()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    names.sort();
    if names.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(AmplifyError::new(
            INVALID_ARGUMENT,
            "two metadata keys differ only by case",
        ));
    }
    Ok(())
}

/// A body gets 16 bytes a millisecond on top of the request timeout, so a large part is not cut short.
/// Capped at i32::MAX, the longest delay a JavaScript timer honours; the TSX package caps the same way.
fn deadline_ms(request_timeout_ms: u64, body_len: usize) -> u64 {
    request_timeout_ms
        .saturating_add(body_len as u64 / 16)
        .min(i32::MAX as u64)
}

fn canceled(key: &str) -> AmplifyError {
    AmplifyError::new(CANCELED, format!("the upload of {key} was canceled"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadlines_give_a_body_sixteen_bytes_a_millisecond() {
        assert_eq!(deadline_ms(30_000, 0), 30_000);
        assert_eq!(deadline_ms(30_000, 5 * 1024 * 1024), 30_000 + 327_680);
        assert_eq!(deadline_ms(u64::MAX, 0), 2_147_483_647);
    }
}
