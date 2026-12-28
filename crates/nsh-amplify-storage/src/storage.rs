use std::{cell::RefCell, collections::BTreeMap, future::Future, pin::Pin, rc::Rc, time::Duration};

use nsh_amplify_core::{
    config::{AmplifyOutputs, StorageOutputs},
    error::AmplifyError,
    retry::{Retry, RetryPolicy, send_with_retry},
    session::{ProviderSession, SessionProvider},
    transport::with_timeout,
};
use nsh_core::{element::HttpResponse, platform::HttpRequest};

pub use crate::control::CancelToken;

use crate::{
    config::{self, BucketConfig, Permission},
    control::until_stopped,
    paths::{self, Location, StorageSession},
    wire::{
        self, DEFAULT_URL_EXPIRES, ListItem, NO_CREDENTIALS, ObjectProperties, S3Request, S3Signer,
        UNKNOWN, redact_url, redact_urls,
    },
};

pub type SessionFuture = Pin<Box<dyn Future<Output = Result<StorageSession, AmplifyError>>>>;
pub type SendFuture = Pin<Box<dyn Future<Output = Result<HttpResponse, AmplifyError>>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    pub transferred_bytes: u64,
    pub total_bytes: u64,
}

pub type UploadIdCallback = Rc<dyn Fn(&str)>;

#[derive(Clone, Default)]
pub struct UploadOptions {
    pub bucket: Option<String>,
    pub content_type: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub on_progress: Option<Rc<dyn Fn(TransferProgress)>>,
    pub cancel: Option<CancelToken>,
    pub resume_upload_id: Option<String>,
    pub on_upload_id: Option<UploadIdCallback>,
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
    pub cancel: Option<CancelToken>,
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

type SessionSource = Rc<dyn Fn(bool) -> SessionFuture>;

/// Amplify Gen 2 Storage over S3 presigned requests and NSH `fetch`.
#[derive(Clone)]
pub struct AmplifyStorage {
    outputs: Rc<StorageOutputs>,
    session: Option<SessionSource>,
    send: Rc<dyn Fn(HttpRequest) -> SendFuture>,
    clock: Rc<dyn Fn() -> i64>,
    pub(crate) request_timeout_ms: u64,
    retry: RetryPolicy,
}

pub(crate) struct Call {
    pub(crate) bucket: BucketConfig,
    session: RefCell<StorageSession>,
    pub(crate) key: String,
    /// The request is allowed when the session holds any one of these.
    actions: &'static [Permission],
}

#[derive(Clone, Copy)]
pub(crate) struct Plan {
    retry: Retry,
    timeout_ms: Option<u64>,
    errors_in_body: bool,
}

impl Plan {
    pub(crate) const REPEATABLE: Plan = Plan {
        retry: Retry::Idempotent,
        timeout_ms: None,
        errors_in_body: false,
    };
    pub(crate) const CREATE: Plan = Plan {
        retry: Retry::Throttled,
        timeout_ms: None,
        errors_in_body: false,
    };
    pub(crate) const LARGE: Plan = Plan::within(LONG_TIMEOUT_MS);
    pub(crate) const FINISH: Plan = Plan {
        retry: Retry::Idempotent,
        timeout_ms: Some(LONG_TIMEOUT_MS),
        errors_in_body: true,
    };

    pub(crate) const fn within(timeout_ms: u64) -> Plan {
        Plan {
            retry: Retry::Idempotent,
            timeout_ms: Some(timeout_ms),
            errors_in_body: false,
        }
    }
}

impl AmplifyStorage {
    pub fn new(outputs: StorageOutputs) -> AmplifyStorage {
        AmplifyStorage {
            outputs: Rc::new(outputs),
            session: None,
            send: Rc::new(|request| Box::pin(nsh_amplify_core::transport::send(request))),
            clock: Rc::new(nsh_amplify_core::transport::now_unix_ms),
            request_timeout_ms: REQUEST_TIMEOUT_MS,
            retry: RetryPolicy::default(),
        }
    }

    /// Supplies fresh Identity Pool credentials and identity for every operation.
    pub fn with_session(mut self, session: impl Fn() -> SessionFuture + 'static) -> AmplifyStorage {
        self.session = Some(Rc::new(move |_| session()));
        self
    }

    pub fn with_auth(mut self, provider: Rc<dyn SessionProvider>) -> AmplifyStorage {
        self.session = Some(Rc::new(move |force_refresh| -> SessionFuture {
            let provider = Rc::clone(&provider);
            Box::pin(
                async move { storage_session(provider.provider_session(force_refresh).await?) },
            )
        }));
        self
    }

    pub fn with_retry(mut self, retry: RetryPolicy) -> AmplifyStorage {
        self.retry = retry;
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

    /// Amplify documents `getProperties` under `list`, but S3 itself needs `s3:GetObject` for HEAD.
    pub async fn get_properties(
        &self,
        path: &str,
        bucket: Option<&str>,
    ) -> Result<ObjectProperties, AmplifyError> {
        let call = self
            .prepare(path, bucket, &[Permission::List, Permission::Get])
            .await?;
        self.head(&call).await
    }

    pub(crate) async fn head(&self, call: &Call) -> Result<ObjectProperties, AmplifyError> {
        let response = self
            .request_ok(call, Plan::REPEATABLE, |signer| {
                signer.head_object(&call.key)
            })
            .await?;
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
        let call = self
            .prepare(path, options.bucket.as_deref(), &[Permission::Get])
            .await?;
        let (signer, now) = self.signer(&call).await?;
        let expires_in =
            wire::url_expiry(options.expires_in, &call.session.borrow().credentials, now)?;
        if options.validate_object_existence {
            self.head(&call).await?;
        }
        Ok(UrlResult {
            url: signer.presign_get(&call.key, expires_in),
            expires_at_unix_ms: now + i64::try_from(expires_in.as_millis()).unwrap_or(i64::MAX),
        })
    }

    pub async fn remove(&self, path: &str, bucket: Option<&str>) -> Result<String, AmplifyError> {
        let call = self.prepare(path, bucket, &[Permission::Delete]).await?;
        self.request_ok(&call, Plan::REPEATABLE, |signer| {
            signer.delete_object(&call.key)
        })
        .await?;
        Ok(call.key)
    }

    pub async fn list(&self, path: &str, options: ListOptions) -> Result<ListOutput, AmplifyError> {
        let cancel = options.cancel.as_ref();
        let call = until_stopped(
            cancel,
            path,
            self.prepare(path, options.bucket.as_deref(), &[Permission::List]),
        )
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
            let response = until_stopped(
                cancel,
                &call.key,
                self.request_ok(&call, Plan::REPEATABLE, |signer| {
                    signer.list_objects(&call.key, delimiter, page_size, token.as_deref())
                }),
            )
            .await?;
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
        let session = self.session(false).await?;
        Ok(paths::locations(&bucket, &session))
    }

    async fn session(&self, force_refresh: bool) -> Result<StorageSession, AmplifyError> {
        let provider = self.session.as_ref().ok_or_else(|| {
            AmplifyError::new(
                NO_CREDENTIALS,
                "storage has no session provider; call with_session or with_auth",
            )
        })?;
        let timeout_ms = self
            .request_timeout_ms
            .saturating_mul(4)
            .min(i32::MAX as u64);
        with_timeout(provider(force_refresh), timeout_ms).await
    }

    pub(crate) async fn prepare(
        &self,
        path: &str,
        bucket: Option<&str>,
        actions: &'static [Permission],
    ) -> Result<Call, AmplifyError> {
        let bucket = config::bucket(&self.outputs, bucket)?;
        let mut session = self.session(false).await?;
        if wire::ensure_fresh(&session.credentials, (self.clock)()).is_err() {
            session = self.session(true).await?;
        }
        wire::ensure_fresh(&session.credentials, (self.clock)())?;
        let key = paths::resolve_path(path, session.identity_id.as_deref())?;
        check_any(&bucket, &session, &key, actions)?;
        Ok(Call {
            bucket,
            session: RefCell::new(session),
            key,
            actions,
        })
    }

    /// A signer for the next request at the current instant; each presigned URL lives only
    /// REQUEST_EXPIRES, so one instant per operation would expire mid-upload or mid-list.
    async fn signer(&self, call: &Call) -> Result<(S3Signer, i64), AmplifyError> {
        let mut now = (self.clock)();
        let expired = wire::ensure_fresh(&call.session.borrow().credentials, now).is_err();
        if expired {
            let session = self.session(true).await?;
            now = (self.clock)();
            wire::ensure_fresh(&session.credentials, now)?;
            check_any(&call.bucket, &session, &call.key, call.actions)?;
            call.session.replace(session);
        }
        let signer = S3Signer::new(&call.bucket, &call.session.borrow().credentials, now)?;
        Ok((signer, now))
    }

    pub(crate) async fn request(
        &self,
        call: &Call,
        plan: Plan,
        build: impl Fn(&S3Signer) -> S3Request,
    ) -> Result<HttpResponse, AmplifyError> {
        let build = &build;
        send_with_retry(&self.retry, plan.retry, move || async move {
            let (signer, _) = self.signer(call).await?;
            let request = build(&signer);
            let timeout_ms = plan
                .timeout_ms
                .unwrap_or_else(|| deadline_ms(self.request_timeout_ms, request.body.len()));
            let mut response = self.transmit(request, timeout_ms).await?;
            if plan.errors_in_body && response.ok() {
                let body = response.text();
                if body.contains("<Error>") {
                    response.head.status = if body.contains("SlowDown") { 503 } else { 500 };
                }
            }
            Ok::<_, AmplifyError>(response)
        })
        .await
    }

    pub(crate) async fn request_ok(
        &self,
        call: &Call,
        plan: Plan,
        build: impl Fn(&S3Signer) -> S3Request,
    ) -> Result<HttpResponse, AmplifyError> {
        wire::ensure_ok(self.request(call, plan, build).await?, &call.key)
    }

    async fn transmit(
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

fn storage_session(session: ProviderSession) -> Result<StorageSession, AmplifyError> {
    match session.credentials {
        Some(credentials) => Ok(StorageSession {
            credentials,
            identity_id: session.identity_id,
            authenticated: session.id_token.is_some(),
            groups: session.groups,
        }),
        None => Err(session.credentials_error.unwrap_or_else(|| {
            AmplifyError::new(NO_CREDENTIALS, "the session has no AWS credentials")
        })),
    }
}

pub(crate) fn report(
    on_progress: Option<&Rc<dyn Fn(TransferProgress)>>,
    transferred_bytes: u64,
    total_bytes: u64,
) {
    if let Some(on_progress) = on_progress {
        on_progress(TransferProgress {
            transferred_bytes,
            total_bytes,
        });
    }
}

pub(crate) fn object_size(properties: &ObjectProperties) -> Result<u64, AmplifyError> {
    properties.size.ok_or_else(|| {
        AmplifyError::new(UNKNOWN, format!("S3 told no size for {}", properties.path))
    })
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

/// A body gets 16 bytes a millisecond on top of the request timeout, so a large part is not cut short.
/// Capped at i32::MAX, the longest delay a JavaScript timer honours; the TSX package caps the same way.
pub(crate) fn deadline_ms(request_timeout_ms: u64, body_len: usize) -> u64 {
    request_timeout_ms
        .saturating_add(body_len as u64 / 16)
        .min(i32::MAX as u64)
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
