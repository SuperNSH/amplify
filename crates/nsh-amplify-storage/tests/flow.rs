use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    time::Duration,
};

use nsh_amplify_core::{
    LocalFuture, ProviderSession, RetryPolicy, SessionProvider, error::AmplifyError,
    sigv4::AwsCredentials,
};
use nsh_amplify_storage::{
    AmplifyStorage, CANCELED, CREDENTIALS_EXPIRED, CancelToken, CopyOptions, DownloadOptions,
    FILE_ERROR, GetUrlOptions, ListOptions, MIN_PART_SIZE, NO_CREDENTIALS, NOT_FOUND, PAUSED,
    REQUEST_EXPIRES, S3Signer, SendFuture, StorageSession, TransferProgress, UNAUTHORIZED, UNKNOWN,
    URL_EXPIRED, UploadOptions,
};
use nsh_core::{
    element::HttpResponse,
    platform::{HttpBody, HttpHead, HttpRequest},
};

const NOW: i64 = 1_700_000_000_000;
const ME: &str = "us-east-1:11111111-1111-4111-8111-111111111111";

#[derive(Debug, Clone)]
struct Sent {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Default)]
struct Stub {
    sent: RefCell<Vec<Sent>>,
    answers: RefCell<VecDeque<Result<HttpResponse, AmplifyError>>>,
}

fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Result<HttpResponse, AmplifyError> {
    Ok(HttpResponse {
        head: HttpHead {
            status,
            status_text: String::new(),
            url: String::new(),
            redirected: false,
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        },
        body: body.as_bytes().to_vec(),
    })
}

fn session(expiration_unix_ms: Option<i64>) -> StorageSession {
    StorageSession {
        credentials: AwsCredentials {
            access_key_id: "AKIDEXAMPLE".to_owned(),
            secret_access_key: "synthetic-secret".to_owned(),
            session_token: Some("synthetic-token".to_owned()),
            expiration_unix_ms,
        },
        identity_id: Some(ME.to_owned()),
        authenticated: true,
        groups: Vec::new(),
    }
}

const FIXTURE: &str = include_str!("../../../fixtures/amplify_outputs.json");

fn storage_with(session: Option<StorageSession>) -> (AmplifyStorage, Rc<Stub>) {
    let (storage, stub) = stubbed(FIXTURE, || NOW);
    match session {
        Some(session) => (
            storage.with_session(move || {
                let session = session.clone();
                Box::pin(async move { Ok(session) })
            }),
            stub,
        ),
        None => (storage, stub),
    }
}

fn stubbed(outputs: &str, clock: impl Fn() -> i64 + 'static) -> (AmplifyStorage, Rc<Stub>) {
    let outputs = nsh_amplify_core::from_config(outputs).unwrap();
    let stub = Rc::new(Stub::default());
    let transport = Rc::clone(&stub);
    let storage = AmplifyStorage::from_outputs(&outputs)
        .unwrap()
        .with_retry(RetryPolicy::NONE)
        .with_clock(clock)
        .with_transport(move |request: HttpRequest| {
            transport.sent.borrow_mut().push(Sent {
                method: request.method.clone(),
                url: request.url.clone(),
                headers: request.headers.clone(),
                body: match &request.body {
                    HttpBody::Bytes(bytes) => bytes.clone(),
                    _ => Vec::new(),
                },
            });
            let next = transport
                .answers
                .borrow_mut()
                .pop_front()
                .expect("a canned answer for every request");
            Box::pin(async move { next })
        });
    (storage, stub)
}

fn storage() -> (AmplifyStorage, Rc<Stub>) {
    storage_with(Some(session(Some(NOW + 3_600_000))))
}

fn queue(stub: &Stub, answers: Vec<Result<HttpResponse, AmplifyError>>) {
    stub.answers.borrow_mut().extend(answers);
}

fn private(name: &str) -> String {
    format!("private/{ME}/{name}")
}

const CREATED: &str = "<InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>b</Bucket><Key>k</Key><UploadId>up-1</UploadId></InitiateMultipartUploadResult>";
const COMPLETED: &str = "<CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Key>k</Key><ETag>\"final\"</ETag></CompleteMultipartUploadResult>";

fn progress_log() -> (Rc<RefCell<Vec<TransferProgress>>>, UploadOptions) {
    let log = Rc::new(RefCell::new(Vec::new()));
    let sink = Rc::clone(&log);
    let options = UploadOptions {
        on_progress: Some(Rc::new(move |progress| sink.borrow_mut().push(progress))),
        ..UploadOptions::default()
    };
    (log, options)
}

#[tokio::test(flavor = "current_thread")]
async fn small_uploads_are_one_put_with_entity_substitution() {
    let (storage, stub) = storage();
    queue(&stub, vec![answer(200, &[("ETag", "\"e1\"")], "")]);
    let (log, mut options) = progress_log();
    options.content_type = Some("text/plain".to_owned());
    let result = storage
        .upload_data("private/{entity_id}/a.txt", b"hello".to_vec(), options)
        .await
        .unwrap();
    assert_eq!(result.path, private("a.txt"));
    assert_eq!(result.etag.as_deref(), Some("\"e1\""));
    assert_eq!(result.size, 5);
    let sent = stub.sent.borrow();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, "PUT");
    assert!(sent[0].url.starts_with(
        "https://amplify-demo-media-bucket-0001.s3.us-east-1.amazonaws.com/private/us-east-1%3A11111111-1111-4111-8111-111111111111/a.txt?"
    ));
    assert!(sent[0].url.contains("X-Amz-Date=20231114T221320Z"));
    assert!(sent[0].url.contains("X-Amz-Security-Token=synthetic-token"));
    assert_eq!(sent[0].body, b"hello");
    assert_eq!(
        sent[0].headers,
        vec![("Content-Type".to_owned(), "text/plain".to_owned())]
    );
    assert_eq!(
        *log.borrow(),
        vec![TransferProgress {
            transferred_bytes: 5,
            total_bytes: 5
        }]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn large_uploads_go_multipart_and_complete_with_every_etag() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![
            answer(200, &[], CREATED),
            answer(200, &[("etag", "\"p1\"")], ""),
            answer(200, &[("etag", "\"p2\"")], ""),
            answer(200, &[("etag", "\"p3\"")], ""),
            answer(200, &[], COMPLETED),
        ],
    );
    let total = MIN_PART_SIZE * 2 + 10;
    let (log, options) = progress_log();
    let result = storage
        .upload_data("public/big.bin", vec![7; total], options)
        .await
        .unwrap();
    assert_eq!(result.etag.as_deref(), Some("\"final\""));
    let sent = stub.sent.borrow();
    let methods: Vec<&str> = sent.iter().map(|s| s.method.as_str()).collect();
    assert_eq!(methods, ["POST", "PUT", "PUT", "PUT", "POST"]);
    assert!(sent[0].url.contains("uploads"));
    assert_eq!(sent[1].body.len(), MIN_PART_SIZE);
    assert_eq!(sent[3].body.len(), 10);
    let complete = String::from_utf8(sent[4].body.clone()).unwrap();
    for etag in ["p1", "p2", "p3"] {
        assert!(complete.contains(etag), "{complete}");
    }
    let progress: Vec<u64> = log.borrow().iter().map(|p| p.transferred_bytes).collect();
    assert_eq!(
        progress,
        vec![MIN_PART_SIZE as u64, MIN_PART_SIZE as u64 * 2, total as u64]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_part_aborts_the_upload_and_reports_the_s3_code() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![
            answer(200, &[], CREATED),
            answer(500, &[], "<Error><Code>InternalError</Code></Error>"),
            answer(204, &[], ""),
        ],
    );
    let error = storage
        .upload_data(
            "public/big.bin",
            vec![0; MIN_PART_SIZE + 1],
            UploadOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, UNKNOWN);
    assert_eq!(error.native_code.as_deref(), Some("InternalError"));
    let sent = stub.sent.borrow();
    assert_eq!(sent.last().unwrap().method, "DELETE");
    assert!(sent.last().unwrap().url.contains("uploadId=up-1"));
}

#[tokio::test(flavor = "current_thread")]
async fn a_part_without_an_etag_fails_and_aborts() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![
            answer(200, &[], CREATED),
            answer(200, &[], ""),
            answer(204, &[], ""),
        ],
    );
    let error = storage
        .upload_data(
            "public/big.bin",
            vec![0; MIN_PART_SIZE + 1],
            UploadOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, UNKNOWN);
    assert_eq!(stub.sent.borrow().last().unwrap().method, "DELETE");
}

#[tokio::test(flavor = "current_thread")]
async fn cancel_stops_at_the_next_part_and_aborts() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![
            answer(200, &[], CREATED),
            answer(200, &[("etag", "\"p1\"")], ""),
            answer(204, &[], ""),
        ],
    );
    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    let options = UploadOptions {
        cancel: Some(cancel),
        on_progress: Some(Rc::new(move |_| trigger.cancel())),
        ..UploadOptions::default()
    };
    let error = storage
        .upload_data("public/big.bin", vec![0; MIN_PART_SIZE * 2], options)
        .await
        .unwrap_err();
    assert_eq!(error.code, CANCELED);
    let methods: Vec<String> = stub
        .sent
        .borrow()
        .iter()
        .map(|s| s.method.clone())
        .collect();
    assert_eq!(methods, ["POST", "PUT", "DELETE"]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_token_cancelled_up_front_sends_nothing() {
    let (storage, stub) = storage();
    let cancel = CancelToken::new();
    cancel.cancel();
    let options = UploadOptions {
        cancel: Some(cancel),
        ..UploadOptions::default()
    };
    let error = storage
        .upload_data("public/a", vec![1], options)
        .await
        .unwrap_err();
    assert_eq!(error.code, CANCELED);
    assert!(stub.sent.borrow().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn downloads_return_the_body_and_properties() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![answer(
            200,
            &[
                ("Content-Type", "text/plain"),
                ("Content-Length", "5"),
                ("x-amz-meta-owner", "unit"),
            ],
            "hello",
        )],
    );
    let result = storage.download_data("public/a.txt", None).await.unwrap();
    assert_eq!(result.body, b"hello");
    assert_eq!(
        result.properties.content_type.as_deref(),
        Some("text/plain")
    );
    assert_eq!(result.properties.metadata["owner"], "unit");
    assert_eq!(stub.sent.borrow()[0].method, "GET");
}

#[tokio::test(flavor = "current_thread")]
async fn a_missing_object_is_not_found() {
    let (storage, stub) = storage();
    queue(&stub, vec![answer(404, &[], "")]);
    let error = storage
        .get_properties("public/none", None)
        .await
        .unwrap_err();
    assert_eq!(error.code, NOT_FOUND);
    assert_eq!(stub.sent.borrow()[0].method, "HEAD");
}

#[tokio::test(flavor = "current_thread")]
async fn get_url_is_clamped_to_the_credentials_and_can_check_existence() {
    let (storage, stub) = storage_with(Some(session(Some(NOW + 120_000))));
    let result = storage
        .get_url("public/a.txt", GetUrlOptions::default())
        .await
        .unwrap();
    assert!(result.url.contains("X-Amz-Expires=120"));
    assert_eq!(result.expires_at_unix_ms, NOW + 120_000);
    assert!(stub.sent.borrow().is_empty());

    queue(&stub, vec![answer(404, &[], "")]);
    let options = GetUrlOptions {
        validate_object_existence: true,
        expires_in: Duration::from_secs(60),
        ..GetUrlOptions::default()
    };
    let error = storage.get_url("public/none", options).await.unwrap_err();
    assert_eq!(error.code, NOT_FOUND);
}

#[tokio::test(flavor = "current_thread")]
async fn get_url_targets_a_named_bucket() {
    let (storage, _stub) = storage();
    let options = GetUrlOptions {
        bucket: Some("archive".to_owned()),
        ..GetUrlOptions::default()
    };
    let result = storage.get_url("logs/a.txt", options).await.unwrap();
    assert!(result.url.starts_with(
        "https://amplify-demo-archive-bucket-0002.s3.eu-west-1.amazonaws.com/logs/a.txt?"
    ));
    assert!(result.url.contains("%2Feu-west-1%2Fs3%2Faws4_request"));
}

#[tokio::test(flavor = "current_thread")]
async fn remove_deletes_and_returns_the_key() {
    let (storage, stub) = storage();
    queue(&stub, vec![answer(204, &[], "")]);
    let key = storage
        .remove("private/{entity_id}/a.txt", None)
        .await
        .unwrap();
    assert_eq!(key, private("a.txt"));
    assert_eq!(stub.sent.borrow()[0].method, "DELETE");
}

fn page(keys: &[&str], prefixes: &[&str], token: Option<&str>) -> String {
    let contents: String = keys
        .iter()
        .map(|key| format!("<Contents><Key>{key}</Key><Size>1</Size></Contents>"))
        .collect();
    let prefixes: String = prefixes
        .iter()
        .map(|prefix| format!("<CommonPrefixes><Prefix>{prefix}</Prefix></CommonPrefixes>"))
        .collect();
    let token = token
        .map(|token| format!("<IsTruncated>true</IsTruncated><NextContinuationToken>{token}</NextContinuationToken>"))
        .unwrap_or_default();
    format!(
        "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{contents}{prefixes}{token}</ListBucketResult>"
    )
}

#[tokio::test(flavor = "current_thread")]
async fn list_all_follows_every_token() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![
            answer(200, &[], &page(&["public/a"], &["public/sub/"], Some("t2"))),
            answer(200, &[], &page(&["public/b"], &[], None)),
        ],
    );
    let options = ListOptions {
        list_all: true,
        exclude_subpaths: true,
        page_size: Some(1),
        ..ListOptions::default()
    };
    let output = storage.list("public/", options).await.unwrap();
    let paths: Vec<&str> = output.items.iter().map(|item| item.path.as_str()).collect();
    assert_eq!(paths, ["public/a", "public/b"]);
    assert_eq!(output.excluded_subpaths, ["public/sub/"]);
    assert_eq!(output.next_token, None);
    let sent = stub.sent.borrow();
    assert!(sent[0].url.contains("delimiter=%2F"));
    assert!(!sent[0].url.contains("max-keys"));
    assert!(sent[1].url.contains("continuation-token=t2"));
}

#[tokio::test(flavor = "current_thread")]
async fn a_single_page_returns_its_token() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![answer(200, &[], &page(&["public/a"], &[], Some("t2")))],
    );
    let options = ListOptions {
        page_size: Some(1),
        next_token: Some("t1".to_owned()),
        ..ListOptions::default()
    };
    let output = storage.list("public/", options).await.unwrap();
    assert_eq!(output.next_token.as_deref(), Some("t2"));
    let sent = stub.sent.borrow();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].url.contains("max-keys=1"));
    assert!(sent[0].url.contains("continuation-token=t1"));
}

#[tokio::test(flavor = "current_thread")]
async fn denied_paths_fail_before_any_request() {
    let (storage, stub) = storage();
    let error = storage
        .upload_data("admin/users.csv", vec![1], UploadOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.code, UNAUTHORIZED);
    assert!(stub.sent.borrow().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn without_a_session_provider_nothing_is_sent() {
    let (storage, stub) = storage_with(None);
    let error = storage.download_data("public/a", None).await.unwrap_err();
    assert_eq!(error.code, NO_CREDENTIALS);
    assert!(stub.sent.borrow().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn expired_credentials_are_refused_before_signing() {
    let (storage, stub) = storage_with(Some(session(Some(NOW))));
    let error = storage.remove("public/a", None).await.unwrap_err();
    assert_eq!(error.code, CREDENTIALS_EXPIRED);
    assert!(stub.sent.borrow().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn transport_failures_pass_through_unchanged() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![Err(AmplifyError::new("core/network", "offline"))],
    );
    let error = storage.remove("public/a", None).await.unwrap_err();
    assert_eq!(error.code, "core/network");
}

#[tokio::test(flavor = "current_thread")]
async fn locations_reflect_the_session() {
    let (storage, _stub) = storage();
    let locations = storage.list_locations(None).await.unwrap();
    let prefixes: Vec<&str> = locations.iter().map(|l| l.prefix.as_str()).collect();
    assert!(prefixes.contains(&format!("private/{ME}/").as_str()));
    assert!(prefixes.contains(&"public/"));
}

fn query_param(url: &str, name: &str) -> String {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

/// A clock that moves past REQUEST_EXPIRES on every read.
fn slow_clock() -> impl Fn() -> i64 + 'static {
    let ticks = Cell::new(0_i64);
    let step = i64::try_from(REQUEST_EXPIRES.as_millis()).unwrap() + 60_000;
    move || {
        ticks.set(ticks.get() + 1);
        NOW + ticks.get() * step
    }
}

#[tokio::test(flavor = "current_thread")]
async fn every_multipart_request_is_signed_when_it_is_sent() {
    let (storage, stub) = stubbed(FIXTURE, slow_clock());
    let storage = storage.with_session(|| Box::pin(async { Ok(session(None)) }));
    queue(
        &stub,
        vec![
            answer(200, &[], CREATED),
            answer(200, &[("etag", "\"p1\"")], ""),
            answer(500, &[], "<Error><Code>InternalError</Code></Error>"),
            answer(204, &[], ""),
        ],
    );
    storage
        .upload_data(
            "public/big.bin",
            vec![0; MIN_PART_SIZE * 2],
            UploadOptions::default(),
        )
        .await
        .unwrap_err();
    let sent = stub.sent.borrow();
    let methods: Vec<&str> = sent.iter().map(|s| s.method.as_str()).collect();
    assert_eq!(methods, ["POST", "PUT", "PUT", "DELETE"]);
    let dates: Vec<String> = sent
        .iter()
        .map(|s| query_param(&s.url, "X-Amz-Date"))
        .collect();
    for pair in dates.windows(2) {
        assert!(pair[0] < pair[1], "{dates:?}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn every_list_page_is_signed_when_it_is_sent() {
    let (storage, stub) = stubbed(FIXTURE, slow_clock());
    let storage = storage.with_session(|| Box::pin(async { Ok(session(None)) }));
    queue(
        &stub,
        vec![
            answer(200, &[], &page(&["public/a"], &[], Some("t2"))),
            answer(200, &[], &page(&["public/b"], &[], None)),
        ],
    );
    let options = ListOptions {
        list_all: true,
        ..ListOptions::default()
    };
    storage.list("public/", options).await.unwrap();
    let sent = stub.sent.borrow();
    assert_ne!(
        query_param(&sent[0].url, "X-Amz-Date"),
        query_param(&sent[1].url, "X-Amz-Date")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn credentials_that_expire_mid_upload_are_fetched_again() {
    let clock = Rc::new(Cell::new(NOW));
    let read = Rc::clone(&clock);
    let (storage, stub) = stubbed(FIXTURE, move || read.get());
    let asked = Rc::new(Cell::new(0_u32));
    let count = Rc::clone(&asked);
    let storage = storage.with_session(move || {
        count.set(count.get() + 1);
        let mut fresh = session(Some(NOW + 600_000 * i64::from(count.get())));
        fresh.credentials.access_key_id = format!("AKIDSESSION{}", count.get());
        Box::pin(async move { Ok(fresh) })
    });
    queue(
        &stub,
        vec![
            answer(200, &[], CREATED),
            answer(200, &[("etag", "\"p1\"")], ""),
            answer(200, &[("etag", "\"p2\"")], ""),
            answer(200, &[], COMPLETED),
        ],
    );
    let advance = Rc::clone(&clock);
    let options = UploadOptions {
        // The first credentials expire after part 1 is sent.
        on_progress: Some(Rc::new(move |_| advance.set(NOW + 700_000))),
        ..UploadOptions::default()
    };
    storage
        .upload_data("public/big.bin", vec![0; MIN_PART_SIZE * 2], options)
        .await
        .unwrap();
    assert_eq!(asked.get(), 2);
    let credentials: Vec<String> = stub
        .sent
        .borrow()
        .iter()
        .map(|s| query_param(&s.url, "X-Amz-Credential"))
        .collect();
    assert!(credentials[1].starts_with("AKIDSESSION1/"));
    assert!(credentials[2].starts_with("AKIDSESSION2/"));
    assert!(credentials[3].starts_with("AKIDSESSION2/"));
}

#[tokio::test(flavor = "current_thread")]
async fn an_expired_presigned_request_is_its_own_code() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![answer(
            403,
            &[],
            "<Error><Code>RequestExpired</Code></Error>",
        )],
    );
    let error = storage.remove("public/a", None).await.unwrap_err();
    assert_eq!(error.code, URL_EXPIRED);
    assert_eq!(error.native_code.as_deref(), Some("RequestExpired"));
}

const RULES: &str = r#"{"version": "1.4", "storage": {"aws_region": "us-east-1",
  "bucket_name": "b-0001", "buckets": [{"name": "b", "bucket_name": "b-0001",
  "aws_region": "us-east-1", "paths": {
    "listed/*": {"authenticated": ["list"]},
    "fetched/*": {"authenticated": ["get"]},
    "dropbox/*": {"authenticated": ["write"]}}}]}}"#;

#[tokio::test(flavor = "current_thread")]
async fn get_properties_follows_list_as_amplify_documents_and_still_takes_get() {
    let (storage, stub) = stubbed(RULES, || NOW);
    let storage = storage.with_session(|| Box::pin(async { Ok(session(None)) }));
    queue(
        &stub,
        vec![
            answer(200, &[("Content-Length", "3")], ""),
            answer(200, &[("Content-Length", "4")], ""),
        ],
    );
    let listed = storage.get_properties("listed/a", None).await.unwrap();
    assert_eq!(listed.size, Some(3));
    let fetched = storage.get_properties("fetched/a", None).await.unwrap();
    assert_eq!(fetched.size, Some(4));
    let error = storage.get_properties("dropbox/a", None).await.unwrap_err();
    assert_eq!(error.code, UNAUTHORIZED);
    assert_eq!(stub.sent.borrow().len(), 2);
    // list alone still does not reach the object's bytes.
    let error = storage.download_data("listed/a", None).await.unwrap_err();
    assert_eq!(error.code, UNAUTHORIZED);
}

#[tokio::test(flavor = "current_thread")]
async fn transport_errors_never_carry_the_presigned_query() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![Err(AmplifyError::new(
            "core/access-denied",
            "fetch DELETE https://amplify-demo-media-bucket-0001.s3.us-east-1.amazonaws.com/public/a?X-Amz-Security-Token=synthetic-token&X-Amz-Signature=abc is not granted",
        ))],
    );
    let error = storage.remove("public/a", None).await.unwrap_err();
    assert_eq!(error.code, "core/access-denied");
    assert!(
        !error.message.contains("synthetic-token"),
        "{}",
        error.message
    );
    assert!(
        !error.message.contains("X-Amz-Signature"),
        "{}",
        error.message
    );
    assert!(
        error
            .message
            .contains("/public/a?<redacted> is not granted")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn results_debug_without_the_url_query_or_the_file() {
    let (storage, stub) = storage();
    let url = storage
        .get_url("public/a.txt", GetUrlOptions::default())
        .await
        .unwrap();
    let printed = format!("{url:?}");
    assert!(!printed.contains("synthetic-token") && !printed.contains("X-Amz-Signature"));
    assert!(printed.contains("public/a.txt?<redacted>"));

    queue(&stub, vec![answer(200, &[], "private file bytes")]);
    let download = storage.download_data("public/a.txt", None).await.unwrap();
    let printed = format!("{download:?}");
    assert!(!printed.contains("private file bytes") && !printed.contains("112, 114"));
    assert!(printed.contains("body_len: 18"));
}

/// Never answers the requests `hang` picks; the rest take `answers` in order.
fn storage_hanging_on(
    hang: fn(&HttpRequest) -> bool,
    answers: Vec<Result<HttpResponse, AmplifyError>>,
) -> AmplifyStorage {
    let outputs = nsh_amplify_core::from_config(FIXTURE).unwrap();
    let answers = RefCell::new(VecDeque::from(answers));
    AmplifyStorage::from_outputs(&outputs)
        .unwrap()
        .with_retry(RetryPolicy::NONE)
        .with_clock(|| NOW)
        .with_session(|| Box::pin(async { Ok(session(None)) }))
        .with_request_timeout(Duration::from_millis(20))
        .with_transport(move |request: HttpRequest| -> SendFuture {
            if hang(&request) {
                return Box::pin(std::future::pending::<Result<HttpResponse, AmplifyError>>());
            }
            let next = answers
                .borrow_mut()
                .pop_front()
                .expect("a canned answer for every request");
            Box::pin(async move { next })
        })
}

#[tokio::test(flavor = "current_thread")]
async fn a_request_with_no_answer_times_out() {
    let storage = storage_hanging_on(|request: &HttpRequest| request.method == "POST", vec![]);
    let error = storage
        .upload_data(
            "public/big.bin",
            vec![0; MIN_PART_SIZE + 1],
            UploadOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "core/timeout");

    let storage = storage_hanging_on(|request: &HttpRequest| request.method == "GET", vec![]);
    let error = storage
        .list("public/", ListOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.code, "core/timeout");

    let storage = storage_hanging_on(|request: &HttpRequest| request.method == "PUT", vec![]);
    let error = storage
        .upload_data("public/a", vec![1], UploadOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.code, "core/timeout");
}

#[tokio::test(flavor = "current_thread")]
async fn completing_a_multipart_upload_gets_the_long_deadline() {
    // The request timeout is 20 ms; S3 answers the complete call only after 120 ms.
    let outputs = nsh_amplify_core::from_config(FIXTURE).unwrap();
    let answers = RefCell::new(VecDeque::from(vec![
        answer(200, &[], CREATED),
        answer(200, &[("etag", "\"p1\"")], ""),
        answer(200, &[("etag", "\"p2\"")], ""),
        answer(200, &[], COMPLETED),
    ]));
    let storage = AmplifyStorage::from_outputs(&outputs)
        .unwrap()
        .with_clock(|| NOW)
        .with_session(|| Box::pin(async { Ok(session(None)) }))
        .with_request_timeout(Duration::from_millis(20))
        .with_transport(move |request: HttpRequest| -> SendFuture {
            let slow = request.method == "POST" && request.url.contains("uploadId=");
            let next = answers
                .borrow_mut()
                .pop_front()
                .expect("a canned answer for every request");
            Box::pin(async move {
                if slow {
                    nsh_core::prelude::timer(Duration::from_millis(120)).await;
                }
                next
            })
        });
    let result = storage
        .upload_data(
            "public/big.bin",
            vec![0; MIN_PART_SIZE * 2],
            UploadOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(result.etag.as_deref(), Some("\"final\""));
}

#[tokio::test(flavor = "current_thread")]
async fn a_hung_abort_does_not_hide_the_part_error() {
    let storage = storage_hanging_on(
        |request: &HttpRequest| request.method == "DELETE",
        vec![
            answer(200, &[], CREATED),
            answer(500, &[], "<Error><Code>InternalError</Code></Error>"),
        ],
    );
    let error = storage
        .upload_data(
            "public/big.bin",
            vec![0; MIN_PART_SIZE + 1],
            UploadOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, UNKNOWN);
    assert_eq!(error.native_code.as_deref(), Some("InternalError"));
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_abort_does_not_mask_the_part_error() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![
            answer(200, &[], CREATED),
            answer(200, &[("etag", "\"p1\"")], ""),
            answer(500, &[], "<Error><Code>InternalError</Code></Error>"),
            answer(403, &[], "<Error><Code>AccessDenied</Code></Error>"),
        ],
    );
    let error = storage
        .upload_data(
            "public/big.bin",
            vec![0; MIN_PART_SIZE * 2],
            UploadOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, UNKNOWN);
    assert_eq!(error.native_code.as_deref(), Some("InternalError"));
    assert_eq!(stub.sent.borrow().last().unwrap().method, "DELETE");
}

#[tokio::test(flavor = "current_thread")]
async fn metadata_keys_differing_only_by_case_are_refused_before_any_request() {
    let (storage, stub) = storage();
    let options = UploadOptions {
        metadata: [
            ("Owner".to_owned(), "a".to_owned()),
            ("owner".to_owned(), "b".to_owned()),
        ]
        .into_iter()
        .collect(),
        ..UploadOptions::default()
    };
    let error = storage
        .upload_data("public/a", vec![1], options)
        .await
        .unwrap_err();
    assert_eq!(error.code, "core/invalid-argument");
    assert!(stub.sent.borrow().is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn clock_skew_on_a_presigned_request_is_url_expired() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![answer(
            403,
            &[],
            "<Error><Code>AccessDenied</Code><Message>Request has expired</Message></Error>",
        )],
    );
    let error = storage.remove("public/a", None).await.unwrap_err();
    assert_eq!(error.code, URL_EXPIRED);
    assert_eq!(error.native_code.as_deref(), Some("AccessDenied"));
}

#[tokio::test(flavor = "current_thread")]
async fn an_owner_writes_their_protected_prefix_and_no_one_elses() {
    let (storage, stub) = storage();
    queue(&stub, vec![answer(200, &[("ETag", "\"e1\"")], "")]);
    storage
        .upload_data(
            "protected/{entity_id}/a.txt",
            b"x".to_vec(),
            UploadOptions::default(),
        )
        .await
        .unwrap();
    let theirs = "protected/us-east-1:22222222-2222-4222-8222-222222222222/a.txt";
    let error = storage
        .upload_data(theirs, b"x".to_vec(), UploadOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.code, UNAUTHORIZED);
    assert_eq!(stub.sent.borrow().len(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn a_guest_cannot_write_a_protected_prefix() {
    let mut guest = session(Some(NOW + 3_600_000));
    guest.authenticated = false;
    let (storage, stub) = storage_with(Some(guest));
    let error = storage
        .upload_data(
            "protected/{entity_id}/a.txt",
            b"x".to_vec(),
            UploadOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, UNAUTHORIZED);
    assert!(stub.sent.borrow().is_empty());
}

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("nsh-amplify-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn head() -> Result<HttpResponse, AmplifyError> {
    answer(200, &[("Content-Length", "10"), ("ETag", "\"v1\"")], "")
}

fn header<'a>(sent: &'a Sent, name: &str) -> Option<&'a str> {
    sent.headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[tokio::test(flavor = "current_thread")]
async fn upload_file_sends_the_bytes_of_the_file() {
    let (storage, stub) = storage();
    let scratch = Scratch::new("upload");
    std::fs::write(scratch.path("in"), b"hello").unwrap();
    queue(&stub, vec![answer(200, &[("etag", "\"e\"")], "")]);
    let result = storage
        .upload_file("public/a", scratch.path("in"), UploadOptions::default())
        .await
        .unwrap();
    assert_eq!(result.size, 5);
    assert_eq!(stub.sent.borrow()[0].body, b"hello");
    let missing = storage
        .upload_file(
            "public/a",
            scratch.path("nothing"),
            UploadOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code, FILE_ERROR);
}

#[tokio::test(flavor = "current_thread")]
async fn download_file_resumes_from_the_partial_file() {
    let (storage, stub) = storage();
    let scratch = Scratch::new("resume");
    let options = DownloadOptions {
        chunk_size: Some(4),
        ..DownloadOptions::default()
    };
    queue(
        &stub,
        vec![
            head(),
            answer(206, &[], "0123"),
            Err(AmplifyError::new("core/network", "offline")),
        ],
    );
    let out = scratch.path("out");
    storage
        .download_file("public/a", &out, options.clone())
        .await
        .unwrap_err();
    assert!(!out.exists());
    assert_eq!(std::fs::read(scratch.path("out.part")).unwrap(), b"0123");

    queue(
        &stub,
        vec![head(), answer(206, &[], "4567"), answer(206, &[], "89")],
    );
    storage
        .download_file("public/a", &out, options)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"0123456789");
    let sent = stub.sent.borrow();
    let last = sent.last().unwrap();
    assert_eq!(header(last, "Range"), Some("bytes=8-9"));
    assert_eq!(header(last, "If-Match"), Some("\"v1\""));
}

#[tokio::test(flavor = "current_thread")]
async fn a_cancelled_download_discards_the_partial_file_and_a_paused_one_keeps_it() {
    for (cancel, code) in [(true, CANCELED), (false, PAUSED)] {
        let (storage, stub) = storage();
        let scratch = Scratch::new(if cancel { "cancel" } else { "pause" });
        let token = CancelToken::new();
        let stopper = token.clone();
        queue(&stub, vec![head(), answer(206, &[], "0123")]);
        let options = DownloadOptions {
            chunk_size: Some(4),
            cancel: Some(token),
            on_progress: Some(Rc::new(move |_| {
                if cancel {
                    stopper.cancel();
                } else {
                    stopper.pause();
                }
            })),
            ..DownloadOptions::default()
        };
        let error = storage
            .download_file("public/a", scratch.path("out"), options)
            .await
            .unwrap_err();
        assert_eq!(error.code, code);
        assert_eq!(scratch.path("out.part").exists(), !cancel);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_resumed_upload_sends_only_the_missing_parts() {
    let (storage, stub) = storage();
    let parts = format!(
        "<ListPartsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>b</Bucket><Key>k</Key><UploadId>up-1</UploadId><MaxParts>1000</MaxParts><IsTruncated>false</IsTruncated><Part><PartNumber>1</PartNumber><LastModified>2023-01-01T00:00:00.000Z</LastModified><ETag>\"p1\"</ETag><Size>{MIN_PART_SIZE}</Size></Part></ListPartsResult>"
    );
    queue(
        &stub,
        vec![
            answer(200, &[], &parts),
            answer(200, &[("etag", "\"p2\"")], ""),
            answer(200, &[], COMPLETED),
        ],
    );
    let options = UploadOptions {
        resume_upload_id: Some("up-1".to_owned()),
        ..UploadOptions::default()
    };
    storage
        .upload_data("public/big.bin", vec![0; MIN_PART_SIZE * 2], options)
        .await
        .unwrap();
    let sent = stub.sent.borrow();
    let methods: Vec<&str> = sent.iter().map(|s| s.method.as_str()).collect();
    assert_eq!(methods, ["GET", "PUT", "POST"]);
    assert!(sent[1].url.contains("partNumber=2"));
}

#[tokio::test(flavor = "current_thread")]
async fn copy_signs_the_source_header() {
    let (storage, stub) = storage();
    queue(
        &stub,
        vec![
            head(),
            answer(
                200,
                &[],
                "<CopyObjectResult><ETag>&quot;c&quot;</ETag></CopyObjectResult>",
            ),
        ],
    );
    let result = storage
        .copy("public/a b", "public/c", CopyOptions::default())
        .await
        .unwrap();
    assert_eq!(result.etag.as_deref(), Some("\"c\""));
    assert_eq!(result.size, 10);
    let sent = stub.sent.borrow();
    assert!(
        header(&sent[1], "x-amz-copy-source")
            .unwrap()
            .ends_with("/public/a%20b")
    );
    assert!(sent[1].url.contains("x-amz-copy-source"));
}

#[tokio::test(flavor = "current_thread")]
async fn a_server_error_is_retried() {
    let (storage, stub) = storage();
    let storage = storage.with_retry(RetryPolicy {
        max_attempts: 2,
        base_delay_ms: 0,
        max_delay_ms: 0,
    });
    queue(
        &stub,
        vec![
            answer(500, &[], "<Error><Code>InternalError</Code></Error>"),
            answer(204, &[], ""),
        ],
    );
    storage.remove("public/a", None).await.unwrap();
    assert_eq!(stub.sent.borrow().len(), 2);
}

#[test]
fn china_regions_use_their_partition_domain() {
    let outputs =
        nsh_amplify_core::from_config(&FIXTURE.replace("us-east-1", "cn-north-1")).unwrap();
    let storage = nsh_amplify_storage::storage_outputs(&outputs).unwrap();
    let bucket = nsh_amplify_storage::bucket(&storage, None).unwrap();
    let signer = S3Signer::new(&bucket, &session(None).credentials, NOW).unwrap();
    let url = signer.presign_get("a", Duration::from_secs(60));
    assert!(url.contains(".s3.cn-north-1.amazonaws.com.cn/a?"), "{url}");
}

struct Provider {
    fail: Cell<bool>,
}

impl SessionProvider for Provider {
    fn provider_session(
        &self,
        _force_refresh: bool,
    ) -> LocalFuture<'_, Result<ProviderSession, AmplifyError>> {
        let fail = self.fail.get();
        Box::pin(async move {
            Ok(ProviderSession {
                access_token: Some("a".to_owned()),
                id_token: Some("i".to_owned()),
                credentials: (!fail).then(|| session(None).credentials),
                identity_id: Some(ME.to_owned()),
                groups: vec!["admin".to_owned()],
                credentials_error: fail.then(|| AmplifyError::new("auth/not-authorized", "no")),
            })
        })
    }
}

#[tokio::test(flavor = "current_thread")]
async fn with_auth_takes_groups_and_reports_a_credential_failure() {
    let (storage, stub) = stubbed(FIXTURE, || NOW);
    let provider = Rc::new(Provider {
        fail: Cell::new(false),
    });
    let storage = storage.with_auth(provider.clone());
    queue(&stub, vec![answer(200, &[("Content-Length", "1")], "")]);
    storage
        .get_properties("admin/reports/q1.pdf", None)
        .await
        .unwrap();
    provider.fail.set(true);
    let error = storage.remove("public/a", None).await.unwrap_err();
    assert_eq!(error.code, "auth/not-authorized");
}
