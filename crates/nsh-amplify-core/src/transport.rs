use std::future::Future;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

pub use nsh_core::{element::HttpResponse, platform::HttpRequest};

use crate::error::{AmplifyError, INVALID_ARGUMENT, TIMEOUT};

// Browsers drop these from fetch, so a request that relies on them diverges by platform.
const FORBIDDEN_HEADERS: [&str; 2] = ["host", "content-length"];

pub fn join_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    format!("{base}/{path}")
}

pub async fn send(request: HttpRequest) -> Result<HttpResponse, AmplifyError> {
    check_headers(&request.headers)?;
    nsh_core::prelude::fetch(request)
        .await
        .map_err(|message| AmplifyError::from_transport_message(&message))
}

/// `future`, or `core/timeout` once `timeout_ms` passes; the engine's fetch has no deadline.
pub async fn with_timeout<T>(
    future: impl Future<Output = Result<T, AmplifyError>>,
    timeout_ms: u64,
) -> Result<T, AmplifyError> {
    let mut future = pin!(future);
    let mut deadline = pin!(nsh_core::prelude::timer(Duration::from_millis(timeout_ms)));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(out) = future.as_mut().poll(cx) {
            return Poll::Ready(out);
        }
        match deadline.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(AmplifyError::new(
                TIMEOUT,
                format!("no answer within {timeout_ms} ms"),
            ))),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

pub fn now_unix_ms() -> i64 {
    nsh_core::time::unix_ms() as i64 + crate::retry::clock_offset_ms()
}

pub(crate) fn check_headers(headers: &[(String, String)]) -> Result<(), AmplifyError> {
    match headers.iter().find(|(name, _)| {
        FORBIDDEN_HEADERS
            .iter()
            .any(|f| name.eq_ignore_ascii_case(f))
    }) {
        Some((name, _)) => Err(AmplifyError::new(
            INVALID_ARGUMENT,
            format!("the `{name}` header is set by the platform; remove it from the request"),
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_url_uses_one_slash_whatever_the_sides_have() {
        assert_eq!(
            join_url("https://example.test", "/graphql"),
            "https://example.test/graphql"
        );
        assert_eq!(
            join_url("https://example.test/", "graphql"),
            "https://example.test/graphql"
        );
        assert_eq!(
            join_url("https://example.test//", "//a/b"),
            "https://example.test/a/b"
        );
    }

    #[test]
    fn host_and_content_length_headers_are_refused_in_any_case() {
        for name in ["Host", "content-length", "CONTENT-LENGTH"] {
            let error = check_headers(&[(name.to_owned(), "x".to_owned())]).unwrap_err();
            assert_eq!(error.code, INVALID_ARGUMENT);
            assert!(error.message.contains(name));
        }
        check_headers(&[("Content-Type".to_owned(), "application/json".to_owned())]).unwrap();
    }

    #[tokio::test]
    async fn send_refuses_a_forbidden_header_before_any_fetch() {
        let request = HttpRequest::get("https://example.test/").header("Host", "example.test");
        assert_eq!(send(request).await.unwrap_err().code, INVALID_ARGUMENT);
    }

    #[tokio::test]
    async fn with_timeout_ends_a_hung_future_and_passes_a_quick_one() {
        let hung = with_timeout(std::future::pending::<Result<(), AmplifyError>>(), 10).await;
        assert_eq!(hung.unwrap_err().code, TIMEOUT);
        let quick = with_timeout(async { Ok::<_, AmplifyError>(7) }, 10_000).await;
        assert_eq!(quick.unwrap(), 7);
    }

    #[test]
    fn now_is_a_plausible_unix_millisecond_time() {
        assert!(now_unix_ms() > 1_600_000_000_000);
    }
}
