use std::{
    future::Future,
    sync::atomic::{AtomicI64, Ordering},
    time::Duration,
};

use crate::{
    error::{AmplifyError, NETWORK, TIMEOUT},
    transport::HttpResponse,
};

const SKEW_THRESHOLD_MS: i64 = 4 * 60 * 1000;

const SKEW_MARKERS: [&str; 8] = [
    "RequestTimeTooSkewed",
    "InvalidSignatureException",
    "RequestExpired",
    "RequestInTheFuture",
    "SignatureDoesNotMatch",
    "Signature expired",
    "Signature not yet current",
    "AuthFailure",
];

const THROTTLE_MARKERS: [&str; 5] = [
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "ProvisionedThroughputExceededException",
    "SlowDown",
];

static CLOCK_OFFSET_MS: AtomicI64 = AtomicI64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 200,
            max_delay_ms: 5_000,
        }
    }
}

impl RetryPolicy {
    pub const NONE: RetryPolicy = RetryPolicy {
        max_attempts: 1,
        base_delay_ms: 0,
        max_delay_ms: 0,
    };

    pub fn delay_ms(&self, attempt: u32, seed: u64) -> u64 {
        let factor = 1u64 << attempt.saturating_sub(1).min(20);
        let cap = self
            .base_delay_ms
            .saturating_mul(factor)
            .min(self.max_delay_ms);
        let half = cap / 2;
        half + (seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) % (cap - half + 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    Idempotent,
    Throttled,
}

pub fn clock_offset_ms() -> i64 {
    CLOCK_OFFSET_MS.load(Ordering::Relaxed)
}

pub fn set_clock_offset_ms(offset: i64) {
    CLOCK_OFFSET_MS.store(offset, Ordering::Relaxed);
}

pub async fn send_with_retry<F>(
    policy: &RetryPolicy,
    retry: Retry,
    mut attempt: impl FnMut() -> F,
) -> Result<HttpResponse, AmplifyError>
where
    F: Future<Output = Result<HttpResponse, AmplifyError>>,
{
    let mut tries = 1;
    let mut corrected = false;
    loop {
        let outcome = attempt().await;
        let again = match &outcome {
            Ok(response) if response.ok() => false,
            Ok(response) => {
                if !corrected && correct_clock(response, nsh_core::time::unix_ms() as i64) {
                    corrected = true;
                    continue;
                }
                is_retryable(response.status(), &response.text(), retry)
            }
            Err(error) => {
                retry == Retry::Idempotent && (error.code == NETWORK || error.code == TIMEOUT)
            }
        };
        if !again || tries >= policy.max_attempts {
            return outcome;
        }
        let delay = policy.delay_ms(tries, nsh_core::time::unix_ms() as u64);
        nsh_core::prelude::timer(Duration::from_millis(delay)).await;
        tries += 1;
    }
}

pub fn is_retryable(status: u16, body: &str, retry: Retry) -> bool {
    let throttled = status == 429
        || ((status == 400 || status == 503)
            && THROTTLE_MARKERS.iter().any(|marker| body.contains(marker)));
    throttled || (retry == Retry::Idempotent && matches!(status, 500 | 502 | 503 | 504))
}

pub fn correct_clock(response: &HttpResponse, local_unix_ms: i64) -> bool {
    let body = response.text();
    let kind = response.header("x-amzn-errortype").unwrap_or_default();
    if !SKEW_MARKERS
        .iter()
        .any(|marker| body.contains(marker) || kind.contains(marker))
    {
        return false;
    }
    let Some(server) = response
        .header("date")
        .and_then(parse_http_date)
        .or_else(|| between(&body, "<ServerTime>", "</ServerTime>").and_then(parse_iso_date))
    else {
        return false;
    };
    let offset = server - local_unix_ms;
    if (offset - clock_offset_ms()).abs() < SKEW_THRESHOLD_MS {
        return false;
    }
    set_clock_offset_ms(offset);
    true
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let rest = &text[text.find(open)? + open.len()..];
    Some(&rest[..rest.find(close)?])
}

fn parse_http_date(text: &str) -> Option<i64> {
    let mut parts = text.split_ascii_whitespace().skip(1);
    let day: i64 = parts.next()?.parse().ok()?;
    let name = parts.next()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|month| *month == name)? as i64
        + 1;
    let year: i64 = parts.next()?.parse().ok()?;
    let mut clock = parts
        .next()?
        .split(':')
        .map(|part| part.parse::<i64>().ok());
    unix_ms(
        year,
        month,
        day,
        clock.next()??,
        clock.next()??,
        clock.next()??,
    )
}

fn parse_iso_date(text: &str) -> Option<i64> {
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    unix_ms(
        number(0, 4)?,
        number(5, 7)?,
        number(8, 10)?,
        number(11, 13)?,
        number(14, 16)?,
        number(17, 19)?,
    )
}

fn unix_ms(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> Option<i64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + hour * 3600 + minute * 60 + second) * 1000)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use nsh_core::platform::HttpHead;

    use super::*;

    const FAST: RetryPolicy = RetryPolicy {
        max_attempts: 3,
        base_delay_ms: 1,
        max_delay_ms: 2,
    };

    fn response(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            head: HttpHead {
                status,
                ..HttpHead::default()
            },
            body: body.as_bytes().to_vec(),
        }
    }

    async fn run(retry: Retry, replies: &[Result<u16, &str>]) -> (usize, Result<u16, String>) {
        let calls = Cell::new(0);
        let outcome = send_with_retry(&FAST, retry, || {
            let at = calls.get();
            calls.set(at + 1);
            let reply = replies[at.min(replies.len() - 1)]
                .map(|status| response(status, ""))
                .map_err(|code| AmplifyError::new(code, "failed"));
            async move { reply }
        })
        .await;
        (calls.get(), outcome.map(|r| r.status()).map_err(|e| e.code))
    }

    #[tokio::test]
    async fn an_idempotent_request_is_retried_until_it_answers() {
        assert_eq!(
            run(Retry::Idempotent, &[Err(NETWORK), Ok(503), Ok(200)]).await,
            (3, Ok(200))
        );
        assert_eq!(run(Retry::Idempotent, &[Ok(500)]).await, (3, Ok(500)));
        assert_eq!(run(Retry::Idempotent, &[Ok(403)]).await, (1, Ok(403)));
        assert_eq!(
            run(Retry::Idempotent, &[Err("core/access-denied")]).await,
            (1, Err("core/access-denied".to_owned()))
        );
    }

    #[tokio::test]
    async fn another_request_is_only_retried_when_it_was_throttled() {
        assert_eq!(
            run(Retry::Throttled, &[Ok(429), Ok(200)]).await,
            (2, Ok(200))
        );
        assert_eq!(run(Retry::Throttled, &[Ok(500)]).await, (1, Ok(500)));
        assert_eq!(
            run(Retry::Throttled, &[Err(NETWORK)]).await,
            (1, Err(NETWORK.to_owned()))
        );
        assert!(is_retryable(
            400,
            r#"{"__type":"TooManyRequestsException"}"#,
            Retry::Throttled
        ));
        assert!(!is_retryable(
            400,
            r#"{"__type":"LimitExceededException"}"#,
            Retry::Idempotent
        ));
    }

    #[test]
    fn delays_grow_and_stay_under_the_cap() {
        let policy = RetryPolicy::default();
        for seed in 0..50 {
            assert!((100..=200).contains(&policy.delay_ms(1, seed)));
            assert!((200..=400).contains(&policy.delay_ms(2, seed)));
            assert!((2500..=5000).contains(&policy.delay_ms(40, seed)));
        }
    }

    #[test]
    fn a_skew_error_sets_the_clock_from_the_server_once() {
        let server = parse_http_date("Tue, 05 Mar 2024 01:02:03 GMT").unwrap();
        assert_eq!(server, 1_709_600_523_000);
        assert_eq!(parse_iso_date("2024-03-05T01:02:03Z"), Some(server));
        let skewed = response(
            403,
            "<Error><Code>RequestTimeTooSkewed</Code><ServerTime>2024-03-05T01:02:03Z</ServerTime></Error>",
        );
        let local = server - 3_600_000;
        let before = clock_offset_ms();
        set_clock_offset_ms(0);
        assert!(correct_clock(&skewed, local));
        assert_eq!(clock_offset_ms(), 3_600_000);
        assert!(!correct_clock(&skewed, local));
        assert!(!correct_clock(&response(403, "AccessDenied"), 0));
        set_clock_offset_ms(before);
    }
}
