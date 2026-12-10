use nsh_amplify_core::AmplifyError;

use crate::error::{INVALID_BATCH, INVALID_CHANNEL, INVALID_ID};

/// AppSync Events takes at most five events per publish.
pub const MAX_BATCH: usize = 5;
const MAX_SEGMENTS: usize = 5;
const MAX_SEGMENT_LEN: usize = 50;
const MAX_ID_LEN: usize = 128;

/// Operation ids match `^[a-zA-Z0-9-_+]{1,128}$`.
pub fn validate_id(id: &str) -> Result<(), AmplifyError> {
    let valid = (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+'));
    if valid {
        Ok(())
    } else {
        Err(AmplifyError::new(
            INVALID_ID,
            "ids match ^[a-zA-Z0-9-_+]{1,128}$",
        ))
    }
}

/// AWS's channel grammar: 1 to 5 `/`-separated segments of 1 to 50 `[A-Za-z0-9-]` that start
/// and end alphanumeric, with optional leading and trailing `/`
/// (`^\/?[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?(?:\/...){0,4}\/?$`).
/// Subscriptions may end in a `*` wildcard segment after the namespace.
pub fn validate_channel(channel: &str, allow_wildcard: bool) -> Result<(), AmplifyError> {
    let invalid = || {
        AmplifyError::new(
            INVALID_CHANNEL,
            if allow_wildcard {
                "channels are namespace/segments, up to 5 of [A-Za-z0-9-]{1,50} with no edge dash, optionally ending in /*"
            } else {
                "publish channels are namespace/segments, up to 5 of [A-Za-z0-9-]{1,50} with no edge dash, with no wildcard"
            },
        )
    };
    let path = channel.strip_prefix('/').unwrap_or(channel);
    let path = path.strip_suffix('/').unwrap_or(path);
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_SEGMENTS {
        return Err(invalid());
    }
    let last = segments.len() - 1;
    for (at, segment) in segments.iter().enumerate() {
        let wildcard = allow_wildcard && at == last && at > 0 && *segment == "*";
        if !wildcard && !plain_segment(segment) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn plain_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    (1..=MAX_SEGMENT_LEN).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

pub(crate) fn validate_batch(count: usize) -> Result<(), AmplifyError> {
    if (1..=MAX_BATCH).contains(&count) {
        Ok(())
    } else {
        Err(AmplifyError::new(
            INVALID_BATCH,
            format!("a publish carries 1 to {MAX_BATCH} events, not {count}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_follow_the_documented_pattern() {
        for good in [
            "a",
            "A-b_c+9",
            &"x".repeat(128),
            "3f2b6c1e-8d4a-4b7e-9a10-1c2d3e4f5a6b",
        ] {
            assert!(validate_id(good).is_ok(), "{good}");
        }
        for bad in ["", &"x".repeat(129), "a b", "a/b", "a.b", "é"] {
            assert_eq!(validate_id(bad).unwrap_err().code, INVALID_ID, "{bad}");
        }
    }

    #[test]
    fn channels_are_namespaced_paths() {
        for good in [
            "/default",
            "/default/chat",
            "/default/a/b/c/d",
            "/my-ns/room-1",
            "default/channel",
            "/default/",
            "default",
            "/a-b/c/",
            &format!("/d/{}", "x".repeat(50)),
        ] {
            assert!(validate_channel(good, false).is_ok(), "{good}");
        }
        for bad in [
            "/",
            "",
            "//x",
            "/default//",
            "/a-",
            "/-a",
            "/default/room-",
            "/default/a/b/c/d/e",
            "/default/a b",
            "/default/a_b",
            &format!("/d/{}", "x".repeat(51)),
        ] {
            assert_eq!(
                validate_channel(bad, true).unwrap_err().code,
                INVALID_CHANNEL,
                "{bad}"
            );
        }
    }

    #[test]
    fn only_subscriptions_take_a_trailing_wildcard() {
        assert!(validate_channel("/default/*", true).is_ok());
        assert!(validate_channel("default/*", true).is_ok());
        assert!(validate_channel("/default/room/*", true).is_ok());
        assert!(validate_channel("/default/*", false).is_err());
        assert!(validate_channel("/*", true).is_err());
        assert!(validate_channel("/default/*/room", true).is_err());
    }

    #[test]
    fn batches_hold_one_to_five_events() {
        assert!(validate_batch(1).is_ok() && validate_batch(5).is_ok());
        assert_eq!(validate_batch(0).unwrap_err().code, INVALID_BATCH);
        assert_eq!(validate_batch(6).unwrap_err().code, INVALID_BATCH);
    }
}
