use crate::redact::redact_text;

pub const ACCESS_DENIED: &str = "core/access-denied";
pub const HOST_ERROR: &str = "core/host-error";
pub const UNAVAILABLE: &str = "core/unavailable";
pub const TIMEOUT: &str = "core/timeout";
pub const NETWORK: &str = "core/network";
pub const INVALID_ARGUMENT: &str = "core/invalid-argument";
pub const NO_APP: &str = "core/no-app";
pub const PARSE_ERROR: &str = "core/parse-error";

const STABLE_PREFIXES: [&str; 5] = ["core/", "auth/", "data/", "events/", "storage/"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmplifyError {
    pub code: String,
    pub message: String,
    pub native_code: Option<String>,
}

impl AmplifyError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            native_code: None,
        }
    }

    /// Host and engine text is redacted: it can quote a presigned URL.
    pub fn from_host_code(native_code: &str, message: impl Into<String>) -> Self {
        let stable = match native_code {
            "ERR_ACCESS_DENIED" => ACCESS_DENIED,
            "ERR_NSH_HOST_ERROR" => HOST_ERROR,
            "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM" => UNAVAILABLE,
            "ETIMEDOUT" => TIMEOUT,
            _ => NETWORK,
        };
        Self {
            code: stable.to_owned(),
            message: redact_text(&message.into()),
            native_code: Some(native_code.to_owned()),
        }
    }

    pub fn from_transport_message(message: &str) -> Self {
        let refused = message.contains("is not granted") || message.contains("ERR_ACCESS_DENIED");
        let code = if refused { ACCESS_DENIED } else { NETWORK };
        Self {
            code: code.to_owned(),
            message: redact_text(message),
            native_code: refused.then(|| "ERR_ACCESS_DENIED".to_owned()),
        }
    }

    /// Keeps a namespaced code (`core/*`, `auth/*`, ...) and maps anything else as a native one.
    pub fn into_stable(self) -> Self {
        if is_stable_code(&self.code) {
            Self {
                message: redact_text(&self.message),
                ..self
            }
        } else {
            Self::from_host_code(&self.code, self.message)
        }
    }
}

impl std::fmt::Display for AmplifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.native_code {
            Some(native) => write!(f, "{} ({}): {}", self.code, native, self.message),
            None => write!(f, "{}: {}", self.code, self.message),
        }
    }
}

impl std::error::Error for AmplifyError {}

pub fn is_stable_code(code: &str) -> bool {
    STABLE_PREFIXES
        .iter()
        .any(|prefix| code.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRESIGNED: &str = "https://b.s3.amazonaws.com/k?X-Amz-Credential=ASIAKEY%2Fscope&X-Amz-Security-Token=live-token&X-Amz-Signature=cafe";

    #[test]
    fn host_codes_map_to_their_stable_codes() {
        let denied = AmplifyError::from_host_code("ERR_ACCESS_DENIED", "refused");
        assert_eq!(denied.code, ACCESS_DENIED);
        assert_eq!(denied.native_code.as_deref(), Some("ERR_ACCESS_DENIED"));
        assert_eq!(
            AmplifyError::from_host_code("ERR_NSH_HOST_ERROR", "boom").code,
            HOST_ERROR
        );
        assert_eq!(
            AmplifyError::from_host_code("ERR_FEATURE_UNAVAILABLE_ON_PLATFORM", "none").code,
            UNAVAILABLE
        );
        assert_eq!(
            AmplifyError::from_host_code("ETIMEDOUT", "slow").code,
            TIMEOUT
        );
    }

    #[test]
    fn an_unknown_host_code_is_a_network_failure() {
        let error = AmplifyError::from_host_code("ERR_WEIRD", "?");
        assert_eq!(error.code, NETWORK);
        assert_eq!(error.native_code.as_deref(), Some("ERR_WEIRD"));
    }

    #[test]
    fn a_refusal_message_maps_to_access_denied_and_anything_else_to_network() {
        let error = AmplifyError::from_transport_message(
            "fetch POST https://evil.test/ is not granted: add `evil.test` to capabilities.network",
        );
        assert_eq!(error.code, ACCESS_DENIED);
        assert_eq!(error.native_code.as_deref(), Some("ERR_ACCESS_DENIED"));
        let dropped = AmplifyError::from_transport_message("connection reset");
        assert_eq!(dropped.code, NETWORK);
        assert_eq!(dropped.native_code, None);
    }

    #[test]
    fn a_refused_presigned_url_never_reaches_display_debug_or_the_message() {
        let error = AmplifyError::from_transport_message(&format!(
            "fetch PUT {PRESIGNED} is not granted: add `b.s3.amazonaws.com` to capabilities.network"
        ));
        assert_eq!(error.code, ACCESS_DENIED);
        for text in [
            error.to_string(),
            format!("{error:?}"),
            error.message.clone(),
        ] {
            for secret in ["live-token", "cafe", "ASIAKEY"] {
                assert!(!text.contains(secret), "{secret} in {text}");
            }
            assert!(text.contains("https://b.s3.amazonaws.com/k"));
        }
        let host =
            AmplifyError::from_host_code("ERR_NSH_HOST_ERROR", format!("failed {PRESIGNED}"));
        assert!(!host.message.contains("live-token"));
    }

    #[test]
    fn into_stable_keeps_namespaced_codes_and_maps_native_ones() {
        let kept = AmplifyError::new("auth/not-authorized", "no").into_stable();
        assert_eq!(kept.code, "auth/not-authorized");
        assert_eq!(kept.native_code, None);
        let mapped = AmplifyError::new("ERR_ACCESS_DENIED", "no").into_stable();
        assert_eq!(mapped.code, ACCESS_DENIED);
        assert_eq!(mapped.native_code.as_deref(), Some("ERR_ACCESS_DENIED"));
        assert!(!is_stable_code("corefoo/x") && is_stable_code("storage/x"));
    }

    #[test]
    fn display_keeps_the_native_code_visible() {
        let error = AmplifyError::from_host_code("ERR_ACCESS_DENIED", "refused");
        assert_eq!(
            error.to_string(),
            "core/access-denied (ERR_ACCESS_DENIED): refused"
        );
        assert_eq!(
            AmplifyError::new(PARSE_ERROR, "bad").to_string(),
            "core/parse-error: bad"
        );
    }
}
