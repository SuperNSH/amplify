use nsh_amplify_core::AmplifyError;

pub const NOT_CONFIGURED: &str = "auth/not-configured";
pub const INVALID_ARGUMENT: &str = "auth/invalid-argument";
pub const ALREADY_SIGNED_IN: &str = "auth/already-signed-in";
pub const NO_CURRENT_USER: &str = "auth/no-current-user";
pub const UNSUPPORTED_CHALLENGE: &str = "auth/unsupported-challenge";
pub const INVALID_RESPONSE: &str = "auth/invalid-response";
pub const NOT_AUTHORIZED: &str = "auth/not-authorized";
pub const USER_NOT_FOUND: &str = "auth/user-not-found";
pub const USER_NOT_CONFIRMED: &str = "auth/user-not-confirmed";
pub const PASSWORD_RESET_REQUIRED: &str = "auth/password-reset-required";
pub const TOO_MANY_REQUESTS: &str = "auth/too-many-requests";
pub const INVALID_PARAMETER: &str = "auth/invalid-parameter";
pub const RESOURCE_NOT_FOUND: &str = "auth/resource-not-found";
pub const INTERNAL_ERROR: &str = "auth/internal-error";
pub const REQUEST_FAILED: &str = "auth/request-failed";
pub const STORE_FAILED: &str = "auth/store-failed";

/// A refresh that fails with one of these means the session is gone server-side
/// (a revoked token, a deleted user, or a deleted pool or app client).
pub(crate) fn is_session_lost(code: &str) -> bool {
    code == NOT_AUTHORIZED || code == USER_NOT_FOUND || code == RESOURCE_NOT_FOUND
}

/// Maps a Cognito `__type` (`NotAuthorizedException`, optionally namespaced with `#`).
/// Cognito's own message is dropped: it can echo the username.
pub(crate) fn wire_error(status: u16, wire_type: Option<&str>) -> AmplifyError {
    let wire = wire_type
        .map(|name| name.rsplit('#').next().unwrap_or(name))
        .map(|name| name.split(':').next().unwrap_or(name).trim())
        .filter(|name| !name.is_empty());
    let (code, human) = match wire {
        Some("NotAuthorizedException" | "RefreshTokenReuseException") => {
            (NOT_AUTHORIZED, "Cognito refused the credentials or token")
        }
        Some("UserNotFoundException") => (USER_NOT_FOUND, "no such user in the pool"),
        Some("UserNotConfirmedException") => {
            (USER_NOT_CONFIRMED, "the user has not confirmed sign-up")
        }
        Some("PasswordResetRequiredException") => (
            PASSWORD_RESET_REQUIRED,
            "the user must reset the password first",
        ),
        Some(
            "TooManyRequestsException"
            | "LimitExceededException"
            | "TooManyFailedAttemptsException",
        ) => (TOO_MANY_REQUESTS, "too many requests; try again later"),
        Some("InvalidParameterException") => {
            (INVALID_PARAMETER, "Cognito rejected a request parameter")
        }
        Some("ResourceNotFoundException") => (
            RESOURCE_NOT_FOUND,
            "the pool, client or identity does not exist",
        ),
        Some("InternalErrorException") => (INTERNAL_ERROR, "Cognito failed internally"),
        _ if status >= 500 => (INTERNAL_ERROR, "Cognito failed internally"),
        _ => (REQUEST_FAILED, "Cognito refused the request"),
    };
    AmplifyError::new(
        code,
        format!(
            "{human} ({}, HTTP {status})",
            wire.unwrap_or("no error type")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cognito_types_map_to_stable_codes() {
        let cases = [
            ("NotAuthorizedException", NOT_AUTHORIZED),
            ("RefreshTokenReuseException", NOT_AUTHORIZED),
            ("UserNotFoundException", USER_NOT_FOUND),
            ("UserNotConfirmedException", USER_NOT_CONFIRMED),
            ("PasswordResetRequiredException", PASSWORD_RESET_REQUIRED),
            ("TooManyRequestsException", TOO_MANY_REQUESTS),
            ("LimitExceededException", TOO_MANY_REQUESTS),
            ("TooManyFailedAttemptsException", TOO_MANY_REQUESTS),
            ("InvalidParameterException", INVALID_PARAMETER),
            ("ResourceNotFoundException", RESOURCE_NOT_FOUND),
            ("InternalErrorException", INTERNAL_ERROR),
            (
                "com.amazonaws.cognito.identity.idp.model#NotAuthorizedException",
                NOT_AUTHORIZED,
            ),
            (
                "NotAuthorizedException:http://internal.amazon.com/coral/",
                NOT_AUTHORIZED,
            ),
        ];
        for (wire, code) in cases {
            let error = wire_error(400, Some(wire));
            assert_eq!(error.code, code, "{wire}");
        }
    }

    #[test]
    fn unknown_types_fall_back_by_status_and_name_the_type() {
        assert_eq!(wire_error(503, None).code, INTERNAL_ERROR);
        let odd = wire_error(400, Some("SomethingNewException"));
        assert_eq!(odd.code, REQUEST_FAILED);
        assert!(odd.message.contains("SomethingNewException"));
    }

    #[test]
    fn only_lost_session_codes_sign_the_user_out() {
        assert!(is_session_lost(NOT_AUTHORIZED));
        assert!(is_session_lost(USER_NOT_FOUND));
        assert!(is_session_lost(RESOURCE_NOT_FOUND));
        assert!(!is_session_lost(TOO_MANY_REQUESTS));
        assert!(!is_session_lost("core/network"));
    }
}
