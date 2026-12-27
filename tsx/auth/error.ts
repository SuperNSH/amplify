import { AmplifyError } from "../core/error";

export const AUTH_CODES = {
  notConfigured: "auth/not-configured",
  invalidArgument: "auth/invalid-argument",
  alreadySignedIn: "auth/already-signed-in",
  noCurrentUser: "auth/no-current-user",
  unsupportedChallenge: "auth/unsupported-challenge",
  invalidResponse: "auth/invalid-response",
  notAuthorized: "auth/not-authorized",
  userNotFound: "auth/user-not-found",
  userNotConfirmed: "auth/user-not-confirmed",
  passwordResetRequired: "auth/password-reset-required",
  tooManyRequests: "auth/too-many-requests",
  invalidParameter: "auth/invalid-parameter",
  resourceNotFound: "auth/resource-not-found",
  internalError: "auth/internal-error",
  requestFailed: "auth/request-failed",
  storeFailed: "auth/store-failed",
  challengeRequired: "auth/challenge-required",
  noPendingSignIn: "auth/no-pending-sign-in",
  codeMismatch: "auth/code-mismatch",
  codeExpired: "auth/code-expired",
  codeDeliveryFailed: "auth/code-delivery-failed",
  usernameExists: "auth/username-exists",
  aliasExists: "auth/alias-exists",
  invalidPassword: "auth/invalid-password",
  oauthFailed: "auth/oauth-failed",
  oauthStateMismatch: "auth/oauth-state-mismatch",
} as const;

/** A refresh that fails with one of these means the session is gone server-side
 * (a revoked token, a deleted user, or a deleted pool or app client). */
export function isSessionLost(code: string): boolean {
  return (
    code === AUTH_CODES.notAuthorized || code === AUTH_CODES.userNotFound || code === AUTH_CODES.resourceNotFound
  );
}

/** Maps a Cognito `__type` (`NotAuthorizedException`, optionally namespaced with `#`).
 * Cognito's own message is dropped: it can echo the username. */
export function wireError(status: number, wireType: string | null): AmplifyError {
  let wire = wireType;
  if (wire !== null) {
    wire = wire.slice(wire.lastIndexOf("#") + 1).split(":")[0].trim();
    if (wire === "") wire = null;
  }
  const [code, human] = ((): [string, string] => {
    switch (wire) {
      case "NotAuthorizedException":
      case "RefreshTokenReuseException":
        return [AUTH_CODES.notAuthorized, "Cognito refused the credentials or token"];
      case "UserNotFoundException":
        return [AUTH_CODES.userNotFound, "no such user in the pool"];
      case "UserNotConfirmedException":
        return [AUTH_CODES.userNotConfirmed, "the user has not confirmed sign-up"];
      case "PasswordResetRequiredException":
        return [AUTH_CODES.passwordResetRequired, "the user must reset the password first"];
      case "TooManyRequestsException":
      case "LimitExceededException":
      case "TooManyFailedAttemptsException":
        return [AUTH_CODES.tooManyRequests, "too many requests; try again later"];
      case "InvalidParameterException":
        return [AUTH_CODES.invalidParameter, "Cognito rejected a request parameter"];
      case "ResourceNotFoundException":
        return [AUTH_CODES.resourceNotFound, "the pool, client or identity does not exist"];
      case "InternalErrorException":
        return [AUTH_CODES.internalError, "Cognito failed internally"];
      case "CodeMismatchException":
      case "EnableSoftwareTokenMFAException":
        return [AUTH_CODES.codeMismatch, "the code is wrong"];
      case "ExpiredCodeException":
        return [AUTH_CODES.codeExpired, "the code has expired"];
      case "CodeDeliveryFailureException":
        return [AUTH_CODES.codeDeliveryFailed, "Cognito could not send the code"];
      case "UsernameExistsException":
        return [AUTH_CODES.usernameExists, "the username is taken"];
      case "AliasExistsException":
        return [AUTH_CODES.aliasExists, "the email or phone number is already in use"];
      case "InvalidPasswordException":
        return [AUTH_CODES.invalidPassword, "the password does not meet the pool's policy"];
      default:
        if (status >= 500) return [AUTH_CODES.internalError, "Cognito failed internally"];
        return [AUTH_CODES.requestFailed, "Cognito refused the request"];
    }
  })();
  return new AmplifyError(code, `${human} (${wire ?? "no error type"}, HTTP ${status})`);
}
