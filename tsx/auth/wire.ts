import { base64Decode, utf8Decode } from "../core/bytes";
import { AmplifyError } from "../core/error";
import type { HttpRequest } from "../core/transport";
import { AUTH_CODES } from "./error";

export const USER_POOLS_TARGET = "AWSCognitoIdentityProviderService";
export const IDENTITY_TARGET = "AWSCognitoIdentityService";

// Cognito caps access and ID tokens at one day; anything larger is a broken reply.
const MAX_EXPIRES_IN_SECS = 86_400;

/** The DNS suffix of the region's AWS partition. */
export function awsDomain(region: string): string {
  return region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
}

/** The identity-pool `Logins` key for a user pool. */
export function userPoolProvider(region: string, userPoolId: string): string {
  return `cognito-idp.${region}.${awsDomain(region)}/${userPoolId}`;
}

/** A Cognito JSON-RPC call. No Host, Content-Length or credentials mode: browsers own those. */
function cognitoRequest(service: string, region: string, target: string, action: string, body: unknown): HttpRequest {
  return {
    method: "POST",
    url: `https://${service}.${region}.${awsDomain(region)}/`,
    headers: [
      ["Content-Type", "application/x-amz-json-1.1"],
      ["X-Amz-Target", `${target}.${action}`],
      ["Cache-Control", "no-store"],
    ],
    body: JSON.stringify(body),
  };
}

export function userPoolsRequest(region: string, action: string, body: unknown): HttpRequest {
  return cognitoRequest("cognito-idp", region, USER_POOLS_TARGET, action, body);
}

export function identityRequest(region: string, action: string, body: unknown): HttpRequest {
  return cognitoRequest("cognito-identity", region, IDENTITY_TARGET, action, body);
}

export interface WireTokens {
  accessToken: string;
  idToken: string;
  refreshToken: string | null;
  expiresInSecs: number;
}

export function authenticationResult(reply: unknown): WireTokens {
  const result = (reply as { AuthenticationResult?: Record<string, unknown> } | null)?.AuthenticationResult;
  if (result === undefined || result === null || typeof result !== "object") throw missing("AuthenticationResult");
  const string = (name: string) => (typeof result[name] === "string" ? (result[name] as string) : null);
  const accessToken = string("AccessToken");
  if (accessToken === null) throw missing("AccessToken");
  const idToken = string("IdToken");
  if (idToken === null) throw missing("IdToken");
  const expiresIn = result.ExpiresIn;
  if (typeof expiresIn !== "number" || !Number.isInteger(expiresIn) || expiresIn <= 0 || expiresIn > MAX_EXPIRES_IN_SECS) {
    throw missing("ExpiresIn");
  }
  return { accessToken, idToken, refreshToken: string("RefreshToken") || null, expiresInSecs: expiresIn };
}

export function requiredString(value: unknown, name: string): string {
  const field = (value as Record<string, unknown> | null)?.[name];
  if (typeof field !== "string" || field === "") throw missing(name);
  return field;
}

export function missing(field: string): AmplifyError {
  return new AmplifyError(AUTH_CODES.invalidResponse, `the reply has no usable ${field}`);
}

/** The claims of a JWT, unverified: Cognito signed it and only the server checks it. */
export function jwtClaims(token: string): Record<string, unknown> | null {
  const payload = token.split(".")[1];
  if (payload === undefined) return null;
  const bytes = base64Decode(payload);
  if (bytes === null) return null;
  try {
    const claims = JSON.parse(utf8Decode(bytes));
    return claims !== null && typeof claims === "object" ? claims : null;
  } catch {
    return null;
  }
}
