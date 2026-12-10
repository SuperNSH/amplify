import { AmplifyError } from "../core/error";
import { type AwsCredentials, signRequest } from "../core/sigv4";
import { EVENTS_CODES } from "./error";

const SERVICE = "appsync";
const JSON_TYPE = "application/json";
// AppSync rebuilds the canonical request from these exact header values.
const IAM_ACCEPT = "application/json, text/javascript";
const IAM_CONTENT_ENCODING = "amz-1.0";
const IAM_CONTENT_TYPE = "application/json; charset=UTF-8";

export type AuthMode =
  | "API_KEY"
  | "AMAZON_COGNITO_USER_POOLS"
  | "AWS_IAM"
  | "AWS_LAMBDA"
  | "OPENID_CONNECT";

const MODES: readonly AuthMode[] = [
  "API_KEY",
  "AMAZON_COGNITO_USER_POOLS",
  "AWS_IAM",
  "AWS_LAMBDA",
  "OPENID_CONNECT",
];

// Tokens are sent raw, without a `Bearer` prefix.
export type Authorization =
  | { mode: "API_KEY"; apiKey: string }
  | { mode: "AMAZON_COGNITO_USER_POOLS"; token: string }
  | { mode: "OPENID_CONNECT"; token: string }
  | { mode: "AWS_LAMBDA"; token: string }
  | { mode: "AWS_IAM"; credentials: AwsCredentials; region: string };

export function parseAuthMode(value: string): AuthMode {
  if ((MODES as readonly string[]).includes(value)) return value as AuthMode;
  throw new AmplifyError(EVENTS_CODES.invalidAuthMode, `unknown authorization type \`${value}\``);
}

function secret(auth: Authorization): string | null {
  if (auth.mode === "AWS_IAM") {
    if (!auth.credentials.accessKeyId || !auth.credentials.secretAccessKey) throw missing(auth.mode);
    return null;
  }
  const value = auth.mode === "API_KEY" ? auth.apiKey : auth.token;
  if (!value) throw missing(auth.mode);
  return value;
}

function missing(mode: AuthMode): AmplifyError {
  return new AmplifyError(EVENTS_CODES.missingCredentials, `${mode} needs a non-empty credential`);
}

function sign(
  auth: Extract<Authorization, { mode: "AWS_IAM" }>,
  url: string,
  headers: [string, string][],
  body: string,
  unixMs: number,
) {
  return signRequest(auth.credentials, {
    method: "POST",
    url,
    region: auth.region,
    service: SERVICE,
    headers,
    payload: body,
    unixMs,
  });
}

// Headers for an HTTPS POST to `/event` of `body` to `url`. Never `Host` or `Content-Length`.
export function httpHeaders(
  auth: Authorization,
  url: string,
  body: string,
  unixMs: number,
): [string, string][] {
  const headers: [string, string][] = [
    ["accept", JSON_TYPE],
    ["content-type", JSON_TYPE],
  ];
  const value = secret(auth);
  if (auth.mode === "API_KEY") return [...headers, ["x-api-key", value as string]];
  if (auth.mode !== "AWS_IAM") return [...headers, ["authorization", value as string]];
  const signed = sign(auth, url, headers, body, unixMs);
  headers.push(["x-amz-date", signed.amzDate]);
  if (signed.securityToken) headers.push(["x-amz-security-token", signed.securityToken]);
  headers.push(["authorization", signed.authorization]);
  return headers;
}

// The authorization object a socket handshake or frame carries. IAM signs a POST of
// `body` to `signUrl`.
export function headerObject(
  auth: Authorization,
  host: string,
  signUrl: string,
  body: string,
  unixMs: number,
): Record<string, string> {
  const value = secret(auth);
  if (auth.mode === "API_KEY") return { host, "x-api-key": value as string };
  if (auth.mode !== "AWS_IAM") return { Authorization: value as string, host };
  const headers: [string, string][] = [
    ["accept", IAM_ACCEPT],
    ["content-encoding", IAM_CONTENT_ENCODING],
    ["content-type", IAM_CONTENT_TYPE],
  ];
  const signed = sign(auth, signUrl, headers, body, unixMs);
  const object: Record<string, string> = Object.fromEntries(headers);
  object.host = signed.host;
  object["x-amz-date"] = signed.amzDate;
  if (signed.securityToken) object["X-Amz-Security-Token"] = signed.securityToken;
  object.Authorization = signed.authorization;
  return object;
}
