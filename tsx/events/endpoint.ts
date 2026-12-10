import { base64Encode, utf8 } from "../core/bytes";
import { AmplifyError } from "../core/error";
import { type Authorization, headerObject } from "./auth";
import { EVENTS_CODES } from "./error";

export const PROTOCOL = "aws-appsync-event-ws";

export interface EventsEndpoint {
  // `https://.../event`: the HTTP publish URL and the URL every IAM signature covers.
  httpUrl: string;
  realtimeUrl: string;
  // The Events API's authority, which every authorization object names.
  host: string;
}

// A WebSocket handshake: a URL and subprotocols, never custom headers.
export interface SocketRequest {
  url: string;
  protocols: string[];
}

// `https://x.appsync-api.r.amazonaws.com/event` maps to
// `wss://x.appsync-realtime-api.r.amazonaws.com/event/realtime`; custom domains keep their host.
export function eventsEndpoint(httpUrl: string): EventsEndpoint {
  let parsed: URL;
  try {
    parsed = new URL(httpUrl);
  } catch {
    throw invalid(httpUrl);
  }
  const scheme =
    parsed.protocol === "https:" ? "wss" : parsed.protocol === "http:" ? "ws" : null;
  if (!scheme || !parsed.host) throw invalid(httpUrl);
  const host = parsed.host;
  const path = parsed.pathname.replace(/\/+$/, "");
  const appsync =
    host.includes(".appsync-api.") && (host.endsWith(".amazonaws.com") || host.endsWith(".amazonaws.com.cn"));
  const realtimeHost = appsync ? host.replace(".appsync-api.", ".appsync-realtime-api.") : host;
  return {
    httpUrl: `${parsed.protocol}//${host}${path}`,
    realtimeUrl: `${scheme}://${realtimeHost}${path}/realtime`,
    host,
  };
}

function invalid(url: string): AmplifyError {
  return new AmplifyError(EVENTS_CODES.invalidEndpoint, `\`${url}\` is not an http(s) Events endpoint`);
}

// Events authenticates the handshake only through the `header-<base64url-no-pad>` subprotocol.
export function connectRequest(
  endpoint: EventsEndpoint,
  auth: Authorization,
  unixMs: number,
): SocketRequest {
  const header = handshakeJson(headerObject(auth, endpoint.host, endpoint.httpUrl, "{}", unixMs));
  return {
    url: endpoint.realtimeUrl,
    protocols: [PROTOCOL, `header-${base64Encode(utf8(header), true)}`],
  };
}

// Keys in byte order, so TSX and Rust build byte-identical handshakes.
function handshakeJson(object: Record<string, string>): string {
  const sorted: Record<string, string> = {};
  for (const key of Object.keys(object).sort()) sorted[key] = object[key];
  return JSON.stringify(sorted);
}
