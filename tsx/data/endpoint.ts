import { base64Encode, utf8 } from "../core/bytes";
import { AmplifyError } from "../core/error";
import { type Authorization, headerObject } from "./auth";
import { DATA_CODES } from "./error";

export const PROTOCOL = "graphql-ws";

// Where the handshake authorization travels. Both work in browsers; neither uses headers.
export type ConnectAuthTransport = "subprotocol" | "query";

export interface RealtimeEndpoint {
  graphqlUrl: string;
  realtimeUrl: string;
  // The GraphQL API's authority, which the handshake authorization names.
  host: string;
}

// A WebSocket handshake: a URL and subprotocols, never custom headers.
export interface SocketRequest {
  url: string;
  protocols: string[];
}

// `https://x.appsync-api.r.amazonaws.com/graphql` maps to `wss://x.appsync-realtime-api...`;
// a custom domain's Real-Time endpoint lives under `/graphql/realtime`.
export function realtimeEndpoint(graphqlUrl: string): RealtimeEndpoint {
  let parsed: URL;
  try {
    parsed = new URL(graphqlUrl);
  } catch {
    throw invalid(graphqlUrl);
  }
  const scheme =
    parsed.protocol === "https:" ? "wss" : parsed.protocol === "http:" ? "ws" : null;
  if (!scheme || !parsed.host) throw invalid(graphqlUrl);
  const host = parsed.host;
  const path = parsed.pathname.replace(/\/+$/, "");
  const appsync =
    host.includes(".appsync-api.") && (host.endsWith(".amazonaws.com") || host.endsWith(".amazonaws.com.cn"));
  const realtimeUrl = appsync
    ? `${scheme}://${host.replace(".appsync-api.", ".appsync-realtime-api.")}${path}`
    : `${scheme}://${host}${path}/realtime`;
  return { graphqlUrl: `${parsed.protocol}//${host}${path}`, realtimeUrl, host };
}

function invalid(url: string): AmplifyError {
  return new AmplifyError(DATA_CODES.invalidEndpoint, `\`${url}\` is not an http(s) GraphQL endpoint`);
}

export function connectRequest(
  endpoint: RealtimeEndpoint,
  auth: Authorization,
  transport: ConnectAuthTransport,
  unixMs: number,
): SocketRequest {
  const header = handshakeJson(
    headerObject(auth, endpoint.host, `${endpoint.graphqlUrl}/connect`, "{}", unixMs),
  );
  if (transport === "query") {
    return {
      url: `${endpoint.realtimeUrl}?header=${base64Encode(utf8(header))}&payload=e30=`,
      protocols: [PROTOCOL],
    };
  }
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
