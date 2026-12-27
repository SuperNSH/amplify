import { openUrl, UrlScheme } from "nsh";

import { base64Encode, utf8 } from "../core/bytes";
import type { AuthOutputs } from "../core/config";
import { sha256 } from "../core/crypto";
import { AmplifyError } from "../core/error";
import { AUTH_CODES } from "./error";

export const REDIRECT_TIMEOUT_MS = 300_000;
export const PENDING_LIFETIME_MS = 10 * 60 * 1000;

export interface Browser {
  open(url: string): Promise<boolean>;
  onRedirect(listener: (url: string) => void): () => void;
}

export class NshBrowser implements Browser {
  async open(url: string): Promise<boolean> {
    return (await openUrl(url)).opened;
  }

  onRedirect(listener: (url: string) => void): () => void {
    return UrlScheme.on("open", ({ url }: { url: string }) => listener(url));
  }
}

export interface SignInWithRedirectOptions {
  provider?: string;
  redirectUri?: string;
  scopes?: string[];
  timeoutMs?: number;
}

const PROVIDERS: Record<string, string> = {
  GOOGLE: "Google",
  FACEBOOK: "Facebook",
  LOGIN_WITH_AMAZON: "LoginWithAmazon",
  SIGN_IN_WITH_APPLE: "SignInWithApple",
};

export function providerName(provider: string): string {
  return PROVIDERS[provider] ?? provider;
}

export function codeChallenge(verifier: string): string {
  return base64Encode(sha256(utf8(verifier)), true);
}

const encode = (value: string) =>
  encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

export function form(pairs: [string, string][]): string {
  return pairs.map(([name, value]) => `${name}=${encode(value)}`).join("&");
}

function decode(value: string): string {
  const spaced = value.replace(/\+/g, " ");
  try {
    return decodeURIComponent(spaced);
  } catch {
    return spaced;
  }
}

export function redirectParams(url: string, redirectUri: string): Map<string, string> | null {
  const base = redirectUri.replace(/\/+$/, "");
  if (!url.startsWith(base)) return null;
  const rest = url.slice(base.length).replace(/^\//, "");
  if (!rest.startsWith("?")) return null;
  const out = new Map<string, string>();
  for (const pair of rest.slice(1).split("#")[0].split("&")) {
    const at = pair.indexOf("=");
    if (at < 0) continue;
    const name = decode(pair.slice(0, at));
    if (!out.has(name)) out.set(name, decode(pair.slice(at + 1)));
  }
  return out;
}

export function pickRedirect(uris: string[], web: boolean): string {
  const picked = uris.find((uri) => /^https?:/.test(uri) === web) ?? uris[0];
  if (picked === undefined) {
    throw new AmplifyError(AUTH_CODES.notConfigured, "amplify_outputs lists no redirect URI");
  }
  return picked;
}

export function isWeb(): boolean {
  return typeof (globalThis as { document?: unknown }).document !== "undefined";
}

export function logoutUrl(config: AuthOutputs): string | null {
  const oauth = config.oauth;
  if (oauth === null || oauth.redirectSignOutUri.length === 0) return null;
  const query = form([
    ["client_id", config.userPoolClientId],
    ["logout_uri", pickRedirect(oauth.redirectSignOutUri, isWeb())],
  ]);
  return `https://${oauth.domain}/logout?${query}`;
}
