import { Storage } from "nsh";

import { AmplifyError } from "../core/error";
import { AUTH_CODES } from "./error";

/** A failed `set` must keep the old value and a failed `remove` must throw:
 * sign-out relies on it to never leave a refresh token behind silently. */
export interface KeyValueStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  remove(key: string): Promise<void>;
}

export class MemoryStore implements KeyValueStore {
  private readonly entries = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.entries.get(key) ?? null;
  }

  async set(key: string, value: string): Promise<void> {
    this.entries.set(key, value);
  }

  async remove(key: string): Promise<void> {
    this.entries.delete(key);
  }
}

/** The engine's persistent `Storage` (`localStorage` on the web). */
export class StorageStore implements KeyValueStore {
  async get(key: string): Promise<string | null> {
    try {
      return await Storage.getItem(key);
    } catch {
      return null;
    }
  }

  async set(key: string, value: string): Promise<void> {
    try {
      await Storage.setItem(key, value);
    } catch {
      throw storeFailed("the device refused to store the value");
    }
  }

  // Read back to confirm: a blocked store can drop a removal without a word.
  async remove(key: string): Promise<void> {
    let left: string | null;
    try {
      await Storage.removeItem(key);
      left = await Storage.getItem(key);
    } catch {
      throw storeFailed("the device refused to remove the value");
    }
    if (left !== null) throw storeFailed("the device kept a value it was told to remove");
  }
}

export function storeFailed(message: string): AmplifyError {
  return new AmplifyError(AUTH_CODES.storeFailed, message);
}

export function sessionKey(clientId: string): string {
  return `nsh.amplify.auth.${clientId}.session`;
}

export function guestIdentityKey(clientId: string): string {
  return `nsh.amplify.auth.${clientId}.guestIdentityId`;
}

export interface StoredSession {
  username: string;
  userId: string;
  accessToken: string;
  idToken: string;
  refreshToken: string;
  expiresAtMs: number;
  identityId: string | null;
}

export function encodeSession(session: StoredSession): string {
  return JSON.stringify({
    v: 1,
    username: session.username,
    userId: session.userId,
    accessToken: session.accessToken,
    idToken: session.idToken,
    refreshToken: session.refreshToken,
    expiresAtMs: session.expiresAtMs,
    identityId: session.identityId,
  });
}

export function decodeSession(text: string): StoredSession | null {
  let record: Record<string, unknown>;
  try {
    record = JSON.parse(text);
  } catch {
    return null;
  }
  if (record === null || typeof record !== "object" || record.v !== 1) return null;
  const string = (name: string) => (typeof record[name] === "string" ? (record[name] as string) : null);
  const [username, userId, accessToken, idToken, refreshToken] = [
    "username",
    "userId",
    "accessToken",
    "idToken",
    "refreshToken",
  ].map(string);
  const expiresAtMs = record.expiresAtMs;
  if (
    username === null ||
    userId === null ||
    accessToken === null ||
    idToken === null ||
    refreshToken === null ||
    typeof expiresAtMs !== "number" ||
    !Number.isInteger(expiresAtMs)
  ) {
    return null;
  }
  return { username, userId, accessToken, idToken, refreshToken, expiresAtMs, identityId: string("identityId") };
}
