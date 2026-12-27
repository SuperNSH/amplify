import { Storage } from "nsh";
import { NativeSecureStore } from "nsh-amplify-auth/native";

import { AmplifyError, CORE_CODES, toAmplifyError } from "../core/error";
import type { AmplifyHost } from "../core/host";
import { withTimeout } from "../core/transport";
import { AUTH_CODES } from "./error";

const STORE_TIMEOUT_MS = 60_000;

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
export class EngineStore implements KeyValueStore {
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

export class SecureStore implements KeyValueStore {
  private native: NativeSecureStore | null = null;

  /** False where the platform has no secret store (the web). A locked store still counts. */
  async available(): Promise<boolean> {
    try {
      await this.get("nsh.amplify.auth.probe");
      return true;
    } catch (thrown) {
      return toAmplifyError(thrown).code !== CORE_CODES.unavailable;
    }
  }

  get(key: string): Promise<string | null> {
    return this.run(async (native) => (await native.read(key)) ?? null);
  }

  set(key: string, value: string): Promise<void> {
    return this.run((native) => native.write(key, value));
  }

  remove(key: string): Promise<void> {
    return this.run((native) => native.delete(key));
  }

  private async run<T>(work: (native: NativeSecureStore) => Promise<T>): Promise<T> {
    try {
      this.native ??= new NativeSecureStore();
      return await withTimeout(Promise.resolve(work(this.native)), STORE_TIMEOUT_MS);
    } catch (thrown) {
      const error = toAmplifyError(thrown);
      if (error.code === CORE_CODES.unavailable) throw error;
      throw new AmplifyError(AUTH_CODES.storeFailed, "the secure store failed", error.nativeCode ?? error.code);
    }
  }
}

export class HostStore implements KeyValueStore {
  constructor(private readonly host: AmplifyHost) {}

  async get(key: string): Promise<string | null> {
    const reply = (await this.call("secureStorage.read", { key })) as { value?: unknown } | null;
    return typeof reply?.value === "string" ? reply.value : null;
  }

  async set(key: string, value: string): Promise<void> {
    await this.call("secureStorage.write", { key, value });
  }

  async remove(key: string): Promise<void> {
    await this.call("secureStorage.delete", { key });
  }

  private call(name: string, args: Record<string, unknown>): Promise<unknown> {
    const options = {
      ios: { accessibility: "firstUnlockThisDevice" },
      macos: { accessibility: "firstUnlockThisDevice" },
      android: null,
    };
    return withTimeout(this.host.call(name, { ...args, options }), STORE_TIMEOUT_MS);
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

export function deviceKey(clientId: string, user: string): string {
  return `nsh.amplify.auth.${clientId}.${user}.device`;
}

export function redirectKey(clientId: string): string {
  return `nsh.amplify.auth.${clientId}.redirect`;
}

export function signedInMarker(username: string, userId: string): string {
  return JSON.stringify({ v: 1, secure: true, username, userId });
}

function parseRecord(text: string): Record<string, unknown> | null {
  try {
    const record = JSON.parse(text);
    return record !== null && typeof record === "object" ? record : null;
  } catch {
    return null;
  }
}

export function readMarker(text: string): { username: string; userId: string } | null {
  const record = parseRecord(text);
  if (record === null || record.v !== 1 || record.secure !== true) return null;
  const { username, userId } = record;
  return typeof username === "string" && typeof userId === "string" ? { username, userId } : null;
}

export interface Device {
  key: string;
  groupKey: string;
  password: string;
}

export function encodeDevice(device: Device): string {
  return JSON.stringify({
    v: 1,
    deviceKey: device.key,
    deviceGroupKey: device.groupKey,
    devicePassword: device.password,
  });
}

export function decodeDevice(text: string): Device | null {
  const record = parseRecord(text);
  const { deviceKey: key, deviceGroupKey: groupKey, devicePassword: password } = record ?? {};
  return typeof key === "string" && typeof groupKey === "string" && typeof password === "string"
    ? { key, groupKey, password }
    : null;
}

export interface StoredSession {
  username: string;
  userId: string;
  accessToken: string;
  idToken: string;
  refreshToken: string;
  expiresAtMs: number;
  identityId: string | null;
  deviceKey?: string;
  oauth?: boolean;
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
    deviceKey: session.deviceKey,
    oauth: session.oauth ? true : undefined,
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
  const session: StoredSession = {
    username,
    userId,
    accessToken,
    idToken,
    refreshToken,
    expiresAtMs,
    identityId: string("identityId"),
  };
  const device = string("deviceKey");
  if (device !== null) session.deviceKey = device;
  if (record.oauth === true) session.oauth = true;
  return session;
}
