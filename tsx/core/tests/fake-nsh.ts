// Stands in for the "nsh" runtime module; tests flip the flags to make the device misbehave.
import { mock } from "bun:test";

export const device = {
  items: new Map<string, string>(),
  refuseSet: false,
  refuseRemove: false,
  dropRemove: false,
};

export const hostChannel = {
  available: () => true,
  call: async (_name: string, _args: unknown): Promise<unknown> => null,
  post: (_name: string, _args: unknown): void => undefined,
};

function signal<T>(initial: T) {
  let value = initial;
  const read = () => value;
  read.get = () => value;
  read.set = (next: T) => {
    value = next;
  };
  return read;
}

const Storage = {
  async getItem(key: string): Promise<string | null> {
    return device.items.get(key) ?? null;
  },
  async setItem(key: string, value: string): Promise<void> {
    if (device.refuseSet) throw new Error("QuotaExceededError");
    device.items.set(key, value);
  },
  async removeItem(key: string): Promise<void> {
    if (device.refuseRemove) throw new Error("SecurityError");
    if (!device.dropRemove) device.items.delete(key);
  },
};

export const browser = {
  opened: [] as string[],
  listeners: new Set<(event: { url: string }) => void>(),
};

export const keychain = {
  available: false,
  locked: false,
  items: new Map<string, string>(),
};

async function openUrl(url: string): Promise<{ opened: boolean }> {
  browser.opened.push(url);
  return { opened: true };
}

const UrlScheme = {
  on(_event: string, listener: (event: { url: string }) => void): () => void {
    browser.listeners.add(listener);
    return () => {
      browser.listeners.delete(listener);
    };
  },
};

function ready(): void {
  if (!keychain.available) {
    throw Object.assign(new Error("no secret store"), { code: "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM" });
  }
  if (keychain.locked) throw Object.assign(new Error("locked"), { code: "ERR_SECURE_STORAGE_LOCKED" });
}

class NativeSecureStore {
  async read(key: string): Promise<string | null> {
    ready();
    return keychain.items.get(key) ?? null;
  }
  async write(key: string, value: string): Promise<void> {
    ready();
    keychain.items.set(key, value);
  }
  async delete(key: string): Promise<void> {
    ready();
    keychain.items.delete(key);
  }
}

class NativeFiles {
  async size(): Promise<number> {
    throw Object.assign(new Error("no file paths"), { code: "core/unavailable" });
  }
}

mock.module("nsh", () => ({ signal, Storage, host: hostChannel, openUrl, UrlScheme }));
mock.module("nsh-amplify-storage/native", () => ({ NativeFiles }));
mock.module("nsh-amplify-auth/native", () => ({ NativeSecureStore }));

export function resetDevice(): void {
  device.items.clear();
  device.refuseSet = false;
  device.refuseRemove = false;
  device.dropRemove = false;
  keychain.available = false;
  keychain.locked = false;
  keychain.items.clear();
  browser.opened.length = 0;
  browser.listeners.clear();
}
