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

mock.module("nsh", () => ({ signal, Storage, host: hostChannel }));

export function resetDevice(): void {
  device.items.clear();
  device.refuseSet = false;
  device.refuseRemove = false;
  device.dropRemove = false;
}
