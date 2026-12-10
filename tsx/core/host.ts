import { host } from "nsh";

import { AmplifyError, CORE_CODES, toAmplifyError } from "./error";

export interface HostChannel {
  call(name: string, args: unknown): Promise<unknown>;
  post(name: string, args: unknown): void;
}

export interface AmplifyHost {
  available(): boolean;
  call(name: string, args?: unknown): Promise<unknown>;
  post(name: string, args?: unknown): void;
}

export class NativeHost implements AmplifyHost {
  private readonly channel: HostChannel;

  constructor(channel: HostChannel = host) {
    this.channel = channel;
  }

  available(): boolean {
    return true;
  }

  async call(name: string, args?: unknown): Promise<unknown> {
    try {
      return await this.channel.call(name, args ?? null);
    } catch (error) {
      throw toAmplifyError(error);
    }
  }

  post(name: string, args?: unknown): void {
    try {
      this.channel.post(name, args ?? null);
    } catch (error) {
      throw toAmplifyError(error);
    }
  }
}

export class PureHost implements AmplifyHost {
  available(): boolean {
    return false;
  }

  call(name: string): Promise<never> {
    return Promise.reject(unavailable(name));
  }

  post(name: string): void {
    throw unavailable(name);
  }
}

function unavailable(name: string): AmplifyError {
  return new AmplifyError(
    CORE_CODES.unavailable,
    `no host answers \`${name}\` in the pure tier; use the product's fetch transport`,
    "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM",
  );
}

export function createHost(): AmplifyHost {
  return host.available() ? new NativeHost() : new PureHost();
}
