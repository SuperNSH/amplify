import { NativeFiles } from "nsh-amplify-storage/native";

import { AmplifyError, CORE_CODES, toAmplifyError } from "../core/error";
import { FILE_ERROR } from "./wire";

export interface FileSystem {
  size(path: string): Promise<number>;
  read(path: string, start: number, end: number): Promise<Uint8Array>;
  /** Bytes of `destination` already on disk for this ETag, after preparing the partial file. */
  resumePoint(destination: string, etag: string | null, size: number): Promise<number>;
  append(destination: string, bytes: Uint8Array): Promise<void>;
  finish(destination: string): Promise<void>;
  discard(destination: string): Promise<void>;
}

export class NativeFileSystem implements FileSystem {
  private native: NativeFiles | null = null;

  size(path: string): Promise<number> {
    return this.run((files) => files.size(path));
  }

  read(path: string, start: number, end: number): Promise<Uint8Array> {
    return this.run((files) => files.read(path, start, end));
  }

  resumePoint(destination: string, etag: string | null, size: number): Promise<number> {
    return this.run((files) => files.resumePoint(destination, etag, size));
  }

  append(destination: string, bytes: Uint8Array): Promise<void> {
    return this.run((files) => files.append(destination, bytes));
  }

  finish(destination: string): Promise<void> {
    return this.run((files) => files.finish(destination));
  }

  discard(destination: string): Promise<void> {
    return this.run((files) => files.discard(destination));
  }

  private async run<T>(work: (files: NativeFiles) => Promise<T>): Promise<T> {
    try {
      this.native ??= new NativeFiles();
      return await work(this.native);
    } catch (thrown) {
      const error = toAmplifyError(thrown);
      if (error.code === CORE_CODES.unavailable || error.code === CORE_CODES.accessDenied) throw error;
      throw new AmplifyError(FILE_ERROR, error.message);
    }
  }
}
