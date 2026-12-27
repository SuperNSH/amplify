import { AmplifyError } from "../core/error";
import { CANCELED, PAUSED } from "./wire";

export class CancelToken {
  private state: "paused" | "canceled" | null = null;
  private readonly listeners = new Set<() => void>();

  cancel(): void {
    this.stop("canceled");
  }

  /** Stops like cancel, but keeps the partial download or the multipart upload for a later call. */
  pause(): void {
    if (this.state === null) this.stop("paused");
  }

  get isCancelled(): boolean {
    return this.state === "canceled";
  }

  get isPaused(): boolean {
    return this.state === "paused";
  }

  check(key: string): void {
    const error = this.error(key);
    if (error !== null) throw error;
  }

  /** `work`, or the stop error as soon as the token stops; `abort` then fires. */
  async race<T>(key: string, work: (signal: AbortSignal) => Promise<T>): Promise<T> {
    this.check(key);
    const controller = new AbortController();
    let listener = () => {};
    const stopped = new Promise<never>((_, reject) => {
      listener = () => {
        controller.abort();
        reject(this.error(key));
      };
    });
    this.listeners.add(listener);
    try {
      return await Promise.race([work(controller.signal), stopped]);
    } finally {
      this.listeners.delete(listener);
    }
  }

  private stop(state: "paused" | "canceled"): void {
    this.state = state;
    for (const listener of [...this.listeners]) listener();
  }

  private error(key: string): AmplifyError | null {
    if (this.state === null) return null;
    return this.state === "paused"
      ? new AmplifyError(PAUSED, `the transfer of ${key} was paused`)
      : new AmplifyError(CANCELED, `the transfer of ${key} was canceled`);
  }
}
