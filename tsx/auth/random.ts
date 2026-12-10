import { AmplifyError, CORE_CODES } from "../core/error";

export interface RandomSource {
  fill(bytes: Uint8Array<ArrayBuffer>): void;
}

/** Web Crypto's generator, which every nsh runtime provides. */
export class SystemRandom implements RandomSource {
  fill(bytes: Uint8Array<ArrayBuffer>): void {
    try {
      crypto.getRandomValues(bytes);
    } catch {
      throw new AmplifyError(CORE_CODES.unavailable, "the platform gave no random bytes");
    }
  }
}
