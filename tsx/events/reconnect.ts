import type { AmplifyError } from "../core/error";
import { EVENTS_CODES } from "./error";

export interface ReconnectOptions {
  attempts?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
}

export const RECONNECT_DEFAULTS = { attempts: 10, baseDelayMs: 1_000, maxDelayMs: 30_000 } as const;

export function backoffMs(attempt: number, policy: Required<ReconnectOptions>, random: number): number {
  const ceiling = Math.min(policy.maxDelayMs, policy.baseDelayMs * 2 ** (attempt - 1));
  return ceiling * (0.5 + 0.5 * random);
}

export function isConnectionLoss(error: AmplifyError): boolean {
  return error.code === EVENTS_CODES.connectionLost || error.code === EVENTS_CODES.timeout;
}
