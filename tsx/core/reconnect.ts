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

export function reconnectPolicy(reconnect: ReconnectOptions | false | undefined): Required<ReconnectOptions> | null {
  if (reconnect === false) return null;
  return {
    attempts: reconnect?.attempts ?? RECONNECT_DEFAULTS.attempts,
    baseDelayMs: reconnect?.baseDelayMs ?? RECONNECT_DEFAULTS.baseDelayMs,
    maxDelayMs: reconnect?.maxDelayMs ?? RECONNECT_DEFAULTS.maxDelayMs,
  };
}
