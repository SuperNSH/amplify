import type { AmplifyError } from "../core/error";
import { EVENTS_CODES } from "./error";

export { backoffMs, RECONNECT_DEFAULTS, type ReconnectOptions } from "../core/reconnect";

export function isConnectionLoss(error: AmplifyError): boolean {
  return error.code === EVENTS_CODES.connectionLost || error.code === EVENTS_CODES.timeout;
}
