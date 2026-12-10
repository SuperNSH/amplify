import { AmplifyError } from "../core/error";
import { EVENTS_CODES } from "./error";

// AppSync Events takes at most five events per publish.
export const MAX_BATCH = 5;
const ID = /^[a-zA-Z0-9\-_+]{1,128}$/;
const SEGMENT = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$/;
const MAX_SEGMENTS = 5;

export function validateId(id: string): void {
  if (!ID.test(id)) {
    throw new AmplifyError(EVENTS_CODES.invalidId, "ids match ^[a-zA-Z0-9-_+]{1,128}$");
  }
}

// AWS's channel grammar: 1 to 5 `/`-separated segments of 1 to 50 `[A-Za-z0-9-]` that start
// and end alphanumeric, with optional leading and trailing `/`.
// Subscriptions may end in a `*` wildcard segment after the namespace.
export function validateChannel(channel: string, allowWildcard: boolean): void {
  const invalid = () =>
    new AmplifyError(
      EVENTS_CODES.invalidChannel,
      allowWildcard
        ? "channels are namespace/segments, up to 5 of [A-Za-z0-9-]{1,50} with no edge dash, optionally ending in /*"
        : "publish channels are namespace/segments, up to 5 of [A-Za-z0-9-]{1,50} with no edge dash, with no wildcard",
    );
  const path = channel.replace(/^\//, "").replace(/\/$/, "");
  const segments = path.split("/");
  if (segments.length > MAX_SEGMENTS) throw invalid();
  const last = segments.length - 1;
  segments.forEach((segment, at) => {
    const wildcard = allowWildcard && at === last && at > 0 && segment === "*";
    if (!wildcard && !SEGMENT.test(segment)) throw invalid();
  });
}

export function validateBatch(count: number): void {
  if (count < 1 || count > MAX_BATCH) {
    throw new AmplifyError(
      EVENTS_CODES.invalidBatch,
      `a publish carries 1 to ${MAX_BATCH} events, not ${count}`,
    );
  }
}
