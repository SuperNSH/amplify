import { AmplifyError } from "../core/error";
import type { AccessRules, BucketConfig, Permission } from "./config";
import type { AwsCredentials } from "../core/sigv4";
import { INVALID_PATH, NO_IDENTITY_ID, UNAUTHORIZED } from "./wire";

export const ENTITY_ID = "{entity_id}";

const ORDER: Permission[] = ["get", "list", "write", "delete"];

/** Who is calling: Identity Pool credentials plus what Gen 2 path rules key on. */
export interface StorageSession {
  credentials: AwsCredentials;
  identityId: string | null;
  authenticated: boolean;
  groups: string[];
}

/** A prefix the session may reach, as Amplify's listLocations reports it. */
export interface Location {
  bucket: string;
  prefix: string;
  permissions: Permission[];
}

/** Turns a caller path into an S3 key, substituting {entity_id} with the identity id. */
export function resolvePath(path: string, identityId: string | null): string {
  if (path === "") throw new AmplifyError(INVALID_PATH, "the path is empty");
  if (path.startsWith("/")) throw new AmplifyError(INVALID_PATH, "the path must not start with /");
  let key = path;
  if (path.includes(ENTITY_ID)) {
    if (identityId === null) {
      throw new AmplifyError(NO_IDENTITY_ID, "the path has {entity_id} but the session has no identity id");
    }
    key = path.split(ENTITY_ID).join(identityId);
  }
  // URL parsing collapses dot segments, which would sign a different key than the one checked.
  if (key.split("/").some((segment) => segment === "." || segment === "..")) {
    throw new AmplifyError(INVALID_PATH, "the path has a . or .. segment");
  }
  return key;
}

function grantsOf(rules: AccessRules, session: StorageSession): Set<Permission> {
  const granted = new Set<Permission>();
  const grant = (role: string) => (rules[role] ?? []).forEach((p) => granted.add(p));
  if (session.authenticated) {
    grant("authenticated");
    for (const group of session.groups) grant(`groups${group}`);
  } else {
    grant("guest");
  }
  return granted;
}

function stripStar(pattern: string): string {
  return pattern.endsWith("*") ? pattern.slice(0, -1) : pattern;
}

/** undefined when key is outside pattern; else the segment {entity_id} stood for, or null. */
function matchPattern(pattern: string, key: string): string | null | undefined {
  const prefix = stripStar(pattern);
  const at = prefix.indexOf(ENTITY_ID);
  if (at < 0) return key.startsWith(prefix) ? null : undefined;
  const before = prefix.slice(0, at);
  const after = prefix.slice(at + ENTITY_ID.length);
  if (!key.startsWith(before)) return undefined;
  const rest = key.slice(before.length);
  const slash = rest.indexOf("/");
  const end = slash < 0 ? rest.length : slash;
  const segment = rest.slice(0, end);
  return segment !== "" && rest.slice(end).startsWith(after) ? segment : undefined;
}

/** Throws storage/unauthorized unless the bucket's Gen 2 rules allow action on key.
 * A bucket without paths (Gen 1 outputs) is left to S3 to decide. */
export function checkAccess(bucket: BucketConfig, session: StorageSession, key: string, action: Permission): void {
  const patterns = Object.keys(bucket.paths).sort();
  if (patterns.length === 0) return;
  const granted = new Set<Permission>();
  let shared: { len: number; rules: AccessRules } | null = null;
  let covered = false;
  for (const pattern of patterns) {
    const entity = matchPattern(pattern, key);
    if (entity === undefined) continue;
    covered = true;
    if (entity === null) {
      const len = stripStar(pattern).length;
      if (shared === null || len >= shared.len) shared = { len, rules: bucket.paths[pattern] };
    } else if (session.authenticated && session.identityId === entity) {
      // The owner rule adds to its parent path's rules; Amplify never denies the parent under it.
      (bucket.paths[pattern]["entityidentity"] ?? []).forEach((p) => granted.add(p));
    }
  }
  if (!covered) {
    throw new AmplifyError(UNAUTHORIZED, `no storage path in ${bucket.name} covers ${key}`);
  }
  if (shared !== null) grantsOf(shared.rules, session).forEach((p) => granted.add(p));
  if (!granted.has(action)) {
    throw new AmplifyError(UNAUTHORIZED, `this session may not ${action} ${key}`);
  }
}

/** Every prefix of the bucket the session may reach, in path order. */
export function locations(bucket: BucketConfig, session: StorageSession): Location[] {
  const out: Location[] = [];
  const push = (prefix: string, granted: Set<Permission>) => {
    if (granted.size > 0) {
      out.push({ bucket: bucket.name, prefix, permissions: ORDER.filter((p) => granted.has(p)) });
    }
  };
  for (const pattern of Object.keys(bucket.paths).sort()) {
    const rules = bucket.paths[pattern];
    const prefix = stripStar(pattern);
    if (!prefix.includes(ENTITY_ID)) {
      push(prefix, grantsOf(rules, session));
      continue;
    }
    const owner = rules["entityidentity"];
    if (session.authenticated && session.identityId !== null && owner) {
      push(prefix.split(ENTITY_ID).join(session.identityId), new Set(owner));
    }
  }
  return out;
}
