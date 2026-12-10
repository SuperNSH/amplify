import { AmplifyError } from "../core/error";
import { storageBucket, type AmplifyOutputs, type StorageBucketOutputs, type StorageOutputs } from "../core/config";
import { ENTITY_ID } from "./paths";
import { NO_BUCKET } from "./wire";

export type Permission = "get" | "list" | "write" | "delete";

const ORDER: Permission[] = ["get", "list", "write", "delete"];

/** Role (guest, authenticated, groups<Name>, entityidentity) to what it may do. */
export type AccessRules = Record<string, Permission[]>;

export interface BucketConfig {
  name: string;
  bucketName: string;
  awsRegion: string;
  /** Patterns use {entity_id}; an owner pattern holds only entityidentity rules. */
  paths: Record<string, AccessRules>;
}

// What Amplify writes in amplify_outputs.json for a backend path's {entity_id}.
const ENTITY_SUB = "${cognito-identity.amazonaws.com:sub}";

// Unknown actions are skipped so a newer backend cannot break older clients.
export function bucketFromOutputs(bucket: StorageBucketOutputs): BucketConfig {
  // Null prototypes: a pattern or role named `__proto__` is data, not the prototype.
  const paths: Record<string, AccessRules> = Object.create(null);
  for (const [raw, roles] of Object.entries(bucket.paths)) {
    const pattern = raw.split(ENTITY_SUB).join(ENTITY_ID);
    paths[pattern] ??= Object.create(null);
    for (const [role, actions] of Object.entries(roles)) {
      const target = role === "entityidentity" ? pattern : sharedPattern(pattern);
      const rules = (paths[target] ??= Object.create(null));
      const granted = new Set<Permission>([...(rules[role] ?? []), ...ORDER.filter((p) => actions.includes(p))]);
      rules[role] = ORDER.filter((p) => granted.has(p));
    }
  }
  return { name: bucket.name, bucketName: bucket.bucketName, awsRegion: bucket.awsRegion, paths };
}

// Amplify gives role rules on an owner path to every owner's prefix: `p/{entity_id}/*` becomes `p/*`.
function sharedPattern(pattern: string): string {
  const shared = pattern.split(ENTITY_ID).join("*");
  return pattern.includes(ENTITY_ID) && shared.endsWith("/*/*")
    ? `${shared.slice(0, -"/*/*".length)}/*`
    : shared;
}

/** The default bucket for undefined, else the one with that friendly or S3 name. */
export function bucket(storage: StorageOutputs, name?: string): BucketConfig {
  const found = storageBucket(storage, name);
  if (!found) {
    throw new AmplifyError(NO_BUCKET, `storage has no bucket named ${name ?? "(default)"}`);
  }
  return bucketFromOutputs(found);
}

export function storageOutputs(outputs: AmplifyOutputs): StorageOutputs {
  if (!outputs.storage) {
    throw new AmplifyError(NO_BUCKET, "amplify_outputs.json has no storage section");
  }
  return outputs.storage;
}
