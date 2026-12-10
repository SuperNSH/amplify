import { AmplifyError } from "../core/error";
import { storageBucket, type AmplifyOutputs, type StorageBucketOutputs, type StorageOutputs } from "../core/config";
import { NO_BUCKET } from "./wire";

export type Permission = "get" | "list" | "write" | "delete";

const ORDER: Permission[] = ["get", "list", "write", "delete"];

/** Role (guest, authenticated, groups<Name>, entityidentity) to what it may do. */
export type AccessRules = Record<string, Permission[]>;

export interface BucketConfig {
  name: string;
  bucketName: string;
  awsRegion: string;
  paths: Record<string, AccessRules>;
}

// Unknown actions are skipped so a newer backend cannot break older clients.
export function bucketFromOutputs(bucket: StorageBucketOutputs): BucketConfig {
  const paths: Record<string, AccessRules> = {};
  for (const [pattern, roles] of Object.entries(bucket.paths)) {
    const rules: AccessRules = {};
    for (const [role, actions] of Object.entries(roles)) {
      rules[role] = ORDER.filter((permission) => actions.includes(permission));
    }
    paths[pattern] = rules;
  }
  return { name: bucket.name, bucketName: bucket.bucketName, awsRegion: bucket.awsRegion, paths };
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
