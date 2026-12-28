import { AmplifyError, CORE_CODES } from "./error";

export interface AuthOutputs {
  awsRegion: string;
  userPoolId: string;
  userPoolClientId: string;
  identityPoolId: string | null;
  unauthenticatedIdentitiesEnabled: boolean;
  usernameAttributes: string[];
  standardRequiredAttributes: string[];
  userVerificationTypes: string[];
  mfaConfiguration: string | null;
  mfaMethods: string[];
  passwordPolicy: PasswordPolicy | null;
  oauth: OAuthOutputs | null;
  groups: string[];
}

export interface PasswordPolicy {
  minLength: number | null;
  requireLowercase: boolean;
  requireUppercase: boolean;
  requireNumbers: boolean;
  requireSymbols: boolean;
}

export interface OAuthOutputs {
  domain: string;
  identityProviders: string[];
  scopes: string[];
  redirectSignInUri: string[];
  redirectSignOutUri: string[];
  responseType: string;
}

export interface DataOutputs {
  awsRegion: string;
  url: string;
  apiKey: string | null;
  defaultAuthorizationType: string;
  authorizationTypes: string[];
}

/** `paths` maps a Gen 2 pattern (`media/{entity_id}/*`) to access groups
 * (`guest`, `authenticated`, `groups<name>`, `entityidentity`) and their actions. */
export interface StorageBucketOutputs {
  name: string;
  bucketName: string;
  awsRegion: string;
  paths: Record<string, Record<string, string[]>>;
}

export interface StorageOutputs {
  awsRegion: string;
  bucketName: string;
  buckets: StorageBucketOutputs[];
}

export interface EventsOutputs {
  url: string;
  awsRegion: string;
  defaultAuthorizationType: string;
  apiKey: string | null;
}

export interface AmplifyOutputs {
  version: string;
  auth: AuthOutputs | null;
  data: DataOutputs | null;
  storage: StorageOutputs | null;
  events: EventsOutputs | null;
  custom: unknown;
}

/** The bucket named `name` (its friendly name or its S3 name), else the default one. */
export function storageBucket(storage: StorageOutputs, name?: string): StorageBucketOutputs | null {
  if (name !== undefined) {
    return storage.buckets.find((b) => b.name === name || b.bucketName === name) ?? null;
  }
  return storage.buckets.find((b) => b.bucketName === storage.bucketName) ?? storage.buckets[0] ?? null;
}

export function fromConfig(text: string): AmplifyOutputs {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new AmplifyError(CORE_CODES.parseError, "amplify_outputs is not valid JSON");
  }
  return fromValue(value);
}

export function fromValue(value: unknown): AmplifyOutputs {
  const root = new Section(value, "amplify_outputs");
  const version = root.string("version");
  if (version === null) throw shape("version is missing");
  // Every 1.x schema only adds keys, so unknown keys are ignored rather than refused.
  if (!version.startsWith("1")) throw shape(`version \`${version}\` is not a supported 1.x schema`);
  const custom = root.present("custom") ?? null;
  const rawEvents = custom !== null && typeof custom === "object" ? (custom as Record<string, unknown>).events : undefined;
  const authSection = root.section("auth");
  const dataSection = root.section("data");
  const storageSection = root.section("storage");
  return {
    version,
    auth: authSection && auth(authSection),
    data: dataSection && data(dataSection),
    storage: storageSection && storage(storageSection),
    events: rawEvents === undefined || rawEvents === null ? null : events(new Section(rawEvents, "custom.events")),
    custom,
  };
}

function auth(s: Section): AuthOutputs {
  return {
    awsRegion: s.required("aws_region"),
    userPoolId: s.required("user_pool_id"),
    userPoolClientId: s.required("user_pool_client_id"),
    identityPoolId: s.string("identity_pool_id") || null,
    unauthenticatedIdentitiesEnabled: s.boolean("unauthenticated_identities_enabled") ?? false,
    usernameAttributes: s.strings("username_attributes"),
    standardRequiredAttributes: s.strings("standard_required_attributes"),
    userVerificationTypes: s.strings("user_verification_types"),
    mfaConfiguration: s.string("mfa_configuration"),
    mfaMethods: s.strings("mfa_methods"),
    passwordPolicy: passwordPolicy(s.section("password_policy")),
    oauth: oauth(s.section("oauth")),
    groups: groupNames(s),
  };
}

function passwordPolicy(s: Section | null): PasswordPolicy | null {
  if (s === null) return null;
  const minLength = s.present("min_length");
  return {
    minLength: typeof minLength === "number" ? minLength : null,
    requireLowercase: s.boolean("require_lowercase") ?? false,
    requireUppercase: s.boolean("require_uppercase") ?? false,
    requireNumbers: s.boolean("require_numbers") ?? false,
    requireSymbols: s.boolean("require_symbols") ?? false,
  };
}

function oauth(s: Section | null): OAuthOutputs | null {
  if (s === null) return null;
  return {
    domain: s.required("domain"),
    identityProviders: s.strings("identity_providers"),
    scopes: s.strings("scopes"),
    redirectSignInUri: s.strings("redirect_sign_in_uri"),
    redirectSignOutUri: s.strings("redirect_sign_out_uri"),
    responseType: s.string("response_type") ?? "code",
  };
}

function groupNames(s: Section): string[] {
  const value = s.present("groups");
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== "object" || item === null)) {
    throw shape(`${s.path}.groups is not an array of objects`);
  }
  return value.flatMap((item) => Object.keys(item as object));
}

function data(s: Section): DataOutputs {
  return {
    awsRegion: s.required("aws_region"),
    url: s.required("url"),
    apiKey: s.string("api_key"),
    defaultAuthorizationType: s.required("default_authorization_type"),
    authorizationTypes: s.strings("authorization_types"),
  };
}

function storage(s: Section): StorageOutputs {
  const awsRegion = s.required("aws_region");
  const bucketName = s.required("bucket_name");
  const buckets: StorageBucketOutputs[] = [];
  const raw = s.present("buckets");
  if (raw !== undefined) {
    if (!Array.isArray(raw)) throw shape(`${s.path}.buckets is not an array`);
    raw.forEach((item, at) => {
      const bucket = new Section(item, `${s.path}.buckets[${at}]`);
      buckets.push({
        name: bucket.required("name"),
        bucketName: bucket.required("bucket_name"),
        awsRegion: bucket.required("aws_region"),
        paths: paths(bucket),
      });
    });
  }
  // Outputs before 1.2 list no buckets; the top-level bucket is then the only one.
  if (buckets.length === 0) buckets.push({ name: bucketName, bucketName, awsRegion, paths: {} });
  return { awsRegion, bucketName, buckets };
}

function paths(bucket: Section): Record<string, Record<string, string[]>> {
  const rules = bucket.section("paths");
  const out: Record<string, Record<string, string[]>> = {};
  if (rules === null) return out;
  for (const [pattern, groups] of Object.entries(rules.object)) {
    const section = new Section(groups, `${bucket.path}.paths[${pattern}]`);
    const access: Record<string, string[]> = {};
    for (const group of Object.keys(section.object)) access[group] = section.strings(group);
    out[pattern] = access;
  }
  return out;
}

function events(s: Section): EventsOutputs {
  return {
    url: s.required("url"),
    awsRegion: s.required("aws_region"),
    defaultAuthorizationType: s.required("default_authorization_type"),
    apiKey: s.string("api_key"),
  };
}

class Section {
  readonly object: Record<string, unknown>;
  readonly path: string;

  constructor(value: unknown, path: string) {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw shape(`${path} is not an object`);
    }
    this.object = value as Record<string, unknown>;
    this.path = path;
  }

  present(key: string): unknown {
    const value = this.object[key];
    return value === null ? undefined : value;
  }

  section(key: string): Section | null {
    const value = this.present(key);
    return value === undefined ? null : new Section(value, this.name(key));
  }

  string(key: string): string | null {
    const value = this.present(key);
    if (value === undefined) return null;
    if (typeof value !== "string") throw shape(`${this.name(key)} is not a string`);
    return value;
  }

  required(key: string): string {
    const value = this.string(key);
    if (value === null || value === "") throw shape(`${this.name(key)} is missing`);
    return value;
  }

  boolean(key: string): boolean | null {
    const value = this.present(key);
    if (value === undefined) return null;
    if (typeof value !== "boolean") throw shape(`${this.name(key)} is not a boolean`);
    return value;
  }

  strings(key: string): string[] {
    const value = this.present(key);
    if (value === undefined) return [];
    if (!Array.isArray(value)) throw shape(`${this.name(key)} is not an array`);
    return value.map((item) => {
      if (typeof item !== "string") throw shape(`${this.name(key)} holds a non-string`);
      return item;
    });
  }

  private name(key: string): string {
    return this.path === "amplify_outputs" ? key : `${this.path}.${key}`;
  }
}

function shape(message: string): AmplifyError {
  return new AmplifyError(CORE_CODES.invalidArgument, message);
}
