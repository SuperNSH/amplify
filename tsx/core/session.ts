import type { AmplifyError } from "./error";
import type { AwsCredentials } from "./sigv4";

export interface ProviderSession {
  accessToken: string | null;
  idToken: string | null;
  credentials: AwsCredentials | null;
  identityId: string | null;
  groups: string[];
  credentialsError: AmplifyError | null;
}

export interface SessionProvider {
  providerSession(forceRefresh?: boolean): Promise<ProviderSession>;
}
