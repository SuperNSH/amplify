export const SMOKE_USERNAME = "smoke@example.com";
export const SMOKE_PASSWORD = "fake-password-for-tests-1A!";
export const IDENTITY_ID = "us-east-1:33333333-4444-4555-8666-7777777777ab";
export const SECRET_KEY = "fake-secret-key-for-tests";
export const TOKEN_MARK = "eyJhbGciOiJub25lIn0";

const SUB = "smoke-sub-1";
const INITIATE = "AWSCognitoIdentityProviderService.InitiateAuth";
const RESPOND = "AWSCognitoIdentityProviderService.RespondToAuthChallenge";
const REFRESH = "AWSCognitoIdentityProviderService.GetTokensFromRefreshToken";
const GET_ID = "AWSCognitoIdentityService.GetId";
const GET_CREDENTIALS = "AWSCognitoIdentityService.GetCredentialsForIdentity";
const REVOKE = "AWSCognitoIdentityProviderService.RevokeToken";

export interface Faults {
  respondStatus?: number;
  respondType?: string;
  sameAccessToken?: boolean;
  misnamedRefresh?: boolean;
}

function base64Url(text: string): string {
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function jwt(claims: Record<string, unknown>): string {
  return `${TOKEN_MARK}.${base64Url(JSON.stringify(claims))}.c2ln`;
}

export class FakeCognito {
  readonly targets: string[] = [];
  readonly refreshTokensSent: string[] = [];
  readonly refreshTokensIssued: string[] = [];
  private readonly faults: Faults;
  private accessCount = 0;
  private readonly fixedAccess = jwt({ sub: SUB, username: SMOKE_USERNAME, token_use: "access" });

  constructor(faults: Faults = {}) {
    this.faults = faults;
  }

  readonly fetch = async (_input: unknown, init?: RequestInit): Promise<Response> => {
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const target = Object.entries(headers).find(([name]) => name.toLowerCase() === "x-amz-target")?.[1] ?? "";
    this.targets.push(target);
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    const [status, reply] = this.answer(target, body);
    return new Response(JSON.stringify(reply), {
      status,
      headers: { "Content-Type": "application/x-amz-json-1.1" },
    });
  };

  private answer(target: string, body: Record<string, unknown>): [number, unknown] {
    switch (target) {
      case INITIATE:
        return [
          200,
          {
            ChallengeName: "PASSWORD_VERIFIER",
            ChallengeParameters: {
              SALT: "abcdef0123456789",
              SRP_B: "1234567890abcdef",
              SECRET_BLOCK: btoa("opaque secret block"),
              USER_ID_FOR_SRP: "srp-user-id",
            },
          },
        ];
      case RESPOND:
        if (this.faults.respondStatus !== undefined) {
          return [this.faults.respondStatus, { __type: this.faults.respondType }];
        }
        return [200, this.authResult(this.issueRefresh(), "RefreshToken")];
      case REFRESH: {
        const sent = String(body.RefreshToken);
        this.refreshTokensSent.push(sent);
        if (sent !== this.newestRefresh()) return [400, { __type: "RefreshTokenReuseException" }];
        const next = this.issueRefresh();
        return [200, this.authResult(next, this.faults.misnamedRefresh ? "refresh_token" : "RefreshToken")];
      }
      case REVOKE:
        return [200, {}];
      case GET_ID:
        return [200, { IdentityId: IDENTITY_ID }];
      case GET_CREDENTIALS:
        return [
          200,
          {
            IdentityId: IDENTITY_ID,
            Credentials: {
              AccessKeyId: "ASIAFAKEFAKEFAKE0000",
              SecretKey: SECRET_KEY,
              SessionToken: "fake-session-token",
              Expiration: Date.now() / 1000 + 3600,
            },
          },
        ];
      default:
        throw new Error(`the fake Cognito has no answer for ${target}`);
    }
  }

  private issueRefresh(): string {
    const token = `refresh-${this.refreshTokensIssued.length + 1}`;
    this.refreshTokensIssued.push(token);
    return token;
  }

  private newestRefresh(): string {
    return this.refreshTokensIssued[this.refreshTokensIssued.length - 1] ?? "";
  }

  private authResult(refresh: string, refreshKey: string): unknown {
    return {
      AuthenticationResult: {
        AccessToken: this.accessToken(),
        IdToken: jwt({ sub: SUB, username: SMOKE_USERNAME, token_use: "id" }),
        ExpiresIn: 3600,
        [refreshKey]: refresh,
      },
    };
  }

  private accessToken(): string {
    if (this.faults.sameAccessToken) return this.fixedAccess;
    this.accessCount += 1;
    return jwt({ sub: SUB, username: SMOKE_USERNAME, token_use: "access", n: this.accessCount });
  }
}
