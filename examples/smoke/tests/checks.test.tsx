import { expect, test } from "nsh/test";
import { AUTH_CODES } from "nsh-amplify/auth";
import { CORE_CODES } from "nsh-amplify/core";
import { smokeChecks, type Check } from "../checks";
import { FakeCognito, type Faults, IDENTITY_ID, SECRET_KEY, SMOKE_PASSWORD, SMOKE_USERNAME, TOKEN_MARK } from "./fake-cognito";

const outputs = {
  version: "1.5",
  auth: {
    aws_region: "us-east-1",
    user_pool_id: "us-east-1_EXAMPLE01",
    user_pool_client_id: "exampleclientid-smoke",
    identity_pool_id: "us-east-1:identity-pool-example",
    unauthenticated_identities_enabled: true,
  },
  data: {
    url: "https://examplegraphql.appsync-api.us-east-1.amazonaws.com/graphql",
    aws_region: "us-east-1",
    default_authorization_type: "AWS_IAM",
  },
  storage: {
    aws_region: "us-east-1",
    bucket_name: "amplify-smoke-bucket",
  },
  custom: {
    events: {
      url: "https://examplegraphql.appsync-api.us-east-1.amazonaws.com/event",
      aws_region: "us-east-1",
      default_authorization_type: "API_KEY",
      api_key: "da2-exampleexampleexample000",
    },
    smoke_user: {
      username: SMOKE_USERNAME,
      password: SMOKE_PASSWORD,
    },
  },
};

const INITIATE = "AWSCognitoIdentityProviderService.InitiateAuth";
const RESPOND = "AWSCognitoIdentityProviderService.RespondToAuthChallenge";
const REFRESH = "AWSCognitoIdentityProviderService.GetTokensFromRefreshToken";
const GET_ID = "AWSCognitoIdentityService.GetId";
const GET_CREDENTIALS = "AWSCognitoIdentityService.GetCredentialsForIdentity";

async function withFake(faults: Faults, body: (fake: FakeCognito) => Promise<void>): Promise<void> {
  const original = globalThis.fetch;
  const fake = new FakeCognito(faults);
  globalThis.fetch = fake.fetch as unknown as typeof fetch;
  try {
    await body(fake);
  } finally {
    globalThis.fetch = original;
  }
}

function checkNamed(name: string, source: unknown = outputs): Check {
  const found = smokeChecks(source).find((check) => check.name === name);
  if (found === undefined) throw new Error(`no check named ${name}`);
  return found;
}

const outcome = (work: Promise<string>): Promise<string> =>
  work.then(
    (detail) => detail,
    (thrown: { message: string }) => thrown.message,
  );

test("builds the seven checks in order and sends no request", async () => {
  const original = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async () => {
    requests += 1;
    throw new Error("no request expected");
  };
  try {
    const names = smokeChecks(outputs).map((check) => check.name);
    expect(names).toEqual([
      "Guest credentials",
      "Password sign-in",
      "Forced token refresh",
      "GraphQL query and mutation",
      "GraphQL subscription",
      "Events publish and subscribe",
      "Storage",
    ]);
  } finally {
    globalThis.fetch = original;
  }
  expect(requests).toBe(0);
});

test("Password sign-in passes after SRP sign-in, identity and credentials, then signs out", async () => {
  await withFake({}, async (fake) => {
    expect(await checkNamed("Password sign-in").run()).toBe("signed in, got credentials, signed out");
    expect(fake.targets.slice(0, 4)).toEqual([INITIATE, RESPOND, GET_ID, GET_CREDENTIALS]);
  });
});

test("Password sign-in fails with auth/not-authorized when Cognito refuses the password", async () => {
  await withFake({ respondStatus: 400, respondType: "NotAuthorizedException" }, async () => {
    await expect(checkNamed("Password sign-in").run()).rejects.toMatchObject({ code: AUTH_CODES.notAuthorized });
  });
});

test("Forced token refresh passes after two refreshes, each sending the token the previous one issued", async () => {
  await withFake({}, async (fake) => {
    expect(await checkNamed("Forced token refresh").run()).toBe("refreshed twice, with new tokens each time");
    expect(fake.targets.filter((target) => target === REFRESH)).toHaveLength(2);
    expect(fake.refreshTokensSent).toEqual([fake.refreshTokensIssued[0], fake.refreshTokensIssued[1]]);
  });
});

test("Forced token refresh fails when a refresh returns the same access token", async () => {
  await withFake({ sameAccessToken: true }, async () => {
    await expect(checkNamed("Forced token refresh").run()).rejects.toMatchObject({
      code: AUTH_CODES.invalidResponse,
      message: "a forced refresh returned the same access token",
    });
  });
});

test("Forced token refresh fails with auth/not-authorized when the rotated refresh token is not kept", async () => {
  await withFake({ misnamedRefresh: true }, async () => {
    await expect(checkNamed("Forced token refresh").run()).rejects.toMatchObject({ code: AUTH_CODES.notAuthorized });
  });
});

test("both sign-in checks fail with core/invalid-argument and send no request when custom.smoke_user is missing", async () => {
  const bare = { ...outputs, custom: { events: outputs.custom.events } };
  await withFake({}, async (fake) => {
    for (const name of ["Password sign-in", "Forced token refresh"]) {
      await expect(checkNamed(name, bare).run()).rejects.toMatchObject({
        code: CORE_CODES.invalidArgument,
        message: "amplify_outputs has no custom.smoke_user section",
      });
    }
    expect(fake.targets).toEqual([]);
  });
});

test("the password, tokens and identity id stay out of the details and errors of the sign-in checks", async () => {
  const texts: string[] = [];
  await withFake({}, async () => {
    texts.push(await outcome(checkNamed("Password sign-in").run()));
    texts.push(await outcome(checkNamed("Forced token refresh").run()));
  });
  await withFake({ respondStatus: 400, respondType: "NotAuthorizedException" }, async () => {
    texts.push(await outcome(checkNamed("Password sign-in").run()));
  });
  await withFake({ sameAccessToken: true }, async () => {
    texts.push(await outcome(checkNamed("Forced token refresh").run()));
  });
  await withFake({ misnamedRefresh: true }, async () => {
    texts.push(await outcome(checkNamed("Forced token refresh").run()));
  });
  for (const text of texts) {
    expect(text).not.toContain(SMOKE_PASSWORD);
    expect(text).not.toContain(IDENTITY_ID);
    expect(text).not.toContain(SECRET_KEY);
    expect(text).not.toContain(TOKEN_MARK);
  }
});
