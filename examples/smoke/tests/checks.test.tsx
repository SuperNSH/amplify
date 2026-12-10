import { expect, test } from "nsh/test";
import { smokeChecks } from "../checks";

// Literal outputs: an nsh test cannot import the repo fixture from outside the app.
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
  },
};

test("builds the five checks in order and sends no request", async () => {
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
