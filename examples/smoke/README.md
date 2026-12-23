# Amplify smoke

A live check of `nsh-amplify` against a real Amplify Gen 2 backend. The app runs seven checks against the backend and shows each as pass or fail. The offline tests cannot show that the request shapes, signatures and endpoints work against AWS; this does.

## Needs

- Node 22 or later.
- An AWS account with credentials configured (`AWS_PROFILE` or the usual environment variables) that may create IAM roles, in a CDK-bootstrapped region. If the region is not bootstrapped, the sandbox says so and opens the page that does it.
- NSH 0.11.0 (`nsh --version`).

## Run it

Deploy the sandbox; it writes `amplify_outputs.json` here:

```sh
(cd backend && npm install && npm run sandbox)
```

Run the app in a desktop window, or in the browser:

```sh
nsh run
nsh run --target web
```

If GraphQL or Storage is refused in the first seconds after a deploy, press Run again: new IAM policies take a moment to apply. Delete any copied fixture `amplify_outputs.json` before the first deploy, or a failed deploy leaves the app running against fake endpoints.

Clean up; this asks for confirmation:

```sh
(cd backend && npm run delete)
```

The sandbox deploys a Cognito user pool with a confirmed test user and an app client that rotates refresh tokens, an Identity Pool, an AppSync GraphQL API, an AppSync Events API and an S3 bucket.

**Warning:** guests may read and write this backend. Use it as a personal sandbox, and delete it with `npm run delete` when you finish.

`amplify_outputs.json` holds the backend's endpoints, the Events API key and the test user's password. It is ignored by git; do not commit it. The test user's password is generated at each deploy and sits in the stack too, and in the custom resource's log group, kept one day and deleted with the sandbox. Each deploy makes a new password, so restart the app after deploying.

## What each check proves

1. **Guest credentials**: an unauthenticated Identity Pool identity gets AWS credentials, and no user tokens are issued.
2. **Password sign-in**: the confirmed test user signs in with SRP and gets tokens and AWS credentials for its identity; it then signs out and holds no session.
3. **Forced token refresh**: the tokens are refreshed twice in a row. Refresh tokens rotate with no grace period, so the second refresh fails unless the client kept the rotated token.
4. **GraphQL query and mutation**: a `SmokeNote` is created, read back and deleted with SigV4 (`AWS_IAM`) signing.
5. **GraphQL subscription**: a `graphql-ws` subscription to `onCreateSmokeNote` receives a note created after it is acknowledged.
6. **Events publish and subscribe**: an event on `/default/smoke` is published over HTTP and then over the socket, and the subscriber receives both.
7. **Storage**: an object is uploaded, listed, downloaded and fetched through a presigned URL; a 6 MiB object goes up as a multipart upload; both objects are then removed and a removed object is refused.

Each wait is bounded (30 seconds, 3 minutes for the 6 MiB upload), so a check fails instead of hanging. Every run cleans up what it created. A failure shows its error code and native code.

## Layout

- `checks.ts`: the seven checks, with no UI.
- `App.tsx`: the window; it runs the checks on mount and logs `SMOKE PASS`, `SMOKE FAIL` and `SMOKE DONE` lines.
- `backend/amplify/`: the Gen 2 definition (auth, data, storage, and the Events API in its own stack).
- `tests/checks.test.tsx`: the check list, that building it sends no request, and the two sign-in checks against a fake Cognito in `tests/fake-cognito.ts`. Run with `nsh test`.

## Checks before a live run

```sh
cd backend && npm run check     # type checks the backend definition
cd .. && nsh check && nsh build && nsh test
```

`nsh check` and `nsh build` need `amplify_outputs.json` to exist, since `App.tsx` imports it; `nsh test` does not. Copy `../../fixtures/amplify_outputs.json` for an offline check, or run the sandbox first.
