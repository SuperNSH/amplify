---
title: Sign in and sessions
summary: Sign in with Cognito, read the session and get AWS credentials.
---

## Sign in and out

`signIn` runs one at a time and fails with `auth/already-signed-in` when a user is already in. A stored session is restored when `Auth` is created. Each `Auth` holds its own session, so create one per app and share it. In TSX, wait for `authStateReady()` before you read `currentUser`.

```tsx
import { signal } from "nsh";
import { Auth, AUTH_CODES } from "nsh-amplify/auth";
import { AmplifyError, getApp } from "nsh-amplify/core";

export const auth = new Auth(getApp());
export const message = signal("");

export async function login(username: string, password: string) {
  try {
    await auth.signIn(username, password);
  } catch (error) {
    const wrong = error instanceof AmplifyError && error.code === AUTH_CODES.notAuthorized;
    message.set(wrong ? "Wrong username or password" : "Sign-in failed");
  }
}

export const logout = () => auth.signOut();
```

```rust
use nsh_amplify_auth::{Auth, AuthUser};
use nsh_amplify_core::AmplifyError;

pub async fn login(
    auth: &Auth,
    username: &str,
    password: &str,
) -> Result<AuthUser, AmplifyError> {
    auth.sign_in(username, password).await
}

pub fn logout(auth: &Auth) -> Result<(), AmplifyError> {
    auth.sign_out()
}
```

`getApp` returns the app that `configure` set up earlier. To react to sign-in, read `auth.currentUser()` in TSX or `auth.user()` in Rust.

## The session

`fetchAuthSession` returns the tokens, the AWS credentials when an identity pool is configured, the identity id and the user id. Tokens are refreshed when they are about to expire. Pass `true` to force a refresh. Signed out, `tokens` is empty, and credentials are still present if the pool allows guests.

If Cognito refuses the refresh token, Auth signs the user out.

## Where tokens go

By default the session is kept in the engine's `Storage`. In TSX pass `new Auth(app, { store })` with your own `KeyValueStore`. In Rust the store is the second argument of `Auth::new`. `MemoryStore` keeps nothing after the app closes.

## Errors

Every failure is an `AmplifyError` with a `code`. Auth codes include `auth/not-authorized`, `auth/user-not-found`, `auth/user-not-confirmed`, `auth/password-reset-required`, `auth/too-many-requests` and `auth/store-failed`. Network problems are `core/network` or `core/timeout`.
