---
title: Overview & Installation
summary: AWS Amplify Gen 2 clients for Native Shell apps: Auth, Data, Events and Storage.
---

## What it is

`nsh-amplify` reads the `amplify_outputs.json` that your Amplify Gen 2 backend generates and talks to AWS over NSH's `fetch` and WebSocket. It does not use the AWS SDK. You create the backend with Amplify's own tools.

| Product | Rust crate | TSX import |
| --- | --- | --- |
| Core: config, SigV4, events bus, transport | `nsh-amplify-core` | `nsh-amplify/core` |
| Auth: Cognito sign-in and Identity Pool credentials | `nsh-amplify-auth` | `nsh-amplify/auth` |
| Data: AppSync GraphQL and subscriptions | `nsh-amplify-data` | `nsh-amplify/data` |
| Events: AppSync Events publish and subscribe | `nsh-amplify-events` | `nsh-amplify/events` |
| Storage: S3 under Gen 2 path rules | `nsh-amplify-storage` | `nsh-amplify/storage` |

## Installation

Rust apps add the crates they use. The TSX package is not published, so clone the [repository](https://github.com/SuperNSH/amplify/blob/master/README.md) next to your app and add its `tsx` folder by path.

```bash
# TSX
git clone https://github.com/SuperNSH/amplify ../nsh-amplify && nsh add --path ../nsh-amplify/tsx

# Rust
cargo add nsh-amplify-core nsh-amplify-auth nsh-amplify-data nsh-amplify-events nsh-amplify-storage
```

The required NSH release is listed in [`nsh.json`](https://github.com/SuperNSH/amplify/blob/master/tsx/nsh.json).

If your app's `nsh.json` has a `capabilities` block, allow AWS in it. The repository's smoke app does it like this:

```json
{
  "capabilities": {
    "network": { "hosts": ["*.amazonaws.com"] }
  }
}
```

## Quick start

Load the outputs file once, then build the clients you need.

```tsx
import outputs from "./amplify_outputs.json";
import { Auth } from "nsh-amplify/auth";
import { configure, fromValue } from "nsh-amplify/core";

const app = configure(fromValue(outputs));
const auth = new Auth(app);

export async function signIn(username: string, password: string) {
  const user = await auth.signIn(username, password);
  const session = await auth.fetchAuthSession();
  return { user, signedIn: session.tokens !== null };
}
```

```rust
use std::sync::Arc;

use nsh_amplify_auth::{Auth, EngineStore};
use nsh_amplify_core::{AmplifyError, configure, from_config};

pub async fn sign_in(username: &str, password: &str) -> Result<bool, AmplifyError> {
    let app = configure(from_config(include_str!("../amplify_outputs.json"))?);
    let auth = Auth::new(app, Arc::new(EngineStore))?;
    auth.sign_in(username, password).await?;
    Ok(auth.fetch_auth_session(false).await?.tokens.is_some())
}
```

The Rust sample assumes `amplify_outputs.json` sits one folder above the source file.

## Platform support

The libraries are plain Rust and TypeScript with no platform bridge, so they target macOS, iOS, Android, Windows, Linux and the web. iOS and Android are not built in CI or tested. Tests run offline against a synthetic outputs file. The [smoke app](https://github.com/SuperNSH/amplify/blob/master/examples/smoke/README.md) checks a real backend, and you run it with your own AWS account.

## Limits

- Auth signs in with a username and password (SRP) only. There is no sign-up, account confirmation, password reset, MFA or social sign-in. Any other Cognito challenge fails with `auth/unsupported-challenge`.
- Data is raw GraphQL. There is no typed model client.
- Data subscriptions do not reconnect. Events subscriptions reconnect in TSX, and Rust apps drive the connection themselves.
- Auth keeps tokens in the engine's `Storage`, not in a platform keychain. Pass your own store to keep them elsewhere.
