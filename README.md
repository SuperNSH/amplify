# nsh-amplify

AWS Amplify Gen 2 clients for [Native Shell](https://nsh.dev) apps, in Rust and in TSX. Both read the `amplify_outputs.json` your Amplify backend generates and talk to AWS over NSH's `fetch` and WebSocket, so the same code runs on desktop, mobile and the web.

| Product | Rust crate | TSX import | What it does |
|---|---|---|---|
| Core | `nsh-amplify-core` | `nsh-amplify/core` | `amplify_outputs.json` v1.x parser, SigV4 signer, event bus, host tiers, transport |
| Auth | `nsh-amplify-auth` | `nsh-amplify/auth` | Cognito User Pools sign-in (`USER_SRP_AUTH`), Identity Pool guest and IAM credentials |
| Data | `nsh-amplify-data` | `nsh-amplify/data` | AppSync GraphQL over HTTPS and real-time subscriptions |
| Events | `nsh-amplify-events` | `nsh-amplify/events` | AppSync Events publish and subscribe |
| Storage | `nsh-amplify-storage` | `nsh-amplify/storage` | S3 upload, download, list, remove, multipart and presigned URLs under Gen 2 path rules |

The Rust crates and the TSX package keep the same names, error codes and behaviour. Error codes are namespaced: `core/*`, `auth/*`, `data/*`, `events/*`, `storage/*`.

## Install

Rust apps add the crates they use:

```sh
cargo add nsh-amplify-core nsh-amplify-auth nsh-amplify-storage
```

TSX apps add the package from a checkout until it is published, as a path dependency in the app's `nsh.json`:

```json
{
  "dependencies": {
    "nsh-amplify": { "path": "path/to/amplify/tsx" }
  }
}
```

Needs NSH 0.11.0 or later. `nsh-amplify` re-exports core at the top level and each product as a namespace (`auth`, `data`, `events`, `storage`); the subpath imports in the table above work too.

## Configure

Load the outputs file once at startup. Any `version` starting with `1` is accepted, up to the current `1.5`.

```rust
let outputs = nsh_amplify_core::from_config(include_str!("../amplify_outputs.json"))?;
let app = nsh_amplify_core::configure(outputs);
```

```tsx
import outputs from "./amplify_outputs.json";
import { configure, fromValue } from "nsh-amplify/core";
import { DataClient, dataConfigFromOutputs } from "nsh-amplify/data";

const app = configure(fromValue(outputs));
const data = new DataClient(dataConfigFromOutputs(app.outputs.data!));
```

`EventsClient` is built the same way, from `eventsConfigFromOutputs(app.outputs.events!)`. `Auth` takes `app`, and `AmplifyStorage.fromOutputs` takes `app.outputs`.

## Events

Subscribe with a handler set and an optional `refreshAuth`. Refetch state in `ready`, which runs after every acknowledgement.

```tsx
import { AmplifyError } from "nsh-amplify/core";
import { EventsClient, eventsConfigFromOutputs, type Authorization } from "nsh-amplify/events";

const events = new EventsClient(eventsConfigFromOutputs(app.outputs.events!));

async function userAuth(): Promise<Authorization> {
  const session = await auth.fetchAuthSession();
  if (!session.tokens) throw new AmplifyError("auth/not-authorized", "signed out");
  return { mode: "AMAZON_COGNITO_USER_POOLS", token: session.tokens.idToken };
}

const subscription = events.subscribe("/default/chat", await userAuth(), {
  next: (event) => renderMessage(event),
  ready: () => void refetchMessages(),
  reconnecting: (error) => setStatus(`reconnecting after ${error.code}`),
  error: (error) => setStatus(`stopped: ${error.code}`),
}, { refreshAuth: userAuth });
```

A subscription the server has acknowledged once survives a lost socket. The client waits, then subscribes again with the same id, up to 10 attempts in a row, with backoff from 1 s doubling to 30 s and jitter. The attempt count starts over once a subscription has stayed up for `maxDelayMs` (30 s by default). `reconnect: false` in the `EventsClient` options sends every loss to `error`. Events missed while disconnected are not replayed, so refetch in `ready`. Publishes in flight when the socket drops reject and are never re-sent, because they may already have been delivered. A subscription that fails before its first acknowledgement, or gets a server error frame, goes to `error` at once.

`next(event)` gets each event. `ready()` runs after every acknowledgement. `reconnecting(error)` runs before each retry. `error(error)` runs at most once, when the subscription ends for good, and never after `unsubscribe()` or `close()`. `refreshAuth()` runs before each attempt; a rejection with `core/network` or `core/timeout` counts as a failed attempt, and any other rejection ends the subscription.

Rust apps drive `EventsConnection` themselves, and Data subscriptions do not reconnect.

## Storage

Storage signs every S3 request as a presigned URL (rusty-s3, query-string SigV4), so requests carry no `Authorization`, `Host` or `Content-Length` header and work under browser `fetch` rules. Each operation asks your session provider for fresh Identity Pool credentials; wire it to Auth. Every request is signed when it is sent, so a long multipart upload or `list` never sends a URL past its 5-minute lifetime, and the provider is asked again if the credentials expire mid-operation.

```rust
use nsh_amplify_storage::{AmplifyStorage, GetUrlOptions, ListOptions, StorageSession, UploadOptions};

let storage = AmplifyStorage::from_outputs(app.outputs())?.with_session(move || {
    Box::pin(async move {
        // Identity Pool credentials and identity from nsh-amplify-auth.
        Ok(StorageSession { credentials, identity_id: Some(identity_id), authenticated: true, groups: vec![] })
    })
});

storage.upload_data("private/{entity_id}/avatar.png", bytes, UploadOptions::default()).await?;
let url = storage.get_url("private/{entity_id}/avatar.png", GetUrlOptions::default()).await?;
let page = storage.list("public/", ListOptions { exclude_subpaths: true, ..Default::default() }).await?;
```

```tsx
import { AmplifyStorage } from "nsh-amplify/storage";

const storage = AmplifyStorage.fromOutputs(outputs).withSession(async () => ({
  credentials, identityId, authenticated: true, groups: [],
}));
await storage.uploadData("private/{entity_id}/avatar.png", bytes, { contentType: "image/png" });
const { url } = await storage.getUrl("private/{entity_id}/avatar.png", { expiresInSeconds: 600 });
```

| Rust | TSX | S3 |
|---|---|---|
| `upload_data` | `uploadData` | `PutObject` up to 5 MiB, multipart above it |
| `download_data` | `downloadData` | `GetObject` |
| `get_properties` | `getProperties` | `HeadObject`; allowed by `list` (as Amplify documents) or `get` |
| `get_url` | `getUrl` | presigned `GetObject` URL |
| `remove` | `remove` | `DeleteObject` |
| `list` | `list` | `ListObjectsV2`, one page or all |
| `list_locations` | `listLocations` | none; reads the path rules |

### Gen 2 paths

Paths are full S3 keys, not Gen 1 `public/`, `protected/` or `private/` access levels. `{entity_id}` in a path is replaced with the caller's Identity Pool identity id. A path must not start with `/` or contain `.` or `..` segments.

Before any request, storage checks the bucket's `paths` rules from `amplify_outputs.json` the way the backend's IAM policies apply them:

- `guest` applies to unauthenticated sessions, `authenticated` to signed-in ones.
- `groups<Name>` applies to members of the Cognito group `<Name>`.
- `entityidentity` applies to a signed-in session whose identity id fills the `{entity_id}` segment.
- The most specific matching path wins, so `admin/reports/*` overrides `admin/*`.
- A key no path covers is refused. A bucket with no `paths` (older outputs) is left to S3.

The check saves a round trip; S3 has the last word. Cognito gives a member of a group that group's role *instead of* the authenticated role, so S3 can refuse a group member something `authenticated` or `entityidentity` allows here.

Upload multipart parts are 5 MiB, larger when 10,000 parts would not cover the file. A failed or cancelled multipart upload sends `AbortMultipartUpload`. The bucket's CORS must expose `ETag`, which Amplify Gen 2 buckets do. Amplify does not add a lifecycle rule for unfinished uploads: add `AbortIncompleteMultipartUpload` to the bucket if you upload large files. Those CORS rules do not expose `x-amz-meta-*` or `x-amz-version-id`, so on the web `get_properties` reports no metadata or version. Presigned URLs default to 15 minutes and never outlive the credentials that signed them. `expires_in` takes 1 second to 7 days; anything outside that is refused with `core/invalid-argument`. A request that goes unanswered for 30 seconds, plus time for its body, fails with `core/timeout`; `with_request_timeout` changes that. Downloads and the end of a multipart upload get 10 minutes.

| Code | Meaning |
|---|---|
| `storage/no-bucket` | No storage section, or no bucket with that name |
| `storage/invalid-path` | Empty path, leading `/`, or a `.` / `..` segment |
| `storage/no-identity-id` | The path has `{entity_id}` and the session has no identity id |
| `storage/no-credentials` | No session provider was set |
| `storage/credentials-expired` | The credentials expired, locally or per S3 (`ExpiredToken`) |
| `storage/url-expired` | S3 refused the request's time window: it expired, or the device clock is wrong; retry to re-sign |
| `storage/unauthorized` | The path rules or S3 (403) refused the action |
| `storage/not-found` | S3 404, `NoSuchKey` or `NoSuchUpload` |
| `storage/canceled` | The upload's `CancelToken` fired |
| `storage/unknown` | Any other S3 failure; `native_code` holds the S3 error code |

## Platform rules

- No `wasm-bindgen` or `js-sys` anywhere in the Cargo graph. NSH loads the WASM module itself. CI fails if `cargo tree -e features --target wasm32-unknown-unknown` mentions either.
- No `SystemTime::now()`, `jiff::Timestamp::now()` or `OffsetDateTime::now_utc()`; they panic on `wasm32-unknown-unknown`. Time comes from `nsh_core::time::unix_ms()`, or from a `unix_ms` argument in tests. Storage calls rusty-s3's `sign_with_time`, never `sign`.
- No `Host` or `Content-Length` request headers, and no custom WebSocket handshake headers on the web.
- No AWS SDK, `reqwest`, `hyper`, `ring` or `aws-lc-rs`. Crypto is pure Rust (`hmac`, `sha2`).
- No secrets in logs. `Debug` on requests, handshakes, frames, results and events prints lengths and ids, never API keys, JWTs, signatures, session tokens, payloads or file bytes. Storage strips URL queries from transport error messages.

[AGENTS.md](AGENTS.md) has the full list.

## Develop

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --target wasm32-unknown-unknown
cargo tree -e features --target wasm32-unknown-unknown | grep -E 'wasm-bindgen|js-sys'   # must print nothing
(cd tsx && bun test)
```

Tests run offline against `fixtures/amplify_outputs.json`, a synthetic Gen 2 outputs file with no real account ids or credentials, and against fixed signing vectors. `tsx/storage/tests` checks that the TSX signer reproduces the presigned URL pinned in the Rust test `presigned_get_matches_the_parity_vector`, and the data and events suites pin the same handshakes as their crates.

## License

MIT
