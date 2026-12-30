# Changelog

## [0.5.1] - 2026-12-30

- Require NSH 0.12.0.

## [0.5.0] - 2026-12-28

- **Breaking (Rust):** `Auth`, `DataClient` and `EventsClient` are single-threaded (`!Send`). With the `native-socket` feature, `NativeSocket::new()` returns a `Result` and fails with `core/invalid-argument` when no rustls `CryptoProvider` is installed.
- **Breaking:** supported Cognito challenges report `auth/challenge-required` instead of `auth/unsupported-challenge`. A locked or refusing secret store fails with `auth/store-failed`.
- **Breaking:** TSX apps build two native crates, listed in the `nsh.json` dependencies, so they need a Rust toolchain. Linux builds need the GTK 4 development packages.
- Tokens are kept in the Keychain, Android Keystore, Windows Credential Manager or Secret Service. An old record is moved on first start and deleted, so users stay signed in. The web keeps its earlier store.
- New: sign-up, password reset, attributes, MFA setup, device remembering, user deletion, `confirmSignIn` for Cognito challenges, hosted UI sign-in with PKCE, and global sign-out.
- New in Storage: upload and download by file path, ranged and resumable transfers, progress, cancel, pause and object copy.
- New: a Rust realtime client for Data and Events, an Auth session provider for Storage, Data and Events, and `redact_secrets` in Rust.
- Sign-out revokes the refresh token when it can. A failed Identity Pool call no longer discards valid tokens; the session carries `credentialsError`.
- Throttled and safe-to-repeat requests are retried, and a large clock skew is corrected once. GraphQL requests and HTTP publishes have an overall deadline of 30 seconds, adjustable per client.
- Data subscriptions reconnect by default, and the error handler runs only after the retries are used up.
- S3 works in the China regions.
- Requires `nsh-secure-storage` 0.6.
- Tested against fake services. Not tested yet against a real AWS account.
- [CI](https://github.com/SuperNSH/amplify/pull/2) passed in full on the commit before the update to `nsh-secure-storage` 0.6; with it, the tests passed locally on macOS, an iOS simulator, an Android phone, Windows and Linux on 2026-12-28.

## [0.4.0] - 2026-12-27

- Require NSH 0.11.1.

## [0.3.0] - 2026-12-24

- Require NSH 0.11.0.

## [0.2.0] - 2026-12-18

- Require NSH 0.10.0.
- Reconnect Events subscriptions after a lost socket.
- Check password sign-in and token refresh in the smoke app.

## [0.1.0] - 2026-12-10

- First release on crates.io, for NSH 0.9: `nsh-amplify-core`, `nsh-amplify-auth`, `nsh-amplify-data`, `nsh-amplify-events` and `nsh-amplify-storage`.
- CI run [48520914008](https://github.com/SuperNSH/amplify/actions/runs/48520914008) was green on every job.
