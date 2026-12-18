# AGENTS.md

Hard rules for humans and coding agents in `SuperNSH/amplify`.

- The main branch is `master`.
- Commit small changes with a short conventional message. No attribution lines.
- Comments are 1-2 lines and state a non-obvious constraint.
- Docs read like a competent human wrote them: direct, concrete, no marketing filler.
- Dead code is deleted. No speculative abstractions.
- Every behaviour change needs a test.
- An operation resolves exactly once: success, a coded failure, or a cancel. It never hangs.
- Never log tokens, passwords, secret keys, session tokens, API keys, or message bodies. Error messages name codes, not secrets.

## Releasing

Add a `## [X.Y.Z] - YYYY-MM-DD` entry at the top of `CHANGELOG.md` and push to `master` once CI is green. The Changelog Release workflow bumps the version, tags `vX.Y.Z`, creates the GitHub release and publishes the five crates to crates.io. Do not bump versions or push tags by hand: a crates.io version cannot be replaced. To finish a release that stopped halfway: `gh workflow run changelog-release.yml`, or `gh workflow run publish.yml -f tag=vX.Y.Z`.

## Amplify invariants

- **Pure tier vs. Native tier**: The pure tier and native tier stay separate. A product that only exists natively fails via `PureHost` (`ERR_FEATURE_UNAVAILABLE_ON_PLATFORM` -> `core/unavailable`); it never fakes an answer.
- **Rust + TSX parity**: The Rust crates (`crates/nsh-amplify-*`) and the TSX package (`tsx/*`) keep the same error codes (`core/*`, `auth/*`, `data/*`, `events/*`, `storage/*`), names, and behavior. Keep the `nsh.json` and `tsx/nsh.json` export maps identical apart from the root map's `tsx/` prefix (CI checks this).
- **No `wasm-bindgen` / `js-sys` anywhere in the Cargo graph**: The `nsh-js` that ships with NSH 0.10.1 uses its own WASM loader (`env.__nsh_random_fill`, `nsh_core::time::unix_ms()`). Never enable `getrandom/wasm_js`, `rusty-s3/wasm_bindgen`, `jiff/js`, `time/wasm-bindgen`, or `chrono` default features (`wasmbind`). CI must fail if `cargo tree -e features --target wasm32-unknown-unknown` contains `wasm-bindgen` or `js-sys`.
- **No `aws-sdk-*`, `reqwest`, `hyper`, `aws-lc-rs`, `ring`, `reqsign`, `sonic-rs`, `simd-json`**: Stick with `serde` + `serde_json`, pure-Rust `hmac 0.13` + `sha2 0.11`, `num-bigint` (default-features = false), and `rusty-s3 0.12` (default features, NO `wasm_bindgen`).
- **Clock rule**: Never call `std::time::SystemTime::now()`, `jiff::Timestamp::now()`, or `time::OffsetDateTime::now_utc()` (all panic on `wasm32-unknown-unknown`). Always inject timestamps from `nsh_core::time::unix_ms()` (or explicit caller `unix_ms: i64` parameter for deterministic unit tests).
- **Browser `fetch` & `WebSocket` rules**:
  - Never add `Host` or `Content-Length` to `HttpRequest.headers` (browsers drop forbidden headers); SigV4 derives `host` from the URL for the canonical request.
  - Never pass custom WS handshake headers on web (browsers only allow empty headers). AppSync Real-Time (`graphql-ws`) and AppSync Events (`aws-appsync-event-ws`) pass auth via `Sec-WebSocket-Protocol: [protocol, "header-<base64url-no-pad>"]` (or `?header=<b64>&payload=e30=` for GraphQL Real-Time only).
  - Never send `credentials: "include"` on Cognito CORS requests (`ACAO: *`).
- **No real credentials or account IDs**: Tests use synthetic fixtures in `fixtures/amplify_outputs.json` and deterministic protocol test vectors.

## Shared `nsh-amplify-core` Public API Contract (for parallel crate builds)

All downstream crates (`auth`, `data`, `events`, `storage`) import these exact items from `nsh_amplify_core`:
- `error`: `AmplifyError { pub code: String, pub message: String, pub native_code: Option<String> }`, `AmplifyError::new(code, msg)`, `AmplifyError::from_host_code(native_code, msg)`, `AmplifyError::from_transport_message(msg)`, constants `ACCESS_DENIED` (`"core/access-denied"`), `HOST_ERROR`, `UNAVAILABLE` (`"core/unavailable"`), `TIMEOUT`, `NETWORK`, `INVALID_ARGUMENT`, `NO_APP`, `PARSE_ERROR`.
- `config`: `AmplifyOutputs` (accepts any `version.starts_with("1")`, including `"1.5"`), `AuthOutputs`, `DataOutputs`, `StorageOutputs`, `StorageBucketOutputs`, `EventsOutputs` (parsed from `custom.events`), `from_config(&str) -> Result<AmplifyOutputs, AmplifyError>`.
- `app`: `AmplifyApp`, `configure(outputs: AmplifyOutputs) -> AmplifyApp`, `get_app() -> Result<AmplifyApp, AmplifyError>`, `reset_app()`.
- `bus`: `EventBus`, `ListenerId`, `HubEvent { pub channel: String, pub event: String, pub payload: serde_json::Value }`.
- `host`: `AmplifyHost`, `HostChannel`, `NativeHost`, `PureHost`, `HostCallFuture`.
- `sigv4`: `AwsCredentials { pub access_key_id: String, pub secret_access_key: String, pub session_token: Option<String>, pub expiration_unix_ms: Option<i64> }`, `SigV4Request<'a> { pub method: &'a str, pub url: &'a str, pub region: &'a str, pub service: &'a str, pub headers: &'a [(String, String)], pub payload: &'a [u8], pub unix_ms: i64 }`, `SignedHeaders { pub authorization: String, pub amz_date: String, pub content_sha256: String, pub security_token: Option<String>, pub host: String }`, `sign_request(creds: &AwsCredentials, req: &SigV4Request<'_>) -> Result<SignedHeaders, AmplifyError>`.
- `transport`: `join_url(base, path) -> String`, `send(HttpRequest) -> Result<HttpResponse, AmplifyError>`, `now_unix_ms() -> i64`.
