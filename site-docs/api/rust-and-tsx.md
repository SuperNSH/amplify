---
title: Rust & TSX API
summary: Main public exports of the five crates and TSX entry points.
---

## Core

**Rust, `nsh_amplify_core`:** `AmplifyApp`, `configure`, `get_app`, `reset_app`, `from_config`, `from_value`, `AmplifyOutputs`, `AuthOutputs`, `DataOutputs`, `EventsOutputs`, `StorageOutputs`, `StorageBucketOutputs`, `AmplifyError`, `is_stable_code`, `EventBus`, `HubEvent`, `ListenerId`, `AmplifyHost`, `HostChannel`, `HostCallFuture`, `NativeHost`, `PureHost`, `AwsCredentials`, `SigV4Request`, `SignedHeaders`, `sign_request`, `HttpRequest`, `HttpResponse`, `send`, `with_timeout`, `join_url`, `now_unix_ms`, `redact_text`, `redact_url`.

**TSX, `nsh-amplify/core`:** `AmplifyApp`, `configure`, `getApp`, `resetApp`, `fromConfig`, `fromValue`, `storageBucket`, `AmplifyError`, `CORE_CODES`, `fromHostCode`, `fromTransportMessage`, `toAmplifyError`, `isStableCode`, `EventBus`, `createHost`, `NativeHost`, `PureHost`, `signRequest`, `canonicalRequest`, `toHeaders`, `amzDate`, `civilFromDays`, `send`, `withTimeout`, `joinUrl`, `nowUnixMs`, `checkHeaders`, `headerRecord`, `redactText`, `redactUrl`, `redactSecrets`, with their types.

## Auth

**Rust, `nsh_amplify_auth`:** `Auth` (`new`, `with_env`, `sign_in`, `sign_out`, `fetch_auth_session`, `current_user`, `user`), `AuthEnv`, `AuthUser`, `AuthTokens`, `AuthSession`, `KeyValueStore`, `EngineStore`, `MemoryStore`, `Transport`, `FetchTransport`, `TransportFuture`, `RandomSource`, `SystemRandom`, `SrpClient`, `PasswordClaim`, `HUB_CHANNEL`, `REFRESH_MARGIN_MS`, `TOKEN_REFRESH_MARGIN_MS`, `REQUEST_TIMEOUT_MS`.

**TSX, `nsh-amplify/auth`:** `Auth` (`signIn`, `signOut`, `fetchAuthSession`, `authStateReady`, `currentUser`), `AUTH_CODES`, `isSessionLost`, `wireError`, the store, transport and random types above, and `awsDomain`, `userPoolProvider`, `sessionKey`, `guestIdentityKey`, `cognitoTimestamp`, `padHex`, `poolName`.

## Data

**Rust, `nsh_amplify_data`:** `DataClient` (`new`, `config`, `endpoint`, `api_key`, `graphql`, `connect`), `DataConfig`, `AuthMode`, `Authorization`, `GraphQLRequest`, `GraphQLResponse`, `GraphQLError`, `build_request`, `graphql`, `parse_response`, `RealtimeConnection`, `RealtimeEvent`, `Action`, `RealtimeEndpoint`, `SocketRequest`, `ConnectAuthTransport`, `connect_request`.

**TSX, `nsh-amplify/data`:** `DataClient` (`apiKey`, `graphql`, `subscribe`, `close`), `dataConfigFromOutputs`, `graphql`, `buildRequest`, `parseResponse`, `requestBody`, `RealtimeConnection`, `realtimeEndpoint`, `connectRequest`, `httpHeaders`, `headerObject`, `parseAuthMode`, `DATA_CODES`, with their types.

## Events

**Rust, `nsh_amplify_events`:** `EventsClient` (`new`, `config`, `endpoint`, `api_key`, `publish`, `connect`), `EventsConfig`, `AuthMode`, `Authorization`, `EventsConnection`, `EventsEvent`, `Action`, `EventsEndpoint`, `SocketRequest`, `connect_request`, `publish`, `build_publish_request`, `parse_publish_response`, `PublishResult`, `PublishSuccess`, `PublishFailure`, `validate_channel`, `validate_id`, `MAX_BATCH`.

**TSX, `nsh-amplify/events`:** `EventsClient` (`apiKey`, `publish`, `publishRealtime`, `subscribe`, `close`), `eventsConfigFromOutputs`, `EventsConnection`, `publish`, `buildPublishRequest`, `parsePublishResponse`, `validateChannel`, `validateBatch`, `validateId`, `MAX_BATCH`, `RECONNECT_DEFAULTS`, `backoffMs`, `EVENTS_CODES`, with their types.

## Storage

**Rust, `nsh_amplify_storage`:** `AmplifyStorage` (`new`, `from_outputs`, `with_session`, `with_transport`, `with_clock`, `with_request_timeout`, and the operations in the [storage guide](/amplify/latest/docs/guides/storage/)), `StorageSession`, `SessionFuture`, `UploadOptions`, `GetUrlOptions`, `ListOptions`, `CancelToken`, their result types, `check_access`, `resolve_path`, `locations`, `S3Signer`, and the `storage/*` code constants.

**TSX, `nsh-amplify/storage`:** `AmplifyStorage` (`fromOutputs`, `withSession`, `withTransport`, `withClock`, `withRequestTimeout`, and the operations), `CancelToken`, `fetchTransport`, `StorageSession`, the option and result types, `checkAccess`, `resolvePath`, `locations`, `S3Signer`, and the code constants.

The root `nsh-amplify` import re-exports core and offers `auth`, `data`, `events` and `storage` as namespaces.

Sources: [TSX entry points](https://github.com/SuperNSH/amplify/blob/master/tsx/index.ts), [core](https://github.com/SuperNSH/amplify/blob/master/crates/nsh-amplify-core/src/lib.rs), [auth](https://github.com/SuperNSH/amplify/blob/master/crates/nsh-amplify-auth/src/lib.rs), [data](https://github.com/SuperNSH/amplify/blob/master/crates/nsh-amplify-data/src/lib.rs), [events](https://github.com/SuperNSH/amplify/blob/master/crates/nsh-amplify-events/src/lib.rs), [storage](https://github.com/SuperNSH/amplify/blob/master/crates/nsh-amplify-storage/src/lib.rs).
