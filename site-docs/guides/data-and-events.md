---
title: GraphQL and real-time events
summary: Query AppSync, subscribe to changes and publish events.
---

## Authorization

Each call takes an authorization: an API key, a user pool or OpenID token, a Lambda token, or IAM credentials with a region. Tokens are sent without a `Bearer` prefix. `client.apiKey()` returns the key from the outputs file, if there is one.

## Query

```tsx
import { getApp } from "nsh-amplify/core";
import { DataClient, dataConfigFromOutputs } from "nsh-amplify/data";

const client = new DataClient(dataConfigFromOutputs(getApp().outputs.data!));

export function listTodos(token: string) {
  return client.graphql(
    { query: "query { listTodos { items { id content } } }" },
    { mode: "AMAZON_COGNITO_USER_POOLS", token },
  );
}
```

```rust
use nsh_amplify_core::{AmplifyError, get_app};
use nsh_amplify_data::{Authorization, DataClient, DataConfig, GraphQLRequest, GraphQLResponse};

pub async fn list_todos(token: String) -> Result<GraphQLResponse, AmplifyError> {
    let app = get_app()?;
    let Some(data) = app.outputs().data.as_ref() else {
        return Err(AmplifyError::new("data/invalid-endpoint", "no data section"));
    };
    let client = DataClient::new(DataConfig::from_outputs(data)?)?;
    let request = GraphQLRequest {
        query: "query { listTodos { items { id content } } }".to_owned(),
        variables: serde_json::json!({}),
        operation_name: None,
    };
    client.graphql(&request, &Authorization::UserPool(token)).await
}
```

A successful reply can still carry GraphQL `errors` next to partial `data`, so check both. The Rust sample also needs `serde_json`.

## Publish an event

One publish takes 1 to 5 events.

```tsx
import { getApp } from "nsh-amplify/core";
import { EventsClient, eventsConfigFromOutputs } from "nsh-amplify/events";

const events = new EventsClient(eventsConfigFromOutputs(getApp().outputs.events!));

export function send(token: string, text: string) {
  return events.publish("/default/chat", [{ text }], { mode: "AMAZON_COGNITO_USER_POOLS", token });
}
```

```rust
use nsh_amplify_core::{AmplifyError, get_app};
use nsh_amplify_events::{Authorization, EventsClient, EventsConfig, PublishResult};

pub async fn send(token: String, text: String) -> Result<PublishResult, AmplifyError> {
    let app = get_app()?;
    let Some(events) = app.outputs().events.as_ref() else {
        return Err(AmplifyError::new("events/invalid-endpoint", "no events section"));
    };
    let client = EventsClient::new(EventsConfig::from_outputs(events)?)?;
    client
        .publish(
            "/default/chat",
            &[serde_json::json!({ "text": text })],
            &Authorization::UserPool(token),
        )
        .await
}
```

The result lists `successful` and `failed` events.

## Subscribe in TSX

```tsx
import { signal } from "nsh";
import { getApp } from "nsh-amplify/core";
import { EventsClient, eventsConfigFromOutputs } from "nsh-amplify/events";

const events = new EventsClient(eventsConfigFromOutputs(getApp().outputs.events!));
export const status = signal("connecting");

export function watch(token: string) {
  return events.subscribe("/default/chat", { mode: "AMAZON_COGNITO_USER_POOLS", token }, {
    next: (event) => console.log(event),
    ready: () => status.set("live"),
    reconnecting: (error) => status.set(`reconnecting after ${error.code}`),
    error: (error) => status.set(`stopped: ${error.code}`),
  });
}
```

Call `unsubscribe()` on the result when the screen closes. Once the server has acknowledged a subscription, a lost socket is retried up to 10 times in a row with growing delays. Events sent while disconnected are not replayed, so reload your data in `ready`. Pass `refreshAuth` in a fourth argument to get a fresh token before each retry. `reconnect: false` in the client options turns retries off.

`DataClient.subscribe` takes a GraphQL request and the handlers `next`, `ready`, `error` and `complete`. It does not reconnect.

In Rust, `connect` on either client returns the socket request and a connection state machine. Your code opens the socket and feeds it.
