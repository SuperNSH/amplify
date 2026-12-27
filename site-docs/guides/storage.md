---
title: S3 storage
summary: Upload, download, list and share files under Gen 2 path rules.
---

## Connect storage to Auth

Storage asks your session provider for credentials on each operation. Pass it the app's one `Auth`, from [Sign in and sessions](/amplify/latest/docs/guides/auth/).

```tsx
import { AmplifyError, getApp } from "nsh-amplify/core";
import { AmplifyStorage, NO_CREDENTIALS } from "nsh-amplify/storage";
import { auth } from "./auth";

const app = getApp();

const storage = AmplifyStorage.fromOutputs(app.outputs).withSession(async () => {
  const session = await auth.fetchAuthSession();
  if (!session.credentials) throw new AmplifyError(NO_CREDENTIALS, "no identity pool credentials");
  return {
    credentials: session.credentials,
    identityId: session.identityId,
    authenticated: session.tokens !== null,
    groups: [],
  };
});

export async function saveAvatar(bytes: Uint8Array) {
  await storage.uploadData("private/{entity_id}/avatar.png", bytes, { contentType: "image/png" });
  const { url } = await storage.getUrl("private/{entity_id}/avatar.png", { expiresInSeconds: 600 });
  return url;
}
```

```rust
use std::rc::Rc;

use nsh_amplify_auth::Auth;
use nsh_amplify_core::{AmplifyError, get_app};
use nsh_amplify_storage::{
    AmplifyStorage, GetUrlOptions, NO_CREDENTIALS, SessionFuture, StorageSession, UploadOptions,
};

pub fn storage(auth: Rc<Auth>) -> Result<AmplifyStorage, AmplifyError> {
    let app = get_app()?;
    Ok(AmplifyStorage::from_outputs(app.outputs())?.with_session(move || -> SessionFuture {
        let auth = Rc::clone(&auth);
        Box::pin(async move {
            let session = auth.fetch_auth_session(false).await?;
            let Some(credentials) = session.credentials else {
                return Err(AmplifyError::new(NO_CREDENTIALS, "no identity pool credentials"));
            };
            Ok(StorageSession {
                credentials,
                identity_id: session.identity_id,
                authenticated: session.tokens.is_some(),
                groups: Vec::new(),
            })
        })
    }))
}

pub async fn save_avatar(storage: &AmplifyStorage, bytes: Vec<u8>) -> Result<String, AmplifyError> {
    let path = "private/{entity_id}/avatar.png";
    storage
        .upload_data(path, bytes, UploadOptions::default())
        .await?;
    Ok(storage.get_url(path, GetUrlOptions::default()).await?.url)
}
```

The samples pass no groups. If your path rules use Cognito groups, fill `groups` with the user's group names.

## Paths

Paths are full S3 keys. `{entity_id}` is replaced with the caller's identity id. A path must not start with `/` or contain `.` or `..` segments. The client checks the bucket's path rules before it sends a request, and S3 has the last word.

## Operations

| Rust | TSX | What it does |
| --- | --- | --- |
| `upload_data` | `uploadData` | One `PutObject` up to 5 MiB, multipart above |
| `download_data` | `downloadData` | Reads an object |
| `get_properties` | `getProperties` | Reads object headers |
| `get_url` | `getUrl` | Presigned URL, 15 minutes by default, 7 days at most |
| `remove` | `remove` | Deletes an object |
| `list` | `list` | One page, or all pages |
| `list_locations` | `listLocations` | Lists the paths the session may reach |

## Errors

`storage/no-bucket`, `storage/invalid-path`, `storage/no-identity-id`, `storage/no-credentials`, `storage/credentials-expired`, `storage/url-expired`, `storage/unauthorized`, `storage/not-found`, `storage/canceled` and `storage/unknown`.

## Bucket settings

- The bucket's CORS rules must expose `ETag`. Amplify Gen 2 buckets do.
- On the web, object metadata and version are not reported, because those CORS rules do not expose them.
- Amplify adds no lifecycle rule for unfinished uploads. Add one if you upload large files.
