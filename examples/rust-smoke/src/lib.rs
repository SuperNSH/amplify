use std::rc::Rc;
use std::sync::{Arc, Mutex};

use nsh_amplify_auth::{
    AsyncKeyValueStore, Auth, AuthEnv, EngineStore, KeyValueStore, SecureStore, SignOutOptions,
    SystemRandom, Transport, TransportFuture,
};
use nsh_amplify_core::{AmplifyError, from_value, now_unix_ms};
use nsh_amplify_storage::{AmplifyStorage, SendFuture};
use nsh_core::element::HttpResponse;
use nsh_core::platform::{HttpBody, HttpHead, HttpRequest};
use nsh_core::prelude::*;
use serde_json::{Value, json};

const CLIENT_ID: &str = "exampleclientidrustsmoke";

#[component]
pub fn SmokeScreen() -> impl IntoElement {
    let status = signal("running".to_owned());
    let task = Owner::current().run(|| {
        spawn(async move {
            match smoke().await {
                Ok(()) => status.set("passed".to_owned()),
                Err(error) => status.set(format!(
                    "failed {} {:?}: {}",
                    error.code, error.native_code, error.message
                )),
            }
        })
    });
    let _task = stored(task);
    view().child(text(move || status.get()))
}

fn outputs() -> Value {
    json!({
        "version": "1.4",
        "auth": {
            "aws_region": "us-east-1",
            "user_pool_id": "us-east-1_EXAMPLE01",
            "user_pool_client_id": CLIENT_ID,
            "identity_pool_id": "us-east-1:00000000-0000-4000-8000-000000000000",
        },
        "storage": {
            "aws_region": "us-east-1",
            "bucket_name": "amplify-rust-smoke",
            "buckets": [{
                "name": "main",
                "bucket_name": "amplify-rust-smoke",
                "aws_region": "us-east-1",
                "paths": { "admin/*": { "groupsadmin": ["get", "write"] } },
            }],
        },
    })
}

fn jwt(claims: &str) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut body = String::new();
    for chunk in claims.as_bytes().chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (at, byte)| n | u32::from(*byte) << (16 - 8 * at));
        for at in 0..=chunk.len() {
            body.push(char::from(TABLE[(n >> (18 - 6 * at)) as usize & 63]));
        }
    }
    format!("eyJhbGciOiJub25lIn0.{body}.c2ln")
}

fn access_token() -> String {
    jwt(r#"{"sub":"sub-1","username":"alice","token_use":"access"}"#)
}

fn id_token() -> String {
    jwt(r#"{"sub":"sub-1","token_use":"id","cognito:groups":["admin"]}"#)
}

fn answer(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> HttpResponse {
    HttpResponse {
        head: HttpHead {
            status,
            headers,
            ..HttpHead::default()
        },
        body,
    }
}

#[derive(Default)]
struct FakeCognito {
    revoked: Mutex<Vec<String>>,
}

impl Transport for FakeCognito {
    fn send(&self, request: HttpRequest) -> TransportFuture {
        let target = request
            .headers
            .iter()
            .find(|(name, _)| name == "X-Amz-Target")
            .map(|(_, value)| value.rsplit('.').next().unwrap_or_default().to_owned())
            .unwrap_or_default();
        let body: Value = match &request.body {
            HttpBody::Bytes(bytes) => serde_json::from_slice(bytes).unwrap_or_default(),
            _ => Value::Null,
        };
        let reply = match target.as_str() {
            "GetTokensFromRefreshToken" => json!({ "AuthenticationResult": {
                "AccessToken": access_token(),
                "IdToken": id_token(),
                "ExpiresIn": 3600,
                "RefreshToken": "refresh-new",
            }}),
            "GetId" => json!({ "IdentityId": "us-east-1:identity" }),
            "GetCredentialsForIdentity" => json!({
                "IdentityId": "us-east-1:identity",
                "Credentials": {
                    "AccessKeyId": "ASIAFAKEFAKEFAKE0000",
                    "SecretKey": "fake-secret-key",
                    "SessionToken": "fake-session-token",
                    "Expiration": now_unix_ms() / 1000 + 3600,
                },
            }),
            "RevokeToken" => {
                let token = body["Token"].as_str().unwrap_or_default().to_owned();
                self.revoked.lock().expect("revoked lock").push(token);
                json!({})
            }
            _ => json!({}),
        };
        let response = answer(200, Vec::new(), reply.to_string().into_bytes());
        Box::pin(async move { Ok(response) })
    }
}

fn expect(condition: bool, what: &str) -> Result<(), AmplifyError> {
    if condition {
        Ok(())
    } else {
        Err(AmplifyError::new("core/invalid-argument", what))
    }
}

async fn smoke() -> Result<(), AmplifyError> {
    let key = format!("nsh.amplify.auth.{CLIENT_ID}.session");
    let app = nsh_amplify_core::AmplifyApp::new(from_value(&outputs())?);
    let cognito = Arc::new(FakeCognito::default());
    let secure = Rc::new(SecureStore::new());
    let engine = Arc::new(EngineStore);
    let open = || {
        let env = AuthEnv {
            transport: cognito.clone(),
            random: Arc::new(SystemRandom),
            clock: Arc::new(now_unix_ms),
        };
        Auth::with_secure_store(app.clone(), secure.clone(), engine.clone(), env)
    };

    let probe = format!("{key}.probe");
    secure.set(&probe, "probe".to_owned()).await?;
    expect(
        secure.get(&probe).await?.as_deref() == Some("probe"),
        "the secure store returned another value",
    )?;
    secure.remove(&probe).await?;
    secure.remove(&key).await?;
    let old = json!({
        "v": 1,
        "username": "alice",
        "userId": "sub-1",
        "accessToken": access_token(),
        "idToken": id_token(),
        "refreshToken": "refresh-old",
        "expiresAtMs": now_unix_ms() + 3_600_000,
        "identityId": null,
    });
    engine.set(&key, old.to_string())?;
    let first = open()?;
    first.auth_state_ready().await?;
    expect(
        first.current_user().is_some(),
        "the old session did not sign in",
    )?;
    expect(
        !engine.get(&key).unwrap_or_default().contains("refresh-old"),
        "the token is still in engine storage",
    )?;

    let restarted = Rc::new(open()?);
    restarted.auth_state_ready().await?;
    expect(
        restarted.current_user().is_some(),
        "the user did not survive",
    )?;
    restarted.fetch_auth_session(true).await?;
    expect(
        secure
            .get(&key)
            .await?
            .unwrap_or_default()
            .contains("refresh-new"),
        "the rotated token was not stored",
    )?;

    let objects = Rc::new(std::cell::RefCell::new(Vec::new()));
    let stored = Rc::clone(&objects);
    let storage = AmplifyStorage::from_outputs(app.outputs())?
        .with_auth(restarted.clone())
        .with_transport(move |request: HttpRequest| -> SendFuture {
            if request.method == "PUT"
                && let HttpBody::Bytes(bytes) = &request.body
            {
                stored.replace(bytes.clone());
            }
            let headers = vec![("etag".to_owned(), "\"e\"".to_owned())];
            let response = answer(200, headers, stored.borrow().clone());
            Box::pin(async move { Ok(response) })
        });
    storage
        .upload_data("admin/device.bin", vec![1, 2, 3], Default::default())
        .await?;
    let back = storage.download_data("admin/device.bin", None).await?;
    expect(back.body == [1, 2, 3], "the downloaded bytes differ")?;

    restarted.sign_out_with(SignOutOptions::default()).await?;
    expect(
        secure.get(&key).await?.is_none() && engine.get(&key).is_none(),
        "a store kept the session",
    )?;
    let revoked = cognito.revoked.lock().expect("revoked lock").clone();
    expect(revoked == ["refresh-new"], "the token was not revoked")
}
