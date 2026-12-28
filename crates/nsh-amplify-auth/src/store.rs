use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use nsh_amplify_core::{AmplifyError, AmplifyHost, LocalFuture};
use serde_json::{Value as JsonValue, json};

use crate::error::STORE_FAILED;

/// A failed `set` must keep the old value and a failed `remove` must say so:
/// sign-out relies on it to never leave a refresh token behind silently.
pub trait KeyValueStore: Send + Sync {
    fn get(&self, key: &str) -> Option<String>;
    fn set(&self, key: &str, value: String) -> Result<(), AmplifyError>;
    fn remove(&self, key: &str) -> Result<(), AmplifyError>;

    #[doc(hidden)]
    fn secure_upgrade(&self) -> Option<Rc<dyn AsyncKeyValueStore>> {
        None
    }
}

pub trait AsyncKeyValueStore {
    fn get<'a>(&'a self, key: &'a str) -> LocalFuture<'a, Result<Option<String>, AmplifyError>>;
    fn set<'a>(&'a self, key: &'a str, value: String) -> LocalFuture<'a, Result<(), AmplifyError>>;
    fn remove<'a>(&'a self, key: &'a str) -> LocalFuture<'a, Result<(), AmplifyError>>;
}

pub struct HostStore {
    host: Arc<dyn AmplifyHost>,
}

impl HostStore {
    pub fn new(host: Arc<dyn AmplifyHost>) -> Self {
        Self { host }
    }

    async fn call(&self, name: &str, mut args: JsonValue) -> Result<JsonValue, AmplifyError> {
        args["options"] = json!({
            "ios": { "accessibility": "firstUnlockThisDevice" },
            "macos": { "accessibility": "firstUnlockThisDevice" },
            "android": null,
        });
        let call = self.host.call(name, args);
        nsh_amplify_core::with_timeout(call, HOST_TIMEOUT_MS).await
    }
}

const HOST_TIMEOUT_MS: u64 = 30_000;

impl AsyncKeyValueStore for HostStore {
    fn get<'a>(&'a self, key: &'a str) -> LocalFuture<'a, Result<Option<String>, AmplifyError>> {
        Box::pin(async move {
            let reply = self
                .call("secureStorage.read", json!({ "key": key }))
                .await?;
            Ok(reply
                .get("value")
                .and_then(JsonValue::as_str)
                .map(str::to_owned))
        })
    }

    fn set<'a>(&'a self, key: &'a str, value: String) -> LocalFuture<'a, Result<(), AmplifyError>> {
        Box::pin(async move {
            self.call("secureStorage.write", json!({ "key": key, "value": value }))
                .await
                .map(|_| ())
        })
    }

    fn remove<'a>(&'a self, key: &'a str) -> LocalFuture<'a, Result<(), AmplifyError>> {
        Box::pin(async move {
            self.call("secureStorage.delete", json!({ "key": key }))
                .await
                .map(|_| ())
        })
    }
}

#[derive(Default)]
pub struct MemoryStore {
    entries: Mutex<BTreeMap<String, String>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyValueStore for MemoryStore {
    fn get(&self, key: &str) -> Option<String> {
        self.entries
            .lock()
            .expect("memory store lock")
            .get(key)
            .cloned()
    }

    fn set(&self, key: &str, value: String) -> Result<(), AmplifyError> {
        self.entries
            .lock()
            .expect("memory store lock")
            .insert(key.to_owned(), value);
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<(), AmplifyError> {
        self.entries.lock().expect("memory store lock").remove(key);
        Ok(())
    }
}

pub struct EngineStore;

impl KeyValueStore for EngineStore {
    #[cfg(not(target_arch = "wasm32"))]
    fn secure_upgrade(&self) -> Option<Rc<dyn AsyncKeyValueStore>> {
        Some(Rc::new(crate::secure::SecureStore::new()))
    }

    fn get(&self, key: &str) -> Option<String> {
        nsh_core::storage::Storage::get_item(key)
    }

    fn set(&self, key: &str, value: String) -> Result<(), AmplifyError> {
        nsh_core::storage::Storage::set_item(key, value)
            .map_err(|_| store_failed("the device refused to store the value"))
    }

    // why: the engine's removal reports nothing, so read back to confirm it took.
    fn remove(&self, key: &str) -> Result<(), AmplifyError> {
        nsh_core::storage::Storage::remove_item(key);
        match nsh_core::storage::Storage::get_item(key) {
            None => Ok(()),
            Some(_) => Err(store_failed(
                "the device kept a value it was told to remove",
            )),
        }
    }
}

pub(crate) fn store_failed(message: &str) -> AmplifyError {
    AmplifyError::new(STORE_FAILED, message)
}

pub(crate) fn session_key(client_id: &str) -> String {
    format!("nsh.amplify.auth.{client_id}.session")
}

pub(crate) fn guest_identity_key(client_id: &str) -> String {
    format!("nsh.amplify.auth.{client_id}.guestIdentityId")
}

pub(crate) fn device_key(client_id: &str, user: &str) -> String {
    format!("nsh.amplify.auth.{client_id}.{user}.device")
}

pub(crate) fn redirect_key(client_id: &str) -> String {
    format!("nsh.amplify.auth.{client_id}.redirect")
}

pub(crate) fn signed_in_marker(username: &str, user_id: &str) -> String {
    json!({ "v": 1, "secure": true, "username": username, "userId": user_id }).to_string()
}

pub(crate) fn read_marker(text: &str) -> Option<(String, String)> {
    let record: JsonValue = serde_json::from_str(text).ok()?;
    if record.get("v").and_then(JsonValue::as_u64) != Some(1)
        || record.get("secure").and_then(JsonValue::as_bool) != Some(true)
    {
        return None;
    }
    let string = |name| {
        record
            .get(name)
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
    };
    Some((string("username")?, string("userId")?))
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Device {
    pub key: String,
    pub group_key: String,
    pub password: String,
}

impl Device {
    pub(crate) fn encode(&self) -> String {
        json!({
            "v": 1,
            "deviceKey": self.key,
            "deviceGroupKey": self.group_key,
            "devicePassword": self.password,
        })
        .to_string()
    }

    pub(crate) fn decode(text: &str) -> Option<Self> {
        let record: JsonValue = serde_json::from_str(text).ok()?;
        let string = |name| {
            record
                .get(name)
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
        };
        Some(Self {
            key: string("deviceKey")?,
            group_key: string("deviceGroupKey")?,
            password: string("devicePassword")?,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct StoredSession {
    pub username: String,
    pub user_id: String,
    pub access_token: String,
    pub id_token: String,
    pub refresh_token: String,
    pub expires_at_ms: i64,
    pub identity_id: Option<String>,
    pub device_key: Option<String>,
    pub oauth: bool,
}

impl std::fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSession")
            .field("user_id", &self.user_id)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl StoredSession {
    pub(crate) fn encode(&self) -> String {
        let mut record = json!({
            "v": 1,
            "username": self.username,
            "userId": self.user_id,
            "accessToken": self.access_token,
            "idToken": self.id_token,
            "refreshToken": self.refresh_token,
            "expiresAtMs": self.expires_at_ms,
            "identityId": self.identity_id,
        });
        if let Some(device_key) = &self.device_key {
            record["deviceKey"] = json!(device_key);
        }
        if self.oauth {
            record["oauth"] = json!(true);
        }
        record.to_string()
    }

    pub(crate) fn decode(text: &str) -> Option<Self> {
        let record: JsonValue = serde_json::from_str(text).ok()?;
        if record.get("v").and_then(JsonValue::as_u64) != Some(1) {
            return None;
        }
        let string = |name: &str| {
            record
                .get(name)
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
        };
        Some(Self {
            username: string("username")?,
            user_id: string("userId")?,
            access_token: string("accessToken")?,
            id_token: string("idToken")?,
            refresh_token: string("refreshToken")?,
            expires_at_ms: record.get("expiresAtMs").and_then(JsonValue::as_i64)?,
            identity_id: string("identityId"),
            device_key: string("deviceKey"),
            oauth: record.get("oauth").and_then(JsonValue::as_bool) == Some(true),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> StoredSession {
        StoredSession {
            username: "alice".to_owned(),
            user_id: "sub-1".to_owned(),
            access_token: "access-secret".to_owned(),
            id_token: "id-secret".to_owned(),
            refresh_token: "refresh-secret".to_owned(),
            expires_at_ms: 1_000_000,
            identity_id: Some("us-east-1:abc".to_owned()),
            device_key: None,
            oauth: false,
        }
    }

    #[test]
    fn the_record_round_trips_through_camel_case_json() {
        let text = record().encode();
        assert!(text.contains("\"refreshToken\"") && text.contains("\"identityId\""));
        assert_eq!(StoredSession::decode(&text), Some(record()));
        let mut no_identity = record();
        no_identity.identity_id = None;
        assert_eq!(
            StoredSession::decode(&no_identity.encode()),
            Some(no_identity)
        );
    }

    #[test]
    fn a_record_written_before_devices_and_redirects_still_restores() {
        let old = r#"{"v":1,"username":"alice","userId":"sub-1","accessToken":"a","idToken":"i","refreshToken":"r","expiresAtMs":5,"identityId":null}"#;
        let session = StoredSession::decode(old).unwrap();
        assert_eq!(session.refresh_token, "r");
        assert!(session.device_key.is_none() && !session.oauth);
    }

    #[test]
    fn the_signed_in_marker_names_the_user_and_holds_no_token() {
        let marker = signed_in_marker("alice", "sub-1");
        assert_eq!(
            read_marker(&marker),
            Some(("alice".to_owned(), "sub-1".to_owned()))
        );
        assert!(!marker.to_ascii_lowercase().contains("token"));
        assert_eq!(StoredSession::decode(&marker), None);
        assert_eq!(read_marker(&record().encode()), None);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn only_the_engine_store_moves_to_the_secure_store() {
        assert!(MemoryStore::new().secure_upgrade().is_none());
    }

    #[test]
    fn a_corrupt_or_foreign_record_is_absent() {
        assert_eq!(StoredSession::decode("not json"), None);
        assert_eq!(StoredSession::decode(r#"{"v":2}"#), None);
        assert_eq!(StoredSession::decode(r#"{"v":1,"username":"a"}"#), None);
    }

    #[test]
    fn debug_never_prints_tokens() {
        let text = format!("{:?}", record());
        assert!(!text.contains("secret"));
    }

    #[test]
    fn keys_name_the_client_and_the_memory_store_keeps_values() {
        assert_eq!(session_key("c1"), "nsh.amplify.auth.c1.session");
        assert_eq!(
            guest_identity_key("c1"),
            "nsh.amplify.auth.c1.guestIdentityId"
        );
        let store = MemoryStore::new();
        store.set("k", "v".to_owned()).unwrap();
        assert_eq!(store.get("k").as_deref(), Some("v"));
        store.remove("k").unwrap();
        assert_eq!(store.get("k"), None);
    }
}
