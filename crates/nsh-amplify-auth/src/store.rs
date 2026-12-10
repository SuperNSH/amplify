use std::collections::BTreeMap;
use std::sync::Mutex;

use nsh_amplify_core::AmplifyError;
use serde_json::{Value as JsonValue, json};

use crate::error::STORE_FAILED;

/// A failed `set` must keep the old value and a failed `remove` must say so:
/// sign-out relies on it to never leave a refresh token behind silently.
pub trait KeyValueStore: Send + Sync {
    fn get(&self, key: &str) -> Option<String>;
    fn set(&self, key: &str, value: String) -> Result<(), AmplifyError>;
    fn remove(&self, key: &str) -> Result<(), AmplifyError>;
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

/// The engine's persistent `Storage` (`localStorage` on the web).
pub struct EngineStore;

impl KeyValueStore for EngineStore {
    fn get(&self, key: &str) -> Option<String> {
        nsh_core::storage::Storage::get_item(key)
    }

    fn set(&self, key: &str, value: String) -> Result<(), AmplifyError> {
        nsh_core::storage::Storage::set_item(key, value)
            .map_err(|_| store_failed("the device refused to store the value"))
    }

    // The engine's removal reports nothing, so read back to confirm it took.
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

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct StoredSession {
    pub username: String,
    pub user_id: String,
    pub access_token: String,
    pub id_token: String,
    pub refresh_token: String,
    pub expires_at_ms: i64,
    pub identity_id: Option<String>,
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
        json!({
            "v": 1,
            "username": self.username,
            "userId": self.user_id,
            "accessToken": self.access_token,
            "idToken": self.id_token,
            "refreshToken": self.refresh_token,
            "expiresAtMs": self.expires_at_ms,
            "identityId": self.identity_id,
        })
        .to_string()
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
