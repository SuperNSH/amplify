#[cfg(target_arch = "wasm32")]
use nsh_amplify_core::{AmplifyError, LocalFuture};

#[cfg(target_arch = "wasm32")]
use crate::store::AsyncKeyValueStore;

#[cfg(not(target_arch = "wasm32"))]
pub use platform::SecureStore;

#[cfg(target_arch = "wasm32")]
pub struct SecureStore;

#[cfg(target_arch = "wasm32")]
impl SecureStore {
    pub fn new() -> Self {
        Self
    }

    fn unavailable() -> AmplifyError {
        AmplifyError::from_host_code(
            "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM",
            "the web has no secret store; use EngineStore",
        )
    }
}

#[cfg(target_arch = "wasm32")]
impl Default for SecureStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_arch = "wasm32")]
impl AsyncKeyValueStore for SecureStore {
    fn get<'a>(&'a self, _key: &'a str) -> LocalFuture<'a, Result<Option<String>, AmplifyError>> {
        Box::pin(async { Err(Self::unavailable()) })
    }

    fn set<'a>(
        &'a self,
        _key: &'a str,
        _value: String,
    ) -> LocalFuture<'a, Result<(), AmplifyError>> {
        Box::pin(async { Err(Self::unavailable()) })
    }

    fn remove<'a>(&'a self, _key: &'a str) -> LocalFuture<'a, Result<(), AmplifyError>> {
        Box::pin(async { Err(Self::unavailable()) })
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod platform {
    use std::cell::Cell;

    use nsh_amplify_core::{AmplifyError, LocalFuture, with_timeout};
    use nsh_secure_storage::{
        ErrorKind, KeychainAccessibility, ReadOptions, SecureStorage, SecureStorageError,
        SecureStorageOptions, WriteOptions,
    };

    use crate::error::STORE_FAILED;
    use crate::store::AsyncKeyValueStore;

    const TIMEOUT_MS: u64 = 60_000;
    const PROBE_KEY: &str = "nsh.amplify.auth.keychain-probe";

    pub struct SecureStore {
        primary: SecureStorage,
        fallback: Option<SecureStorage>,
        chosen: Cell<Option<SecureStorage>>,
    }

    fn options(data_protection: bool) -> SecureStorageOptions {
        let mut options = SecureStorageOptions::default();
        for apple in [
            &mut options.platform.ios.apple,
            &mut options.platform.macos.apple,
        ] {
            apple.account_name = "nsh_amplify".to_owned();
            apple.accessibility = KeychainAccessibility::FirstUnlockThisDevice;
        }
        options.platform.macos.uses_data_protection_keychain = data_protection;
        options
    }

    impl SecureStore {
        pub fn new() -> Self {
            // why: macOS refuses the data protection keychain to apps without a keychain entitlement.
            let fallback = cfg!(target_os = "macos").then(|| SecureStorage::new(options(false)));
            Self::with_storage(SecureStorage::new(options(true)), fallback)
        }

        pub fn with_storage(primary: SecureStorage, fallback: Option<SecureStorage>) -> Self {
            Self {
                primary,
                fallback,
                chosen: Cell::new(None),
            }
        }

        // why: without the entitlement macOS can answer a read or a delete with "not found", so only a write tells.
        async fn storage(&self) -> Result<SecureStorage, SecureStorageError> {
            let Some(fallback) = self.fallback else {
                return Ok(self.primary);
            };
            if let Some(chosen) = self.chosen.get() {
                return Ok(chosen);
            }
            let options = WriteOptions::default();
            let chosen = match self.primary.write(PROBE_KEY, Some("probe"), &options).await {
                Ok(()) => {
                    self.primary.write(PROBE_KEY, None, &options).await?;
                    self.primary
                }
                Err(error) if error.kind() == ErrorKind::MissingEntitlement => fallback,
                Err(error) => return Err(error),
            };
            self.chosen.set(Some(chosen));
            Ok(chosen)
        }

        async fn run<T>(
            &self,
            call: impl AsyncFn(SecureStorage) -> Result<T, SecureStorageError>,
        ) -> Result<T, AmplifyError> {
            let work = async {
                let storage = self.storage().await.map_err(failed)?;
                call(storage).await.map_err(failed)
            };
            with_timeout(work, TIMEOUT_MS).await
        }
    }

    impl Default for SecureStore {
        fn default() -> Self {
            Self::new()
        }
    }

    fn failed(error: SecureStorageError) -> AmplifyError {
        let mut failed = AmplifyError::new(STORE_FAILED, error.message());
        failed.native_code = Some(error.code().to_owned());
        failed
    }

    impl AsyncKeyValueStore for SecureStore {
        fn get<'a>(
            &'a self,
            key: &'a str,
        ) -> LocalFuture<'a, Result<Option<String>, AmplifyError>> {
            Box::pin(self.run(async move |store: SecureStorage| {
                store
                    .read(key, &ReadOptions::default())
                    .await
                    .map(|value| value.map(|value| value.to_string()))
            }))
        }

        fn set<'a>(
            &'a self,
            key: &'a str,
            value: String,
        ) -> LocalFuture<'a, Result<(), AmplifyError>> {
            Box::pin(async move {
                self.run(async |store: SecureStorage| {
                    store
                        .write(key, Some(&value), &WriteOptions::default())
                        .await
                })
                .await
            })
        }

        fn remove<'a>(&'a self, key: &'a str) -> LocalFuture<'a, Result<(), AmplifyError>> {
            Box::pin(self.run(async move |store: SecureStorage| {
                store.write(key, None, &WriteOptions::default()).await
            }))
        }
    }

    #[cfg(test)]
    mod tests {
        use std::{collections::BTreeMap, sync::Arc};

        use nsh_secure_storage::{Backend, BackendFuture, MemoryBackend, PlatformOptions};
        use zeroize::Zeroizing;

        use super::*;

        struct Unentitled;

        fn unentitled<'a, T: 'a>() -> BackendFuture<'a, Result<T, SecureStorageError>> {
            Box::pin(async { Err(SecureStorageError::new(ErrorKind::MissingEntitlement)) })
        }

        impl Backend for Unentitled {
            fn store_id(&self, _: &PlatformOptions) -> String {
                "unentitled".to_owned()
            }

            fn write<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
                _: &'a str,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                unentitled()
            }

            fn read<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<Option<Zeroizing<String>>, SecureStorageError>>
            {
                unentitled()
            }

            fn contains_key<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<bool, SecureStorageError>> {
                unentitled()
            }

            fn delete<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                unentitled()
            }

            fn read_all<'a>(
                &'a self,
                _: &'a PlatformOptions,
            ) -> BackendFuture<'a, Result<BTreeMap<String, Zeroizing<String>>, SecureStorageError>>
            {
                unentitled()
            }

            fn delete_all<'a>(
                &'a self,
                _: &'a PlatformOptions,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                unentitled()
            }
        }

        struct UnentitledMac;

        impl Backend for UnentitledMac {
            fn store_id(&self, _: &PlatformOptions) -> String {
                "unentitled-mac".to_owned()
            }

            fn write<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
                _: &'a str,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                unentitled()
            }

            fn read<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<Option<Zeroizing<String>>, SecureStorageError>>
            {
                Box::pin(async { Ok(None) })
            }

            fn contains_key<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<bool, SecureStorageError>> {
                Box::pin(async { Ok(false) })
            }

            fn delete<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                Box::pin(async { Ok(()) })
            }

            fn read_all<'a>(
                &'a self,
                _: &'a PlatformOptions,
            ) -> BackendFuture<'a, Result<BTreeMap<String, Zeroizing<String>>, SecureStorageError>>
            {
                Box::pin(async { Ok(BTreeMap::new()) })
            }

            fn delete_all<'a>(
                &'a self,
                _: &'a PlatformOptions,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                Box::pin(async { Ok(()) })
            }
        }

        struct Locked;

        fn locked<'a, T: 'a>() -> BackendFuture<'a, Result<T, SecureStorageError>> {
            Box::pin(async { Err(SecureStorageError::new(ErrorKind::Locked)) })
        }

        impl Backend for Locked {
            fn store_id(&self, _: &PlatformOptions) -> String {
                "locked".to_owned()
            }

            fn write<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
                _: &'a str,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                locked()
            }

            fn read<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<Option<Zeroizing<String>>, SecureStorageError>>
            {
                locked()
            }

            fn contains_key<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<bool, SecureStorageError>> {
                locked()
            }

            fn delete<'a>(
                &'a self,
                _: &'a PlatformOptions,
                _: &'a str,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                locked()
            }

            fn read_all<'a>(
                &'a self,
                _: &'a PlatformOptions,
            ) -> BackendFuture<'a, Result<BTreeMap<String, Zeroizing<String>>, SecureStorageError>>
            {
                locked()
            }

            fn delete_all<'a>(
                &'a self,
                _: &'a PlatformOptions,
            ) -> BackendFuture<'a, Result<(), SecureStorageError>> {
                locked()
            }
        }

        fn backed(backend: Arc<dyn Backend>) -> SecureStorage {
            SecureStorage::with_backend(backend, SecureStorageOptions::default())
        }

        #[test]
        fn items_stay_on_this_device_and_never_sync() {
            let options = options(true);
            for apple in [&options.platform.ios.apple, &options.platform.macos.apple] {
                assert_eq!(
                    apple.accessibility,
                    KeychainAccessibility::FirstUnlockThisDevice
                );
                assert!(!apple.synchronizable);
            }
        }

        #[tokio::test]
        async fn a_value_round_trips_and_is_removed() {
            let store = SecureStore::with_storage(SecureStorage::memory(), None);
            assert_eq!(store.get("k").await.unwrap(), None);
            store.set("k", "v".to_owned()).await.unwrap();
            assert_eq!(store.get("k").await.unwrap().as_deref(), Some("v"));
            store.remove("k").await.unwrap();
            assert_eq!(store.get("k").await.unwrap(), None);
        }

        #[tokio::test]
        async fn an_unentitled_app_falls_back_to_the_login_keychain() {
            let fallback = backed(Arc::new(
                MemoryBackend::with_initial_values(BTreeMap::new()),
            ));
            let store = SecureStore::with_storage(backed(Arc::new(Unentitled)), Some(fallback));
            store.set("k", "v".to_owned()).await.unwrap();
            assert_eq!(store.get("k").await.unwrap().as_deref(), Some("v"));
        }

        #[tokio::test]
        async fn a_later_launch_reads_and_removes_what_the_fallback_holds() {
            let primary = backed(Arc::new(UnentitledMac));
            let login = SecureStorage::memory();
            let launch = || SecureStore::with_storage(primary, Some(login));
            launch().set("k", "v".to_owned()).await.unwrap();
            assert_eq!(launch().get("k").await.unwrap().as_deref(), Some("v"));
            launch().remove("k").await.unwrap();
            assert_eq!(
                login.read("k", &ReadOptions::default()).await.unwrap(),
                None
            );
        }

        #[tokio::test]
        async fn an_entitled_app_keeps_out_of_the_login_keychain() {
            let primary = SecureStorage::memory();
            let store = SecureStore::with_storage(primary, Some(backed(Arc::new(Locked))));
            store.set("k", "v".to_owned()).await.unwrap();
            assert_eq!(store.get("k").await.unwrap().as_deref(), Some("v"));
            assert!(
                !primary
                    .contains_key(PROBE_KEY, &Default::default())
                    .await
                    .unwrap()
            );
        }

        #[tokio::test]
        async fn a_locked_keychain_is_reported_and_asked_again() {
            let login = SecureStorage::memory();
            let store = SecureStore::with_storage(backed(Arc::new(Locked)), Some(login));
            let error = store.get("k").await.unwrap_err();
            assert_eq!(
                error.native_code.as_deref(),
                Some("ERR_SECURE_STORAGE_LOCKED")
            );
            assert!(store.chosen.get().is_none());
        }

        #[tokio::test]
        async fn a_refusal_without_a_fallback_is_a_store_failure() {
            let store = SecureStore::with_storage(backed(Arc::new(Unentitled)), None);
            let error = store.set("k", "v".to_owned()).await.unwrap_err();
            assert_eq!(error.code, STORE_FAILED);
            assert_eq!(
                error.native_code.as_deref(),
                Some("ERR_SECURE_STORAGE_MISSING_ENTITLEMENT")
            );
        }
    }
}
