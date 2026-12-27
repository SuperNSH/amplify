use std::rc::Rc;

use nsh_amplify_core::AmplifyError;
use nsh_core::prelude::*;

use crate::secure::SecureStore;
use crate::store::AsyncKeyValueStore;

#[class]
pub struct NativeSecureStore {
    store: Rc<SecureStore>,
}

#[class]
impl NativeSecureStore {
    #[allow(clippy::new_without_default)]
    pub fn new() -> NativeSecureStore {
        NativeSecureStore {
            store: Rc::new(SecureStore::new()),
        }
    }

    pub async fn read(this: Instance<Self>, key: String) -> Result<Option<String>, JsError> {
        let store = this.with(|native| Rc::clone(&native.store));
        store.get(&key).await.map_err(into_js)
    }

    pub async fn write(this: Instance<Self>, key: String, value: String) -> Result<(), JsError> {
        let store = this.with(|native| Rc::clone(&native.store));
        store.set(&key, value).await.map_err(into_js)
    }

    pub async fn delete(this: Instance<Self>, key: String) -> Result<(), JsError> {
        let store = this.with(|native| Rc::clone(&native.store));
        store.remove(&key).await.map_err(into_js)
    }
}

fn into_js(error: AmplifyError) -> JsError {
    let code = error.native_code.unwrap_or(error.code);
    JsError::Error(error.message).with_code(&code)
}
