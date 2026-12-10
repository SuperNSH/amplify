use std::{future::Future, pin::Pin, sync::Arc};

use serde_json::Value as JsonValue;

use crate::error::AmplifyError;

pub type HostCallFuture = Pin<Box<dyn Future<Output = Result<JsonValue, AmplifyError>> + Send>>;

pub trait AmplifyHost: Send + Sync {
    fn available(&self) -> bool {
        true
    }
    fn call(&self, name: &str, args: JsonValue) -> HostCallFuture;
    fn post(&self, name: &str, args: JsonValue) -> Result<(), AmplifyError>;
}

pub trait HostChannel: Send + Sync {
    fn call(&self, name: String, args: JsonValue) -> HostCallFuture;
    fn post(&self, name: String, args: JsonValue) -> Result<(), AmplifyError>;
}

pub struct NativeHost {
    channel: Arc<dyn HostChannel>,
}

impl NativeHost {
    pub fn new(channel: Arc<dyn HostChannel>) -> Self {
        Self { channel }
    }
}

impl AmplifyHost for NativeHost {
    // A channel may answer with a raw native code; callers only ever see stable ones.
    fn call(&self, name: &str, args: JsonValue) -> HostCallFuture {
        let call = self.channel.call(name.to_owned(), args);
        Box::pin(async move { call.await.map_err(AmplifyError::into_stable) })
    }

    fn post(&self, name: &str, args: JsonValue) -> Result<(), AmplifyError> {
        self.channel
            .post(name.to_owned(), args)
            .map_err(AmplifyError::into_stable)
    }
}

pub struct PureHost;

impl AmplifyHost for PureHost {
    fn available(&self) -> bool {
        false
    }

    fn call(&self, name: &str, _args: JsonValue) -> HostCallFuture {
        let error = unavailable(name);
        Box::pin(async move { Err(error) })
    }

    fn post(&self, name: &str, _args: JsonValue) -> Result<(), AmplifyError> {
        Err(unavailable(name))
    }
}

fn unavailable(name: &str) -> AmplifyError {
    AmplifyError::from_host_code(
        "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM",
        format!("no host answers `{name}` in the pure tier; use the product's fetch transport"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RefusingChannel;

    impl HostChannel for RefusingChannel {
        fn call(&self, name: String, _args: JsonValue) -> HostCallFuture {
            Box::pin(async move {
                Err(AmplifyError::from_host_code(
                    "ERR_ACCESS_DENIED",
                    format!("`{name}` is not granted"),
                ))
            })
        }

        fn post(&self, name: String, _args: JsonValue) -> Result<(), AmplifyError> {
            Err(AmplifyError::from_host_code(
                "ERR_ACCESS_DENIED",
                format!("`{name}` is not granted"),
            ))
        }
    }

    #[tokio::test]
    async fn a_refused_channel_maps_to_access_denied() {
        let host = NativeHost::new(Arc::new(RefusingChannel));
        assert!(host.available());
        let error = host
            .call("amplify.auth.signIn", JsonValue::Null)
            .await
            .unwrap_err();
        assert_eq!(error.code, crate::error::ACCESS_DENIED);
        let error = host
            .post("amplify.analytics.record", JsonValue::Null)
            .unwrap_err();
        assert_eq!(error.native_code.as_deref(), Some("ERR_ACCESS_DENIED"));
    }

    struct RawChannel;

    impl HostChannel for RawChannel {
        fn call(&self, _name: String, _args: JsonValue) -> HostCallFuture {
            Box::pin(async { Err(AmplifyError::new("ETIMEDOUT", "slow")) })
        }

        fn post(&self, _name: String, _args: JsonValue) -> Result<(), AmplifyError> {
            Err(AmplifyError::new("ERR_ACCESS_DENIED", "no"))
        }
    }

    #[tokio::test]
    async fn a_raw_native_code_from_the_channel_becomes_a_stable_one() {
        let host = NativeHost::new(Arc::new(RawChannel));
        let error = host.call("x", JsonValue::Null).await.unwrap_err();
        assert_eq!(error.code, crate::error::TIMEOUT);
        assert_eq!(error.native_code.as_deref(), Some("ETIMEDOUT"));
        let error = host.post("x", JsonValue::Null).unwrap_err();
        assert_eq!(error.code, crate::error::ACCESS_DENIED);
    }

    #[tokio::test]
    async fn the_pure_tier_fails_every_native_call_and_post() {
        assert!(!PureHost.available());
        let error = PureHost
            .call("amplify.core.ping", JsonValue::Null)
            .await
            .unwrap_err();
        assert_eq!(error.code, crate::error::UNAVAILABLE);
        assert_eq!(
            error.native_code.as_deref(),
            Some("ERR_FEATURE_UNAVAILABLE_ON_PLATFORM")
        );
        let error = PureHost
            .post("amplify.core.ping", JsonValue::Null)
            .unwrap_err();
        assert_eq!(error.code, crate::error::UNAVAILABLE);
    }
}
