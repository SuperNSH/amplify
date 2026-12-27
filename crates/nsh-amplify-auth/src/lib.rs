pub mod auth;
pub mod error;
mod flight;
mod native;
pub mod random;
pub mod secure;
pub mod srp;
pub mod store;
pub mod wire;

pub use crate::auth::{
    Auth, AuthEnv, AuthSession, AuthTokens, AuthUser, Browser, CodeDelivery, ConfirmSignInOptions,
    FetchTransport, HUB_CHANNEL, MfaPreference, MfaType, NshBrowser, REDIRECT_TIMEOUT_MS,
    REFRESH_MARGIN_MS, REQUEST_TIMEOUT_MS, SignInChallenge, SignInWithRedirectOptions,
    SignOutOptions, SignUpResult, TOKEN_REFRESH_MARGIN_MS, Transport, TransportFuture,
};
pub use crate::native::NativeSecureStore;
pub use crate::random::{RandomSource, SystemRandom};
pub use crate::secure::SecureStore;
pub use crate::srp::{PasswordClaim, SrpClient};
pub use crate::store::{AsyncKeyValueStore, EngineStore, HostStore, KeyValueStore, MemoryStore};

use nsh_core::prelude::*;

#[native_module("nsh-amplify-auth/native")]
fn native_module(registry: &mut Registry) {
    registry.class::<NativeSecureStore>();
}
