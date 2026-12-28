use std::{future::Future, pin::Pin};

use crate::{error::AmplifyError, sigv4::AwsCredentials};

pub type LocalFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProviderSession {
    pub access_token: Option<String>,
    pub id_token: Option<String>,
    pub credentials: Option<AwsCredentials>,
    pub identity_id: Option<String>,
    pub groups: Vec<String>,
    pub credentials_error: Option<AmplifyError>,
}

impl std::fmt::Debug for ProviderSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderSession")
            .field("signed_in", &self.id_token.is_some())
            .field("has_credentials", &self.credentials.is_some())
            .field("groups", &self.groups.len())
            .field("credentials_error", &self.credentials_error)
            .finish_non_exhaustive()
    }
}

pub trait SessionProvider {
    fn provider_session(
        &self,
        force_refresh: bool,
    ) -> LocalFuture<'_, Result<ProviderSession, AmplifyError>>;
}
