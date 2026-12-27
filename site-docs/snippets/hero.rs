
use std::sync::Arc;

use nsh_amplify_auth::{Auth, EngineStore};
use nsh_amplify_core::{AmplifyError, configure, from_config};

pub async fn sign_in(username: &str, password: &str) -> Result<bool, AmplifyError> {
    let app = configure(from_config(include_str!("../amplify_outputs.json"))?);
    let auth = Auth::new(app, Arc::new(EngineStore))?;
    auth.sign_in(username, password).await?;
    Ok(auth.fetch_auth_session(false).await?.tokens.is_some())
}
