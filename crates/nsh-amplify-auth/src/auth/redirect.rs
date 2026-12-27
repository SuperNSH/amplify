use std::{
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::Poll,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nsh_amplify_core::{
    AmplifyError, AuthOutputs, HttpRequest, LocalFuture, OAuthOutputs, Retry, aws_domain,
    send_with_retry, with_timeout,
};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

use super::{Auth, AuthUser, expiry};
use crate::error::{
    ALREADY_SIGNED_IN, INVALID_RESPONSE, NO_PENDING_SIGN_IN, NOT_CONFIGURED, OAUTH_FAILED,
    OAUTH_STATE_MISMATCH,
};
use crate::store::{StoredSession, redirect_key};
use crate::wire::{jwt_claims, missing, required_string};

pub const REDIRECT_TIMEOUT_MS: u64 = 300_000;
const PENDING_LIFETIME_MS: i64 = 10 * 60 * 1000;

pub trait Browser {
    fn open(&self, url: String) -> LocalFuture<'static, bool>;
    fn next_redirect(&self, scheme: String) -> LocalFuture<'static, String>;
}

pub struct NshBrowser;

impl Browser for NshBrowser {
    fn open(&self, url: String) -> LocalFuture<'static, bool> {
        Box::pin(async move { nsh_core::prelude::open_url(url).await })
    }

    fn next_redirect(&self, scheme: String) -> LocalFuture<'static, String> {
        let link = nsh_core::prelude::next_url_scheme_open_for(scheme);
        Box::pin(link)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignInWithRedirectOptions {
    pub provider: Option<String>,
    pub redirect_uri: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub timeout_ms: Option<u64>,
}

impl Auth {
    pub async fn authorize_url(
        &self,
        options: &SignInWithRedirectOptions,
    ) -> Result<String, AmplifyError> {
        self.auth_state_ready().await?;
        self.require_signed_out()?;
        let oauth = self.oauth()?;
        let redirect_uri = match &options.redirect_uri {
            Some(uri) => uri.clone(),
            None => pick_redirect(&oauth.redirect_sign_in_uri)?,
        };
        let verifier = self.random_token()?;
        let state = self.random_token()?;
        let nonce = self.random_token()?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let scopes = options.scopes.as_ref().unwrap_or(&oauth.scopes).join(" ");
        let mut query = vec![
            ("response_type", "code".to_owned()),
            ("client_id", self.shared.config.user_pool_client_id.clone()),
            ("redirect_uri", redirect_uri.clone()),
            ("scope", scopes),
            ("state", state.clone()),
            ("nonce", nonce.clone()),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256".to_owned()),
        ];
        if let Some(provider) = &options.provider {
            query.push(("identity_provider", provider_name(provider).to_owned()));
        }
        let pending = json!({
            "state": state,
            "nonce": nonce,
            "verifier": verifier,
            "redirectUri": redirect_uri,
            "createdAtMs": (self.shared.env.clock)(),
        });
        self.shared
            .vault
            .write(
                &redirect_key(&self.shared.config.user_pool_client_id),
                pending.to_string(),
            )
            .await?;
        Ok(format!(
            "https://{}/oauth2/authorize?{}",
            oauth.domain,
            form(&query)
        ))
    }

    pub async fn sign_in_with_redirect(
        &self,
        options: SignInWithRedirectOptions,
    ) -> Result<Option<AuthUser>, AmplifyError> {
        let (newest, mut replaced) = oneshot::channel::<()>();
        self.redirect_wait.replace(Some(newest));
        let url = self.authorize_url(&options).await?;
        if unless_replaced(&mut replaced, std::future::ready(()))
            .await
            .is_none()
        {
            return Err(replaced_by_newer());
        }
        let redirect_uri = match &options.redirect_uri {
            Some(uri) => uri.clone(),
            None => pick_redirect(&self.oauth()?.redirect_sign_in_uri)?,
        };
        let browser = Rc::clone(&self.shared.browser.borrow());
        let (scheme, _) = redirect_uri
            .split_once(':')
            .ok_or_else(|| failed("the redirect URI has no scheme"))?;
        let page = matches!(scheme, "http" | "https");
        let mut incoming = (!page).then(|| browser.next_redirect(scheme.to_owned()));
        if !browser.open(url).await {
            return Err(failed("no browser could be opened"));
        }
        let timeout = options.timeout_ms.unwrap_or(REDIRECT_TIMEOUT_MS);
        let wait = async {
            while let Some(link) = incoming.take() {
                let Some(link) = unless_replaced(&mut replaced, link).await else {
                    return Err(replaced_by_newer());
                };
                incoming = Some(browser.next_redirect(scheme.to_owned()));
                match self.handle_redirect(&link).await {
                    Err(error) if error.code == OAUTH_STATE_MISMATCH => {}
                    outcome => return outcome.map(Some),
                }
            }
            Ok(None)
        };
        with_timeout(wait, timeout).await
    }

    pub async fn handle_redirect(&self, url: &str) -> Result<AuthUser, AmplifyError> {
        self.auth_state_ready().await?;
        if self.snapshot().is_some() {
            return Err(AmplifyError::new(
                ALREADY_SIGNED_IN,
                "a user is signed in; sign out first",
            ));
        }
        let epoch = self.snapshot_and_epoch().1;
        let oauth = self.oauth()?.clone();
        let key = redirect_key(&self.shared.config.user_pool_client_id);
        let pending: JsonValue = self
            .shared
            .vault
            .read(&key)
            .await?
            .and_then(|text| serde_json::from_str(&text).ok())
            .ok_or_else(|| {
                AmplifyError::new(NO_PENDING_SIGN_IN, "no sign-in is waiting for a redirect")
            })?;
        let redirect_uri = required_string(&pending, "redirectUri")?;
        let params = redirect_params(url, redirect_uri)
            .ok_or_else(|| failed("the link is not the redirect URI"))?;
        let param = |name: &str| {
            params
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        if param("state") != Some(required_string(&pending, "state")?) {
            return Err(AmplifyError::new(
                OAUTH_STATE_MISMATCH,
                "the redirect's state does not match this sign-in",
            ));
        }
        self.shared.vault.remove(&key).await?;
        let created = pending
            .get("createdAtMs")
            .and_then(JsonValue::as_i64)
            .unwrap_or(0);
        if (self.shared.env.clock)() - created > PENDING_LIFETIME_MS {
            return Err(failed("the sign-in took too long; start again"));
        }
        if let Some(error) = param("error") {
            let name: String = error
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(60)
                .collect();
            return Err(failed(&format!("the provider answered {name}")));
        }
        let code = param("code").ok_or_else(|| failed("the redirect carries no code"))?;
        let request = HttpRequest::post(
            format!("https://{}/oauth2/token", oauth.domain),
            form(&[
                ("grant_type", "authorization_code".to_owned()),
                ("client_id", self.shared.config.user_pool_client_id.clone()),
                ("code", code.to_owned()),
                ("redirect_uri", redirect_uri.to_owned()),
                (
                    "code_verifier",
                    required_string(&pending, "verifier")?.to_owned(),
                ),
            ])
            .into_bytes(),
        )
        .header("Content-Type", "application/x-www-form-urlencoded");
        let policy = *self.shared.retry.borrow();
        let response = send_with_retry(&policy, Retry::Throttled, || {
            self.shared.env.transport.send(request.clone())
        })
        .await?;
        let reply: JsonValue = serde_json::from_str(&response.text())
            .ok()
            .filter(JsonValue::is_object)
            .ok_or_else(|| {
                AmplifyError::new(INVALID_RESPONSE, "the token reply is not a JSON object")
            })?;
        if !response.ok() {
            return Err(failed(&format!(
                "the token endpoint refused the code (HTTP {})",
                response.status()
            )));
        }
        let access_token = required_string(&reply, "access_token")?;
        let id_token = required_string(&reply, "id_token")?;
        let refresh_token = required_string(&reply, "refresh_token")?;
        let expires_in = reply
            .get("expires_in")
            .and_then(JsonValue::as_i64)
            .filter(|secs| (1..=86_400).contains(secs))
            .ok_or_else(|| missing("expires_in"))?;
        let claims = jwt_claims(id_token).ok_or_else(|| missing("id_token claims"))?;
        self.check_id_token(&claims, required_string(&pending, "nonce")?)?;
        let access = jwt_claims(access_token).ok_or_else(|| missing("access_token claims"))?;
        let user_id = required_string(&access, "sub")?;
        let username = access
            .get("username")
            .and_then(JsonValue::as_str)
            .unwrap_or(user_id);
        self.start_session(
            epoch,
            StoredSession {
                username: username.to_owned(),
                user_id: user_id.to_owned(),
                access_token: access_token.to_owned(),
                id_token: id_token.to_owned(),
                refresh_token: refresh_token.to_owned(),
                expires_at_ms: expiry((self.shared.env.clock)(), expires_in),
                identity_id: None,
                device_key: None,
                oauth: true,
            },
        )
        .await
    }

    fn check_id_token(&self, claims: &JsonValue, nonce: &str) -> Result<(), AmplifyError> {
        let config = &self.shared.config;
        let issuer = format!(
            "https://cognito-idp.{}.{}/{}",
            config.aws_region,
            aws_domain(&config.aws_region),
            config.user_pool_id
        );
        let claim = |name| claims.get(name).and_then(JsonValue::as_str);
        let valid = claim("nonce") == Some(nonce)
            && claim("aud") == Some(config.user_pool_client_id.as_str())
            && claim("iss") == Some(issuer.as_str())
            && claim("token_use") == Some("id")
            && claims
                .get("exp")
                .and_then(JsonValue::as_i64)
                .is_some_and(|exp| exp > (self.shared.env.clock)() / 1000);
        if valid {
            Ok(())
        } else {
            Err(failed("the ID token does not belong to this sign-in"))
        }
    }

    fn oauth(&self) -> Result<&OAuthOutputs, AmplifyError> {
        self.shared.config.oauth.as_ref().ok_or_else(|| {
            AmplifyError::new(NOT_CONFIGURED, "amplify_outputs has no auth.oauth section")
        })
    }

    fn random_token(&self) -> Result<String, AmplifyError> {
        let mut bytes = [0_u8; 32];
        self.shared.env.random.fill(&mut bytes)?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }
}

fn failed(message: &str) -> AmplifyError {
    AmplifyError::new(OAUTH_FAILED, message)
}

fn replaced_by_newer() -> AmplifyError {
    failed("a newer sign-in replaced this one")
}

/// The output of `future`, or `None` once the sender of `replaced` is gone.
async fn unless_replaced<F: Future + Unpin>(
    replaced: &mut oneshot::Receiver<()>,
    mut future: F,
) -> Option<F::Output> {
    poll_fn(|cx| {
        if Pin::new(&mut *replaced).poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Pin::new(&mut future).poll(cx).map(Some)
    })
    .await
}

pub(super) fn logout_url(config: &AuthOutputs) -> Option<String> {
    let oauth = config.oauth.as_ref()?;
    let uri = pick_redirect(&oauth.redirect_sign_out_uri).ok()?;
    Some(format!(
        "https://{}/logout?{}",
        oauth.domain,
        form(&[
            ("client_id", config.user_pool_client_id.clone()),
            ("logout_uri", uri),
        ])
    ))
}

fn pick_redirect(uris: &[String]) -> Result<String, AmplifyError> {
    let web = |uri: &&String| uri.starts_with("http:") || uri.starts_with("https:");
    let preferred = uris
        .iter()
        .find(|uri| web(uri) == cfg!(target_arch = "wasm32"));
    preferred
        .or_else(|| uris.first())
        .cloned()
        .ok_or_else(|| AmplifyError::new(NOT_CONFIGURED, "amplify_outputs lists no redirect URI"))
}

fn provider_name(provider: &str) -> &str {
    match provider {
        "GOOGLE" => "Google",
        "FACEBOOK" => "Facebook",
        "LOGIN_WITH_AMAZON" => "LoginWithAmazon",
        "SIGN_IN_WITH_APPLE" => "SignInWithApple",
        other => other,
    }
}

fn redirect_params(url: &str, redirect_uri: &str) -> Option<Vec<(String, String)>> {
    let rest = url.strip_prefix(redirect_uri.trim_end_matches('/'))?;
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    let query = rest.strip_prefix('?')?;
    let query = query.split('#').next().unwrap_or(query);
    Some(
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(name, value)| (decode(name), decode(value)))
            .collect(),
    )
}

fn form(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{name}={}", encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = (bytes[at] == b'%')
            .then(|| value.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match hex {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(if bytes[at] == b'+' { b' ' } else { bytes[at] });
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redirect_is_read_only_from_the_redirect_uri() {
        let params =
            redirect_params("myapp://signin/?code=a%2Fb&state=s#x", "myapp://signin/").unwrap();
        assert_eq!(params[0], ("code".to_owned(), "a/b".to_owned()));
        assert_eq!(params[1], ("state".to_owned(), "s".to_owned()));
        assert!(redirect_params("myapp://signin-evil?code=a", "myapp://signin").is_none());
        assert!(redirect_params("other://signin?code=a", "myapp://signin").is_none());
    }

    #[test]
    fn form_values_are_percent_encoded() {
        assert_eq!(
            form(&[
                ("scope", "openid email".to_owned()),
                ("u", "a://b".to_owned())
            ]),
            "scope=openid%20email&u=a%3A%2F%2Fb"
        );
    }
}
