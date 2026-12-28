use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::STANDARD};
use nsh_amplify_core::AmplifyError;
use serde_json::{Value as JsonValue, json};

use super::{Auth, AuthUser, SignInGuard, expiry, unsupported, user_of};
use crate::error::{
    CHALLENGE_REQUIRED, CODE_MISMATCH, INVALID_ARGUMENT, INVALID_PARAMETER, INVALID_PASSWORD,
    NO_PENDING_SIGN_IN, RESOURCE_NOT_FOUND, TOO_MANY_REQUESTS,
};
use crate::srp::{SrpClient, device_verifier};
use crate::store::{Device, StoredSession, device_key};
use crate::wire::{authentication_result, jwt_claims, missing, required_string};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaType {
    Sms,
    Totp,
    Email,
}

impl MfaType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sms => "SMS",
            Self::Totp => "TOTP",
            Self::Email => "EMAIL",
        }
    }

    pub(crate) fn challenge_name(self) -> &'static str {
        match self {
            Self::Sms => "SMS_MFA",
            Self::Totp => "SOFTWARE_TOKEN_MFA",
            Self::Email => "EMAIL_OTP",
        }
    }

    pub(crate) fn from_cognito(name: &str) -> Option<Self> {
        match name {
            "SMS_MFA" => Some(Self::Sms),
            "SOFTWARE_TOKEN_MFA" => Some(Self::Totp),
            "EMAIL_OTP" => Some(Self::Email),
            _ => None,
        }
    }

    fn parse(answer: &str) -> Option<Self> {
        [Self::Sms, Self::Totp, Self::Email]
            .into_iter()
            .find(|kind| {
                answer.eq_ignore_ascii_case(kind.as_str()) || answer == kind.challenge_name()
            })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum SignInChallenge {
    NewPasswordRequired { required_attributes: Vec<String> },
    SmsCode { destination: Option<String> },
    EmailCode { destination: Option<String> },
    TotpCode,
    MfaSelection { options: Vec<MfaType> },
    MfaSetupSelection { options: Vec<MfaType> },
    TotpSetup { secret: String },
    EmailSetup,
}

impl std::fmt::Debug for SignInChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NewPasswordRequired { .. } => "NewPasswordRequired",
            Self::SmsCode { .. } => "SmsCode",
            Self::EmailCode { .. } => "EmailCode",
            Self::TotpCode => "TotpCode",
            Self::MfaSelection { .. } => "MfaSelection",
            Self::MfaSetupSelection { .. } => "MfaSetupSelection",
            Self::TotpSetup { .. } => "TotpSetup",
            Self::EmailSetup => "EmailSetup",
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfirmSignInOptions {
    pub user_attributes: BTreeMap<String, String>,
    pub device_name: Option<String>,
}

#[derive(Clone)]
pub(super) struct PendingSignIn {
    epoch: u64,
    name: String,
    username: String,
    session: Option<String>,
    challenge: SignInChallenge,
}

impl Auth {
    pub fn pending_challenge(&self) -> Option<SignInChallenge> {
        self.pending
            .borrow()
            .as_ref()
            .map(|pending| pending.challenge.clone())
    }

    pub async fn confirm_sign_in(&self, answer: &str) -> Result<AuthUser, AmplifyError> {
        self.confirm_sign_in_with(answer, ConfirmSignInOptions::default())
            .await
    }

    pub async fn confirm_sign_in_with(
        &self,
        answer: &str,
        options: ConfirmSignInOptions,
    ) -> Result<AuthUser, AmplifyError> {
        super::require_text(answer, "answer")?;
        self.auth_state_ready().await?;
        self.require_signed_out()?;
        let _guard = SignInGuard::acquire(&self.signing_in)?;
        let epoch = self.snapshot_and_epoch().1;
        let pending = self
            .pending
            .take()
            .filter(|pending| pending.epoch == epoch)
            .ok_or_else(|| {
                AmplifyError::new(
                    NO_PENDING_SIGN_IN,
                    "no sign-in is waiting for an answer; call sign_in first",
                )
            })?;
        let outcome = self.answer(&pending, answer, &options).await;
        if let Err(error) = &outcome
            && self.pending.borrow().is_none()
            && self.snapshot_and_epoch().1 == epoch
            && can_answer_again(&error.code)
        {
            self.pending.replace(Some(pending));
        }
        outcome
    }

    pub(super) async fn password_sign_in(
        &self,
        epoch: u64,
        username: &str,
        password: &str,
    ) -> Result<AuthUser, AmplifyError> {
        match self.srp_sign_in(epoch, username, password, true).await {
            Err((error, Some(forgotten))) if error.code == RESOURCE_NOT_FOUND => {
                let _ = self.shared.vault.remove(&forgotten).await;
                self.srp_sign_in(epoch, username, password, false)
                    .await
                    .map_err(|(error, _)| error)
            }
            outcome => outcome.map_err(|(error, _)| error),
        }
    }

    async fn srp_sign_in(
        &self,
        epoch: u64,
        username: &str,
        password: &str,
        use_device: bool,
    ) -> Result<AuthUser, (AmplifyError, Option<String>)> {
        let plain = |error| (error, None);
        let config = &self.shared.config;
        let srp =
            SrpClient::new(&config.user_pool_id, self.shared.env.random.as_ref()).map_err(plain)?;
        // why: Amplify v6 sends no CHALLENGE_NAME; Cognito infers SRP_A.
        let reply = self
            .shared
            .user_pools(
                "InitiateAuth",
                &json!({
                    "AuthFlow": "USER_SRP_AUTH",
                    "ClientId": config.user_pool_client_id,
                    "AuthParameters": { "USERNAME": username, "SRP_A": srp.srp_a() },
                }),
            )
            .await
            .map_err(plain)?;
        match reply.get("ChallengeName").and_then(JsonValue::as_str) {
            Some("PASSWORD_VERIFIER") => {}
            Some(other) => return Err(plain(unsupported(other))),
            None => return Err(plain(missing("ChallengeName"))),
        }
        let params = reply
            .get("ChallengeParameters")
            .ok_or_else(|| plain(missing("ChallengeParameters")))?;
        let user_id = required_string(params, "USER_ID_FOR_SRP")
            .map_err(plain)?
            .to_owned();
        let claim = srp
            .password_claim(
                &user_id,
                password,
                required_string(params, "SALT").map_err(plain)?,
                required_string(params, "SRP_B").map_err(plain)?,
                required_string(params, "SECRET_BLOCK").map_err(plain)?,
                (self.shared.env.clock)(),
            )
            .map_err(plain)?;
        let device = if use_device {
            self.stored_device(&user_id).await
        } else {
            None
        };
        let mut responses = json!({
            "USERNAME": user_id,
            "PASSWORD_CLAIM_SECRET_BLOCK": claim.secret_block,
            "TIMESTAMP": claim.timestamp,
            "PASSWORD_CLAIM_SIGNATURE": claim.signature,
        });
        if let Some(device) = &device {
            responses["DEVICE_KEY"] = json!(device.key);
        }
        let forgettable = device
            .is_some()
            .then(|| device_key(&config.user_pool_client_id, &user_id));
        let session = reply.get("Session").and_then(JsonValue::as_str);
        let reply = self
            .respond("PASSWORD_VERIFIER", responses, session)
            .await
            .map_err(|error| (error, forgettable.clone()))?;
        self.advance(epoch, &user_id, reply, None)
            .await
            .map_err(|error| (error, forgettable))
    }

    async fn respond(
        &self,
        name: &str,
        responses: JsonValue,
        session: Option<&str>,
    ) -> Result<JsonValue, AmplifyError> {
        let mut body = json!({
            "ChallengeName": name,
            "ClientId": self.shared.config.user_pool_client_id,
            "ChallengeResponses": responses,
        });
        if let Some(session) = session {
            body["Session"] = json!(session);
        }
        self.shared
            .user_pools("RespondToAuthChallenge", &body)
            .await
    }

    async fn stored_device(&self, user: &str) -> Option<Device> {
        let key = device_key(&self.shared.config.user_pool_client_id, user);
        let text = self.shared.vault.read(&key).await.ok().flatten()?;
        Device::decode(&text)
    }

    async fn advance(
        &self,
        epoch: u64,
        username: &str,
        mut reply: JsonValue,
        device_name: Option<&str>,
    ) -> Result<AuthUser, AmplifyError> {
        loop {
            let Some(name) = reply.get("ChallengeName").and_then(JsonValue::as_str) else {
                return self.finish(epoch, username, &reply, device_name).await;
            };
            let name = name.to_owned();
            let session = reply
                .get("Session")
                .and_then(JsonValue::as_str)
                .map(str::to_owned);
            let params = reply
                .get("ChallengeParameters")
                .cloned()
                .unwrap_or(JsonValue::Null);
            if name == "DEVICE_SRP_AUTH" {
                reply = self.device_sign_in(username, session.as_deref()).await?;
                continue;
            }
            let destination = params
                .get("CODE_DELIVERY_DESTINATION")
                .and_then(JsonValue::as_str)
                .map(str::to_owned);
            let challenge = match name.as_str() {
                "NEW_PASSWORD_REQUIRED" => SignInChallenge::NewPasswordRequired {
                    required_attributes: json_strings(&params, "requiredAttributes")
                        .into_iter()
                        .map(|name| name.trim_start_matches("userAttributes.").to_owned())
                        .collect(),
                },
                "SMS_MFA" | "SMS_OTP" => SignInChallenge::SmsCode { destination },
                "EMAIL_OTP" => SignInChallenge::EmailCode { destination },
                "SOFTWARE_TOKEN_MFA" => SignInChallenge::TotpCode,
                "SELECT_MFA_TYPE" => SignInChallenge::MfaSelection {
                    options: mfa_types(&params, "MFAS_CAN_CHOOSE"),
                },
                "MFA_SETUP" => {
                    let mut options = mfa_types(&params, "MFAS_CAN_SETUP");
                    options.retain(|kind| *kind != MfaType::Sms);
                    let only = (options.len() == 1).then(|| options[0]);
                    match only {
                        Some(MfaType::Totp) => {
                            return self
                                .start_totp_setup(epoch, username, session.as_deref())
                                .await;
                        }
                        Some(MfaType::Email) => SignInChallenge::EmailSetup,
                        _ if options.is_empty() => return Err(unsupported(&name)),
                        _ => SignInChallenge::MfaSetupSelection { options },
                    }
                }
                other => return Err(unsupported(other)),
            };
            return Err(self.pause(epoch, username, name, session, challenge));
        }
    }

    fn pause(
        &self,
        epoch: u64,
        username: &str,
        name: String,
        session: Option<String>,
        challenge: SignInChallenge,
    ) -> AmplifyError {
        let message = format!("the sign-in needs an answer to {challenge:?}; call confirm_sign_in");
        self.pending.replace(Some(PendingSignIn {
            epoch,
            name,
            username: username.to_owned(),
            session,
            challenge,
        }));
        AmplifyError::new(CHALLENGE_REQUIRED, message)
    }

    async fn start_totp_setup(
        &self,
        epoch: u64,
        username: &str,
        session: Option<&str>,
    ) -> Result<AuthUser, AmplifyError> {
        let reply = self
            .shared
            .user_pools("AssociateSoftwareToken", &json!({ "Session": session }))
            .await?;
        let secret = required_string(&reply, "SecretCode")?.to_owned();
        let session = required_string(&reply, "Session")?.to_owned();
        Err(self.pause(
            epoch,
            username,
            "MFA_SETUP".to_owned(),
            Some(session),
            SignInChallenge::TotpSetup { secret },
        ))
    }

    async fn answer(
        &self,
        pending: &PendingSignIn,
        answer: &str,
        options: &ConfirmSignInOptions,
    ) -> Result<AuthUser, AmplifyError> {
        let username = pending.username.as_str();
        let mut responses = json!({ "USERNAME": username });
        let mut name = pending.name.clone();
        let mut session = pending.session.clone();
        match &pending.challenge {
            SignInChallenge::NewPasswordRequired { .. } => {
                responses["NEW_PASSWORD"] = json!(answer);
                for (attribute, value) in &options.user_attributes {
                    responses[format!("userAttributes.{attribute}")] = json!(value);
                }
            }
            SignInChallenge::SmsCode { .. } => {
                let key = if name == "SMS_OTP" {
                    "SMS_OTP_CODE"
                } else {
                    "SMS_MFA_CODE"
                };
                responses[key] = json!(answer);
            }
            SignInChallenge::EmailCode { .. } => responses["EMAIL_OTP_CODE"] = json!(answer),
            SignInChallenge::TotpCode => responses["SOFTWARE_TOKEN_MFA_CODE"] = json!(answer),
            SignInChallenge::MfaSelection { options } => {
                let chosen = choose(options, answer)?;
                responses["ANSWER"] = json!(chosen.challenge_name());
            }
            SignInChallenge::MfaSetupSelection { options } => {
                return match choose(options, answer)? {
                    MfaType::Totp => {
                        self.start_totp_setup(pending.epoch, username, session.as_deref())
                            .await
                    }
                    _ => Err(self.pause(
                        pending.epoch,
                        username,
                        name,
                        session,
                        SignInChallenge::EmailSetup,
                    )),
                };
            }
            SignInChallenge::TotpSetup { .. } => {
                let reply = self
                    .shared
                    .user_pools(
                        "VerifySoftwareToken",
                        &json!({ "Session": session, "UserCode": answer }),
                    )
                    .await?;
                if reply.get("Status").and_then(JsonValue::as_str) != Some("SUCCESS") {
                    return Err(AmplifyError::new(CODE_MISMATCH, "the code is wrong"));
                }
                name = "MFA_SETUP".to_owned();
                session = Some(required_string(&reply, "Session")?.to_owned());
            }
            SignInChallenge::EmailSetup => responses["EMAIL"] = json!(answer),
        }
        let reply = self.respond(&name, responses, session.as_deref()).await?;
        self.advance(
            pending.epoch,
            username,
            reply,
            options.device_name.as_deref(),
        )
        .await
    }

    async fn device_sign_in(
        &self,
        username: &str,
        session: Option<&str>,
    ) -> Result<JsonValue, AmplifyError> {
        let device = self
            .stored_device(username)
            .await
            .ok_or_else(|| unsupported("DEVICE_SRP_AUTH"))?;
        let srp = SrpClient::for_device_group(&device.group_key, self.shared.env.random.as_ref())?;
        let reply = self
            .respond(
                "DEVICE_SRP_AUTH",
                json!({ "USERNAME": username, "DEVICE_KEY": device.key, "SRP_A": srp.srp_a() }),
                session,
            )
            .await?;
        let params = reply
            .get("ChallengeParameters")
            .ok_or_else(|| missing("ChallengeParameters"))?;
        let claim = srp.password_claim(
            &device.key,
            &device.password,
            required_string(params, "SALT")?,
            required_string(params, "SRP_B")?,
            required_string(params, "SECRET_BLOCK")?,
            (self.shared.env.clock)(),
        )?;
        self.respond(
            "DEVICE_PASSWORD_VERIFIER",
            json!({
                "USERNAME": username,
                "DEVICE_KEY": device.key,
                "PASSWORD_CLAIM_SECRET_BLOCK": claim.secret_block,
                "TIMESTAMP": claim.timestamp,
                "PASSWORD_CLAIM_SIGNATURE": claim.signature,
            }),
            reply.get("Session").and_then(JsonValue::as_str),
        )
        .await
    }

    async fn finish(
        &self,
        epoch: u64,
        username: &str,
        reply: &JsonValue,
        device_name: Option<&str>,
    ) -> Result<AuthUser, AmplifyError> {
        let tokens = authentication_result(reply)?;
        let refresh_token = tokens
            .refresh_token
            .ok_or_else(|| missing("RefreshToken"))?;
        let claims = jwt_claims(&tokens.access_token).unwrap_or(JsonValue::Null);
        let user_id = claims
            .get("sub")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| missing("sub claim in the access token"))?
            .to_owned();
        let known = self.stored_device(username).await.map(|device| device.key);
        let fresh = self
            .confirm_device(username, reply, &tokens.access_token, device_name)
            .await;
        self.start_session(
            epoch,
            StoredSession {
                username: claims
                    .get("username")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(username)
                    .to_owned(),
                user_id,
                access_token: tokens.access_token,
                id_token: tokens.id_token,
                refresh_token,
                expires_at_ms: expiry((self.shared.env.clock)(), tokens.expires_in_secs),
                identity_id: None,
                device_key: fresh.or(known),
                oauth: false,
            },
        )
        .await
    }

    pub(super) async fn start_session(
        &self,
        epoch: u64,
        session: StoredSession,
    ) -> Result<AuthUser, AmplifyError> {
        let user = user_of(&session);
        self.begin_session(epoch, session).await?;
        *self.credentials.lock().expect("credentials lock") = None;
        self.pending.replace(None);
        self.user.set(Some(user.clone()));
        self.shared.hub(
            "signedIn",
            json!({ "username": user.username, "userId": user.user_id }),
        );
        Ok(user)
    }

    async fn confirm_device(
        &self,
        username: &str,
        reply: &JsonValue,
        access_token: &str,
        device_name: Option<&str>,
    ) -> Option<String> {
        let metadata = reply
            .get("AuthenticationResult")?
            .get("NewDeviceMetadata")?;
        let key = required_string(metadata, "DeviceKey").ok()?.to_owned();
        let group_key = required_string(metadata, "DeviceGroupKey").ok()?.to_owned();
        let mut secret = [0_u8; 40];
        let mut salt = [0_u8; 16];
        self.shared.env.random.fill(&mut secret).ok()?;
        self.shared.env.random.fill(&mut salt).ok()?;
        let password = STANDARD.encode(secret);
        let verifier = device_verifier(&group_key, &key, &password, &salt);
        let mut body = json!({
            "AccessToken": access_token,
            "DeviceKey": key,
            "DeviceSecretVerifierConfig": {
                "PasswordVerifier": verifier.verifier,
                "Salt": verifier.salt,
            },
        });
        if let Some(name) = device_name {
            body["DeviceName"] = json!(name);
        }
        self.shared.user_pools("ConfirmDevice", &body).await.ok()?;
        let record = Device {
            key: key.clone(),
            group_key,
            password,
        };
        let stored = device_key(&self.shared.config.user_pool_client_id, username);
        self.shared
            .vault
            .write(&stored, record.encode())
            .await
            .ok()?;
        Some(key)
    }
}

fn can_answer_again(code: &str) -> bool {
    [
        CODE_MISMATCH,
        INVALID_PASSWORD,
        INVALID_PARAMETER,
        INVALID_ARGUMENT,
        TOO_MANY_REQUESTS,
        nsh_amplify_core::error::NETWORK,
        nsh_amplify_core::error::TIMEOUT,
    ]
    .contains(&code)
}

fn choose(options: &[MfaType], answer: &str) -> Result<MfaType, AmplifyError> {
    MfaType::parse(answer)
        .filter(|kind| options.contains(kind))
        .ok_or_else(|| {
            AmplifyError::new(INVALID_ARGUMENT, "answer with one of the offered MFA types")
        })
}

fn json_strings(params: &JsonValue, name: &str) -> Vec<String> {
    params
        .get(name)
        .and_then(JsonValue::as_str)
        .and_then(|text| serde_json::from_str::<Vec<String>>(text).ok())
        .unwrap_or_default()
}

fn mfa_types(params: &JsonValue, name: &str) -> Vec<MfaType> {
    json_strings(params, name)
        .iter()
        .filter_map(|name| MfaType::from_cognito(name))
        .collect()
}
