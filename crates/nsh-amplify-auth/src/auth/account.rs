use std::collections::BTreeMap;

use nsh_amplify_core::AmplifyError;
use serde_json::{Value as JsonValue, json};

use super::{Auth, MfaType, require_text};
use crate::error::CODE_MISMATCH;
use crate::store::{Device, device_key};
use crate::wire::{missing, required_string};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeDelivery {
    pub destination: Option<String>,
    pub medium: Option<String>,
    pub attribute: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignUpResult {
    pub user_confirmed: bool,
    pub user_id: String,
    pub delivery: Option<CodeDelivery>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MfaPreference {
    pub enabled: Vec<MfaType>,
    pub preferred: Option<MfaType>,
}

impl Auth {
    pub async fn sign_up(
        &self,
        username: &str,
        password: &str,
        attributes: &BTreeMap<String, String>,
    ) -> Result<SignUpResult, AmplifyError> {
        require_text(username, "username")?;
        require_text(password, "password")?;
        let reply = self
            .public_call(
                "SignUp",
                json!({
                    "Username": username,
                    "Password": password,
                    "UserAttributes": attribute_list(attributes),
                }),
            )
            .await?;
        Ok(SignUpResult {
            user_confirmed: reply.get("UserConfirmed").and_then(JsonValue::as_bool) == Some(true),
            user_id: required_string(&reply, "UserSub")?.to_owned(),
            delivery: reply.get("CodeDeliveryDetails").map(delivery),
        })
    }

    pub async fn confirm_sign_up(&self, username: &str, code: &str) -> Result<(), AmplifyError> {
        require_text(username, "username")?;
        require_text(code, "code")?;
        self.public_call(
            "ConfirmSignUp",
            json!({ "Username": username, "ConfirmationCode": code }),
        )
        .await
        .map(|_| ())
    }

    pub async fn resend_sign_up_code(&self, username: &str) -> Result<CodeDelivery, AmplifyError> {
        require_text(username, "username")?;
        let reply = self
            .public_call("ResendConfirmationCode", json!({ "Username": username }))
            .await?;
        required_delivery(&reply)
    }

    pub async fn reset_password(&self, username: &str) -> Result<CodeDelivery, AmplifyError> {
        require_text(username, "username")?;
        let reply = self
            .public_call("ForgotPassword", json!({ "Username": username }))
            .await?;
        required_delivery(&reply)
    }

    pub async fn confirm_reset_password(
        &self,
        username: &str,
        code: &str,
        new_password: &str,
    ) -> Result<(), AmplifyError> {
        require_text(username, "username")?;
        require_text(code, "code")?;
        require_text(new_password, "new password")?;
        self.public_call(
            "ConfirmForgotPassword",
            json!({
                "Username": username,
                "ConfirmationCode": code,
                "Password": new_password,
            }),
        )
        .await
        .map(|_| ())
    }

    pub async fn update_password(
        &self,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), AmplifyError> {
        require_text(old_password, "old password")?;
        require_text(new_password, "new password")?;
        self.user_call(
            "ChangePassword",
            json!({ "PreviousPassword": old_password, "ProposedPassword": new_password }),
        )
        .await
        .map(|_| ())
    }

    pub async fn fetch_user_attributes(&self) -> Result<BTreeMap<String, String>, AmplifyError> {
        let reply = self.user_call("GetUser", json!({})).await?;
        let attributes = reply
            .get("UserAttributes")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| missing("UserAttributes"))?;
        Ok(attributes
            .iter()
            .filter_map(|attribute| {
                Some((
                    attribute.get("Name")?.as_str()?.to_owned(),
                    attribute.get("Value")?.as_str()?.to_owned(),
                ))
            })
            .collect())
    }

    pub async fn update_user_attributes(
        &self,
        attributes: &BTreeMap<String, String>,
    ) -> Result<Vec<CodeDelivery>, AmplifyError> {
        let reply = self
            .user_call(
                "UpdateUserAttributes",
                json!({ "UserAttributes": attribute_list(attributes) }),
            )
            .await?;
        Ok(reply
            .get("CodeDeliveryDetailsList")
            .and_then(JsonValue::as_array)
            .map(|list| list.iter().map(delivery).collect())
            .unwrap_or_default())
    }

    pub async fn send_user_attribute_verification_code(
        &self,
        attribute: &str,
    ) -> Result<CodeDelivery, AmplifyError> {
        require_text(attribute, "attribute")?;
        let reply = self
            .user_call(
                "GetUserAttributeVerificationCode",
                json!({ "AttributeName": attribute }),
            )
            .await?;
        required_delivery(&reply)
    }

    pub async fn confirm_user_attribute(
        &self,
        attribute: &str,
        code: &str,
    ) -> Result<(), AmplifyError> {
        require_text(attribute, "attribute")?;
        require_text(code, "code")?;
        self.user_call(
            "VerifyUserAttribute",
            json!({ "AttributeName": attribute, "Code": code }),
        )
        .await
        .map(|_| ())
    }

    pub async fn delete_user(&self) -> Result<(), AmplifyError> {
        let username = self.current_user().map(|user| user.username);
        self.user_call("DeleteUser", json!({})).await?;
        if let Some(username) = username {
            let key = device_key(&self.shared.config.user_pool_client_id, &username);
            let _ = self.shared.vault.remove(&key).await;
        }
        let local = self.sign_out_locally(false);
        let cleaned = self.shared.run_cleanups().await;
        local.and(cleaned)
    }

    pub async fn set_up_totp(&self) -> Result<String, AmplifyError> {
        let reply = self.user_call("AssociateSoftwareToken", json!({})).await?;
        Ok(required_string(&reply, "SecretCode")?.to_owned())
    }

    pub async fn verify_totp_setup(&self, code: &str) -> Result<(), AmplifyError> {
        require_text(code, "code")?;
        let reply = self
            .user_call("VerifySoftwareToken", json!({ "UserCode": code }))
            .await?;
        match reply.get("Status").and_then(JsonValue::as_str) {
            Some("SUCCESS") => Ok(()),
            _ => Err(AmplifyError::new(CODE_MISMATCH, "the code is wrong")),
        }
    }

    pub async fn update_mfa_preference(
        &self,
        preference: &MfaPreference,
    ) -> Result<(), AmplifyError> {
        let setting = |kind: MfaType| {
            json!({
                "Enabled": preference.enabled.contains(&kind),
                "PreferredMfa": preference.preferred == Some(kind),
            })
        };
        self.user_call(
            "SetUserMFAPreference",
            json!({
                "SMSMfaSettings": setting(MfaType::Sms),
                "SoftwareTokenMfaSettings": setting(MfaType::Totp),
                "EmailMfaSettings": setting(MfaType::Email),
            }),
        )
        .await
        .map(|_| ())
    }

    pub async fn remember_device(&self) -> Result<(), AmplifyError> {
        let device = self.current_device().await?;
        self.user_call(
            "UpdateDeviceStatus",
            json!({ "DeviceKey": device.1.key, "DeviceRememberedStatus": "remembered" }),
        )
        .await
        .map(|_| ())
    }

    pub async fn forget_device(&self) -> Result<(), AmplifyError> {
        let (stored, device) = self.current_device().await?;
        self.user_call("ForgetDevice", json!({ "DeviceKey": device.key }))
            .await?;
        self.shared.vault.remove(&stored).await
    }

    async fn current_device(&self) -> Result<(String, Device), AmplifyError> {
        self.auth_state_ready().await?;
        let user = self.current_user().ok_or_else(super::no_current_user)?;
        let key = device_key(&self.shared.config.user_pool_client_id, &user.username);
        let device = self
            .shared
            .vault
            .read(&key)
            .await?
            .as_deref()
            .and_then(Device::decode)
            .ok_or_else(|| {
                AmplifyError::new(
                    crate::error::RESOURCE_NOT_FOUND,
                    "no device is tracked for this user",
                )
            })?;
        Ok((key, device))
    }

    async fn public_call(
        &self,
        action: &str,
        mut body: JsonValue,
    ) -> Result<JsonValue, AmplifyError> {
        body["ClientId"] = json!(self.shared.config.user_pool_client_id);
        self.shared.user_pools(action, &body).await
    }

    async fn user_call(
        &self,
        action: &str,
        mut body: JsonValue,
    ) -> Result<JsonValue, AmplifyError> {
        body["AccessToken"] = json!(self.access_token().await?);
        self.shared.user_pools(action, &body).await
    }
}

fn attribute_list(attributes: &BTreeMap<String, String>) -> Vec<JsonValue> {
    attributes
        .iter()
        .map(|(name, value)| json!({ "Name": name, "Value": value }))
        .collect()
}

fn delivery(details: &JsonValue) -> CodeDelivery {
    let string = |name| {
        details
            .get(name)
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
    };
    CodeDelivery {
        destination: string("Destination"),
        medium: string("DeliveryMedium"),
        attribute: string("AttributeName"),
    }
}

fn required_delivery(reply: &JsonValue) -> Result<CodeDelivery, AmplifyError> {
    reply
        .get("CodeDeliveryDetails")
        .map(delivery)
        .ok_or_else(|| missing("CodeDeliveryDetails"))
}
