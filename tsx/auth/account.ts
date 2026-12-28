import { AmplifyError } from "../core/error";
import { AUTH_CODES } from "./error";
import { missing, requiredString } from "./wire";

export type MfaType = "SMS" | "TOTP" | "EMAIL";

export interface CodeDelivery {
  destination: string | null;
  medium: string | null;
  attribute: string | null;
}

export interface SignUpResult {
  userConfirmed: boolean;
  userId: string;
  delivery: CodeDelivery | null;
}

export interface MfaPreference {
  enabled: MfaType[];
  preferred: MfaType | null;
}

type Reply = Record<string, unknown>;

export abstract class AccountOps {
  protected abstract publicCall(action: string, body: Reply): Promise<Reply>;
  protected abstract userCall(action: string, body: Reply): Promise<Reply>;

  async signUp(username: string, password: string, attributes: Record<string, string> = {}): Promise<SignUpResult> {
    requireText(username, "username");
    requireText(password, "password");
    const reply = await this.publicCall("SignUp", {
      Username: username,
      Password: password,
      UserAttributes: attributeList(attributes),
    });
    return {
      userConfirmed: reply.UserConfirmed === true,
      userId: requiredString(reply, "UserSub"),
      delivery: reply.CodeDeliveryDetails ? delivery(reply.CodeDeliveryDetails) : null,
    };
  }

  async confirmSignUp(username: string, code: string): Promise<void> {
    requireText(username, "username");
    requireText(code, "code");
    await this.publicCall("ConfirmSignUp", { Username: username, ConfirmationCode: code });
  }

  async resendSignUpCode(username: string): Promise<CodeDelivery> {
    requireText(username, "username");
    return requiredDelivery(await this.publicCall("ResendConfirmationCode", { Username: username }));
  }

  async resetPassword(username: string): Promise<CodeDelivery> {
    requireText(username, "username");
    return requiredDelivery(await this.publicCall("ForgotPassword", { Username: username }));
  }

  async confirmResetPassword(username: string, code: string, newPassword: string): Promise<void> {
    requireText(username, "username");
    requireText(code, "code");
    requireText(newPassword, "new password");
    await this.publicCall("ConfirmForgotPassword", {
      Username: username,
      ConfirmationCode: code,
      Password: newPassword,
    });
  }

  async updatePassword(oldPassword: string, newPassword: string): Promise<void> {
    requireText(oldPassword, "old password");
    requireText(newPassword, "new password");
    await this.userCall("ChangePassword", { PreviousPassword: oldPassword, ProposedPassword: newPassword });
  }

  async fetchUserAttributes(): Promise<Record<string, string>> {
    const reply = await this.userCall("GetUser", {});
    if (!Array.isArray(reply.UserAttributes)) throw missing("UserAttributes");
    const out: Record<string, string> = {};
    for (const item of reply.UserAttributes as { Name?: unknown; Value?: unknown }[]) {
      if (typeof item.Name === "string" && typeof item.Value === "string") out[item.Name] = item.Value;
    }
    return out;
  }

  async updateUserAttributes(attributes: Record<string, string>): Promise<CodeDelivery[]> {
    const reply = await this.userCall("UpdateUserAttributes", { UserAttributes: attributeList(attributes) });
    return Array.isArray(reply.CodeDeliveryDetailsList) ? reply.CodeDeliveryDetailsList.map(delivery) : [];
  }

  async sendUserAttributeVerificationCode(attribute: string): Promise<CodeDelivery> {
    requireText(attribute, "attribute");
    return requiredDelivery(await this.userCall("GetUserAttributeVerificationCode", { AttributeName: attribute }));
  }

  async confirmUserAttribute(attribute: string, code: string): Promise<void> {
    requireText(attribute, "attribute");
    requireText(code, "code");
    await this.userCall("VerifyUserAttribute", { AttributeName: attribute, Code: code });
  }

  async setUpTotp(): Promise<string> {
    return requiredString(await this.userCall("AssociateSoftwareToken", {}), "SecretCode");
  }

  async verifyTotpSetup(code: string): Promise<void> {
    requireText(code, "code");
    const reply = await this.userCall("VerifySoftwareToken", { UserCode: code });
    if (reply.Status !== "SUCCESS") throw new AmplifyError(AUTH_CODES.codeMismatch, "the code is wrong");
  }

  async updateMfaPreference(preference: MfaPreference): Promise<void> {
    const setting = (kind: MfaType) => ({
      Enabled: preference.enabled.includes(kind),
      PreferredMfa: preference.preferred === kind,
    });
    await this.userCall("SetUserMFAPreference", {
      SMSMfaSettings: setting("SMS"),
      SoftwareTokenMfaSettings: setting("TOTP"),
      EmailMfaSettings: setting("EMAIL"),
    });
  }
}

export function requireText(value: string, what: string): void {
  if (value.trim() === "") throw new AmplifyError(AUTH_CODES.invalidArgument, `${what} is empty`);
}

function attributeList(attributes: Record<string, string>) {
  return Object.keys(attributes)
    .sort()
    .map((name) => ({ Name: name, Value: attributes[name] }));
}

function delivery(details: unknown): CodeDelivery {
  const raw = (details ?? {}) as Reply;
  const string = (name: string) => (typeof raw[name] === "string" ? (raw[name] as string) : null);
  return {
    destination: string("Destination"),
    medium: string("DeliveryMedium"),
    attribute: string("AttributeName"),
  };
}

function requiredDelivery(reply: Reply): CodeDelivery {
  if (!reply.CodeDeliveryDetails) throw missing("CodeDeliveryDetails");
  return delivery(reply.CodeDeliveryDetails);
}
