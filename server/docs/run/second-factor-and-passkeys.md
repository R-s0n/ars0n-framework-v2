---
title: Second factor and passkeys
type: how-to
summary: Turn it on, recovery codes, a lost phone.
---

## Before you start

- Sign in to Ars0n Framework v2.
- For **Passkeys (WebAuthn)** on a server, make sure you are visiting over `https://` and `ARS0N_RP_ID` matches your server domain (for example `ars0n.northwind.example`). On a local install, WebAuthn works on `http://localhost`.
- For **Authenticator app (TOTP)**, have an authenticator app ready (such as 1Password, Bitwarden, Authy, or Google Authenticator) and a safe place to store recovery codes.

## Steps

### 1. Turn on an authenticator app (TOTP)

1. Click your account name in the top-right corner and open **Account & Security**.
2. On the **MFA & Password** tab, click **Enable two-factor authentication**.
3. Scan the QR code (or enter the manual secret key) in your authenticator app.
4. Type the 6-digit verification code and click **Verify**.
5. Copy and save all generated **recovery codes** immediately in a password manager or offline vault.

> [!NOTE]
> **Other active sessions end automatically.** When you enable TOTP MFA (or change your password), Ars0n Framework terminates all other active browser sessions on your account so older devices must sign in again with your second factor.

### 2. Register a Passkey (WebAuthn)

1. Open **Account & Security** and switch to the **Passkeys** tab.
2. Enter a clear label for the device (for example `Work YubiKey` or `MacBook Touch ID`).
3. Click **Add passkey** and complete your browser or hardware security key prompt.
4. You can register multiple passkeys as backups and remove lost keys from the same table.

### 3. Regenerate recovery codes or handle a lost phone

- **Need fresh recovery codes:** Open **Account & Security > MFA & Password**, click **Regenerate recovery codes**, and confirm. All previous recovery codes become invalid immediately.
- **Lost your phone:** Sign in with your username and password, enter one of your saved single-use recovery codes on the second-factor prompt, then disable the lost authenticator and enroll your replacement device.
- **Lost both phone and recovery codes:** Ask an `admin` on a multi-user install to reset your MFA, or see [Sign-in](../fix/sign-in.md) for single-admin recovery.

### 4. Review active sessions

Open **Account & Security > Active sessions** to see every signed-in browser session and revoke any device you do not recognize.

## Check that it worked

- Sign out and sign back in: you are prompted for your TOTP code (or can click **Sign in with passkey**).
- Your saved recovery codes are stored safely outside the framework.

## If something goes wrong

- **Passkey button says WebAuthn is unavailable:** Confirm you are using `https://` on a remote server (or `http://localhost`, not a raw LAN IP address).
- **TOTP codes suddenly rejected after a backup restore or update:** Check that your Master KEK (`ARS0N_MASTER_KEY` or `api_secrets` volume) matches the key used when TOTP was enabled. See [Sign-in](../fix/sign-in.md).

## Related pages

- [Sign-in](../fix/sign-in.md)
- [Create your account](../start/create-your-account.md)
- [How secrets are stored](../security/how-secrets-are-stored.md)
- [Harden a server](../security/harden-a-server.md)
