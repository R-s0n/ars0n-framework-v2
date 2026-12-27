---
title: Second factor and passkeys
type: how-to
summary: Turn it on, recovery codes, a lost phone.
---

## Before you start

- Sign in to Ars0n Framework v2.
- For **Passkeys (WebAuthn)** on a server, make sure you are visiting over `https://` and `ARS0N_RP_ID` matches your server domain (for example `ars0n.northwind.example`). On a local install, open `http://localhost`. Passkeys do not work on an IP address such as `http://127.0.0.1`.
- For **Authenticator app (TOTP)**, have an authenticator app ready (such as 1Password, Bitwarden, Authy, or Google Authenticator) and a safe place to store recovery codes.

## Steps

### 1. Turn on an authenticator app (TOTP)

1. Click your account name in the top-right corner and open **Account security**.
2. On the **Two-factor and password** tab, click **Set up TOTP**.
3. Copy the secret into your authenticator app. There is no QR code to scan.
4. Type the 6-digit code from the app and click **Verify and enable**.
5. Copy and save all generated **recovery codes** immediately in a password manager or offline vault.

> [!NOTE]
> **Other active sessions end automatically.** When you enable TOTP MFA (or change your password), Ars0n Framework terminates all other active browser sessions on your account so older devices must sign in again with your second factor.

### 2. Register a Passkey (WebAuthn)

1. Open **Account security** and switch to the **Passkeys** tab.
2. Enter a clear label for the device (for example `Work YubiKey` or `MacBook Touch ID`).
3. Click **Register passkey** and complete your browser or hardware security key prompt.
4. You can register multiple passkeys as backups and remove lost keys from the same table.

### 3. Regenerate recovery codes or handle a lost phone

- **Need fresh recovery codes:** Open **Account security**, **Two-factor and password**, click **Regenerate recovery codes**, and confirm. All previous recovery codes become invalid immediately.
- **New phone, or a lost one:** Sign in with your password and a code from the old phone, or with one of your recovery codes. Then click **Rotate TOTP secret** and set up the new phone. The old authenticator keeps working until you verify a code from the new one.
- **Lost both phone and recovery codes:** Ask an admin to choose **Reset two-factor** on your row under **Team and audit log**, **Users**. If you are the only admin, see [Sign-in](../fix/sign-in.md).

### 4. Review active sessions

Open **Account security**, **Active sessions** to see every signed-in browser session and revoke any device you do not recognize.

## Check that it worked

- Sign out and sign back in: you are prompted for your TOTP code (or can click **Sign in with passkey**).
- Your saved recovery codes are stored safely outside the framework.

## If something goes wrong

- **Passkeys are not offered:** Open the framework by its hostname, over `https://` on a server or at `http://localhost` on your own machine. An IP address does not work.
- **TOTP codes suddenly rejected after a backup restore or update:** Check that your Master KEK (`ARS0N_MASTER_KEY` or `api_secrets` volume) matches the key used when TOTP was enabled. See [Sign-in](../fix/sign-in.md).

## Related pages

- [Sign-in](../fix/sign-in.md)
- [Create your account](../start/create-your-account.md)
- [How secrets are stored](../security/how-secrets-are-stored.md)
- [Harden a server](../security/harden-a-server.md)
