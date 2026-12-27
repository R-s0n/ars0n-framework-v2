---
title: How secrets are stored
type: concept
summary: Keys, tokens and passwords, and what encrypts them.
---

## What it is

Ars0n Framework v2 separates encryption keys, password hashes, session credentials, and database roles so a copy of the database alone cannot expose your third-party API keys, AI keys or webhook secrets. It does contain the logins and session tokens of your targets in plain text. The table below lists what is encrypted and what is not.

## Why it matters

During active bug bounty work, your framework holds sensitive secrets: SecurityTrails, Shodan, Censys, HackerOne, AI provider keys, OOB webhook keys, Burp settings, TOTP secrets, and authenticated target session tokens. Encrypting the framework's own keys with an external Master Key Encryption Key (KEK) and restricting which database roles can even read credential tables reduces the impact of backups, exports, or compromised tools.

## How it works in the app

### Master KEK Vault (AES-256-GCM)

The API keys, AI keys, out-of-band webhook keys, the Burp API key, the second-factor (TOTP) secrets of your users and the login passwords of session keepers are encrypted at rest by `server/utils/cryptoVault.go` using **AES-256-GCM** with table and row Additional Authenticated Data (AAD) and a 32-byte Master KEK:

- **Production mode (`ARS0N_PUBLIC_MODE=true`):** `api` refuses to start unless you supply an external 32-byte key via `ARS0N_MASTER_KEY` (64 hex chars) or a read-only secret file at `/run/secrets/ars0n_master_key` (`ARS0N_MASTER_KEY_FILE`), alongside strong `DB_PASSWORD` and `ARS0N_BROKER_TOKEN`.
- **Local mode:** If neither `ARS0N_MASTER_KEY_FILE` nor `ARS0N_MASTER_KEY` is provided, `api` generates a persistent 32-byte key at `/app/temp/.ars0n_master_key` stored in the dedicated `api_secrets` Docker volume so updates do not overwrite it. Back up this file alongside PostgreSQL dumps. `api` only makes a new key while the database holds no secret that needs one.

### When a saved secret cannot be read

With a missing or different key, a local install still starts. Nothing is deleted or overwritten, and no new secret is saved until there is a key. Admins see a notice at the top of every page with the number of secrets that cannot be read. **View list** names them. The `api` log says the same at every start.

To get them back, put the key they were saved with in `.env`:

```text
ARS0N_MASTER_KEY=<the 64 characters of the old key>
```

Then run `docker compose up -d`. The notice is gone when every secret can be read.

If the old key is lost:

1. Make a new key with `openssl rand -hex 32`, put it in `.env` as `ARS0N_MASTER_KEY`, and run `docker compose up -d`.
2. Open **Settings**, **API keys**. Each key with the mark **Cannot be read** has **Replace key** and **Delete key** in its row menu.
3. Enter the webhook key and header under **OOB and webhooks**, and the Burp Suite key under **Integrations** again.
4. For a session keeper password, open **Manage sessions** on that target, choose **Auto-login** and type the password again.
5. For an authenticator app, sign in with a recovery code and set it up again. An admin can also reset it. See [Sign-in](../fix/sign-in.md).

### What is encrypted and what is not

| Data | In the database |
| --- | --- |
| Recon API keys, AI provider keys, out-of-band webhook keys, the Burp API key | Encrypted |
| Second-factor (TOTP) secrets of framework users, login passwords of session keepers | Encrypted |
| Passwords of framework users, recovery codes, API tokens | Stored as hashes |
| Session tokens and cookies of your targets | **Plain text** |
| Recorded logins, with the password that was typed and an authenticator secret saved for a step | **Plain text** |
| Requests and responses from manual crawls, request flows, scans and findings | **Plain text** |

The framework sends recorded requests again, so it needs the real values. An encryption key would sit on the same computer, next to the data.

A running session keeper also keeps a signed-in browser profile, unencrypted, in the `session_keeper_ipc` volume.

What you can do:

- Use test accounts, and passwords that you use nowhere else.
- Turn on disk encryption on the computer that runs Docker: BitLocker, FileVault or LUKS.
- Keep database backups on an encrypted drive. A `.dump` file holds every login and token in plain text, also without the Master KEK.
- Delete a target when the work is done. Its logins, tokens and recorded requests go with it, and saved page bodies follow at the next automatic cleanup. Then sign out of the app, or change the test password, so that old backups are worth nothing.
- Leave **Include saved tokens and passwords** off when you export a target.

### Passwords, Passkeys, TOTP, and Sessions

- **Passwords:** Hashed with **Argon2id** (never stored in plaintext).
- **Passkeys (WebAuthn):** Public-key credentials stored in `webauthn_credentials`, bound to `ARS0N_RP_ID`.
- **TOTP MFA:** Shared secret encrypted under the Master KEK; one-time recovery codes stored as hashes.
- **Browser sessions and CSRF:** Stored as `HttpOnly`, `SameSite` cookies (`__Host-ars0n_session` in public mode, `ars0n_session` locally) paired with a double-submit CSRF cookie (`ars0n_csrf`) and strict `Origin` checks (`ARS0N_ALLOWED_ORIGINS`).
- **API, MCP, and Extension tokens:** Generated with high entropy (`ars0n_mcp_...`, `ars0n_ext_...`), displayed once on creation, stored hashed in `api_tokens`, verified in constant time, and revocable immediately from **Account security**.

### Least-Privilege Database Roles and Safe Exports

- **`ars0n_app`:** Non-superuser application role used by `api`.
- **`ars0n_mcp_ro`:** Non-superuser read-only role (`default_transaction_read_only = on`) used by `mcp-server`, granted `SELECT` strictly on allowlisted recon/scan tables with zero access to `users`, `api_tokens`, `api_keys`, `framework_secrets`, `user_settings`, or captured credentials.
- **`.rs0n` exports:** Replace tokens, cookies, passwords and API keys with marks by default, also inside recorded requests and responses (opt-in toggle available when exporting for yourself), and importing a redacted file back into your own instance does not overwrite existing saved secrets with those marks.

## Related pages

- [Back up](../run/back-up.md)
- [How scanners are kept apart](./how-scanners-are-kept-apart.md)
- [Export your data](../guides/export-your-data.md)
- [Second factor and passkeys](../run/second-factor-and-passkeys.md)
