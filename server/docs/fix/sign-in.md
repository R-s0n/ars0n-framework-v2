---
title: Sign-in
type: troubleshooting
summary: A lost setup token, password or second factor.
---

## What you see

You cannot finish `/setup`, your password or second factor is rejected, an invite link fails, or your browser signs you out right after logging in.

## Why it happens

Authentication fails closed by design: `/setup` requires a fresh bootstrap token while no users exist, sessions check strict `Origin` and `SameSite` cookies, and TOTP secrets depend on the Master KEK staying intact.

## Fix

### Lost or scrolled-past setup bootstrap token

As long as no account exists in the `users` table yet, restart the `api` container and read the new bootstrap token from its logs:

```tabs:os
=== Windows
docker compose restart api
docker logs ars0n-framework-v2-api-1 2>&1 | Select-String -Pattern "bootstrap"
=== macOS and Linux
docker compose restart api
docker logs ars0n-framework-v2-api-1 2>&1 | grep -i bootstrap
```

You can also set `ARS0N_BOOTSTRAP_TOKEN` in `.env` before starting `api`. Once the first admin account is created, `/setup` locks permanently.

### Locked out of TOTP authenticator or lost phone

1. Sign in with your username and password.
2. On the second-factor prompt, enter one of the one-time **recovery codes** you saved when enabling TOTP.
3. Open **Account & Security**, disable the lost authenticator, and enroll a new device or Passkey.

If you lost both your authenticator and all recovery codes on a multi-user install, ask an `admin` to reset your MFA. On a single-admin self-hosted install with direct database access, back up PostgreSQL first and inspect the `users` table before clearing `totp_enabled` / `totp_secret_enc`.

### TOTP codes fail after an update or server move

Your Master KEK (`ARS0N_MASTER_KEY` or `/app/temp/.ars0n_master_key` in the `api_secrets` volume) does not match the key used when TOTP was enrolled. Restore the original encryption key and restart `api`. See [Restore a backup](../run/restore-a-backup.md).

### Passkey prompt fails on a server

Check that `ARS0N_RP_ID` matches the exact hostname in your browser address bar (for example `ars0n.northwind.example`) and that you are visiting over `https://`.

### Signed out immediately or CSRF error (`403`)

- Confirm you are visiting the exact URL listed in `ARS0N_ALLOWED_ORIGINS` (for example `http://localhost` locally, or `https://ars0n.northwind.example` in production).
- In `ARS0N_PUBLIC_MODE=true`, the `__Host-ars0n_session` cookie requires `https://` and will not work over plain `http://`.

## Still stuck

- Check `docker logs --tail 100 ars0n-framework-v2-api-1` for the exact authentication error.
- See [Second factor and passkeys](../run/second-factor-and-passkeys.md), [Create your account](../start/create-your-account.md), and [Get help](./get-help.md).
