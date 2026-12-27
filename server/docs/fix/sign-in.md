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

### Lost password

If another admin can sign in, ask them. They open **Team and audit log**, **Users**, choose **Reset password** on your row, and pass the new password on to you.

If nobody can sign in, run this in the folder that holds `docker-compose.yml`, with your own email address:

```bash
docker compose exec api ./main reset-password you@example.com
```

It prints a new random password once. Sign in with it, then choose your own under **Account security**, **Two-factor and password**.

The command also turns off the authenticator app and its recovery codes, and signs you out of every browser. Passkeys and API tokens keep working. It adds an entry to the audit log.

If you do not remember the email address, run the command with any address. It lists the accounts that exist.

If signing in then says there were too many attempts, wait 15 minutes or run `docker compose restart api`.

### Lost phone or authenticator app

1. Sign in with your email address and password.
2. On the second-factor step, choose **Use a single-use recovery code instead** and enter one of the codes you saved.
3. Open **Account security**, **Two-factor and password**, and click **Rotate TOTP secret** to set up the new device. The old one stops working when you verify a code from the new one.

Without recovery codes, ask an admin to choose **Reset two-factor** on your row under **Team and audit log**, **Users**. If you are the only admin, use the command under **Lost password** above.

### TOTP codes fail after an update or server move

The page says that the server cannot check authenticator codes. Your Master KEK (`ARS0N_MASTER_KEY` or `/app/temp/.ars0n_master_key` in the `api_secrets` volume) does not match the key used when TOTP was enrolled. Sign in with a recovery code, or put the original key back. See [How secrets are stored](../security/how-secrets-are-stored.md).

### The database is not answering

You are still signed in, and nothing is wrong with your password. The database is restarting or has stopped. The page tries again by itself every few seconds. If the message stays, look at the database:

```bash
docker compose ps db
docker compose up -d --wait db
```

### Passkey button is missing

Passkeys need a hostname. On the machine that runs the framework, open `http://localhost` and not `http://127.0.0.1`. On a server, open its domain name over `https://` and not its IP address.

### Passkey prompt fails on a server

Check that `ARS0N_RP_ID` matches the exact hostname in your browser address bar (for example `ars0n.northwind.example`) and that you are visiting over `https://`.

### Signed out immediately or CSRF error (`403`)

- Confirm you are visiting the exact URL listed in `ARS0N_ALLOWED_ORIGINS` (for example `http://localhost` locally, or `https://ars0n.northwind.example` in production).
- In `ARS0N_PUBLIC_MODE=true`, the `__Host-ars0n_session` cookie requires `https://` and will not work over plain `http://`.

## Still stuck

- Check `docker logs --tail 100 ars0n-framework-v2-api-1` for the exact authentication error.
- See [Second factor and passkeys](../run/second-factor-and-passkeys.md), [Create your account](../start/create-your-account.md), and [Get help](./get-help.md).
