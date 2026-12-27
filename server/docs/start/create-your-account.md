---
title: Create your account
type: how-to
summary: The one-time setup token, the first sign-in and a second factor.
---

## Before you start

- Ars0n Framework v2 must be installed and running (`api`, `db`, `client`, and `nginx` or `caddy` healthy). See [Install](./install.md).
- Every install (both local `http://localhost` and remote HTTPS servers) requires an account. On a fresh database, the setup page stays locked behind a one-time bootstrap token until the first admin account is created.

## Steps

1. Read the one-time setup bootstrap token from the `api` container logs:

```tabs:os
=== Windows
docker logs ars0n-framework-v2-api-1 2>&1 | Select-String -Pattern "bootstrap"
=== macOS and Linux
docker logs ars0n-framework-v2-api-1 2>&1 | grep -i bootstrap
```

If you set `ARS0N_BOOTSTRAP_TOKEN` in `.env` before starting the stack, use that value instead.

2. Open the setup page in your browser:
   - Local install: `http://localhost/setup`
   - Server install: `https://your-domain.example/setup`

3. Paste the bootstrap token, enter your username, display name, and a strong password, then submit the form to create the initial **admin** account.

4. Once the admin account is created, `/setup` disables itself permanently and signs you into the workspace.

5. Open **Account & Security** from the top-right account menu and add a second factor:
   - **Passkey (WebAuthn):** Register a hardware security key or platform passkey. On a server, Passkeys bind automatically to `ARS0N_RP_ID`.
   - **Authenticator app (TOTP):** Scan the QR code with an authenticator app and save your recovery codes in a safe place.

> [!NOTE]
> **Save your recovery codes and encryption key.** TOTP secrets are encrypted in PostgreSQL with your Master KEK (`ARS0N_MASTER_KEY` or the local `api_secrets` volume). See [Back up](../run/back-up.md).

## Check that it worked

- You land on the main workspace with the top bar showing **Workspace**, **Workflows**, **Global scans**, **Knowledge base**, and **Docs**.
- Visiting `/setup` again redirects away because first-run setup is complete.
- Signing out and signing back in prompts for your password (and your Passkey or TOTP code if enabled).

## If something goes wrong

- **Bootstrap token scrolled off or lost:** While the `users` table is still empty, restart the `api` container (`docker compose restart api`) and read `docker logs ars0n-framework-v2-api-1` again. A fresh bootstrap token is generated whenever zero users exist.
- **Database still starting:** Wait 15 to 30 seconds after `docker compose up -d` and reload `/setup`.
- See [Sign-in](../fix/sign-in.md) for lost passwords, locked second factors, and invite links.

## Related pages

- [Your first target](./your-first-target.md)
- [Second factor and passkeys](../run/second-factor-and-passkeys.md)
- [Add people and set roles](../run/add-people-and-set-roles.md)
- [Sign-in](../fix/sign-in.md)
