---
title: Upgrade from the beta
type: how-to
summary: What changes between Beta 0.1 and 2.0.
---

## Before you start

- Back up your existing PostgreSQL database before touching containers. Write the dump inside the container and copy it out with `docker cp` so Windows PowerShell does not corrupt binary output. See [Back up](./back-up.md).
- If you edited `docker-compose.yml` directly in Beta 0.1, move your personal changes into a separate override file (`docker-compose.override.yml`) so you can adopt the v2.0 `docker-compose.yml` cleanly.

### Four major changes between Beta 0.1.x and v2.0

1. **Built-in authentication and RBAC (`/setup`):** Every v2.0 install requires sign-in (Argon2id passwords, Passkeys, TOTP MFA, `admin`/`member` roles, and `workspace`/`restricted` targets). Because an upgraded Beta database has an empty `users` table, you will create your initial `admin` account once at `/setup`. All existing targets and scan results stay intact and visible to your admin account.
2. **Docker Execution Broker (`docker-broker`):** `/var/run/docker.sock` moved out of `api` into the isolated `docker-broker` service on `control-net`.
3. **PostgreSQL 18.6 upgrade:** v2.0 pins `postgres:18.6-trixie`. If your Beta install used PostgreSQL 14, 15, 16, or 17, the update script migrates your `postgres_data` volume layout cleanly to PostgreSQL 18.
4. **Scoped Chrome Extension pairing:** The v2.0 Chrome extension uses 1-click pairing (`ars0n_ext_...`) instead of unauthenticated localhost posts.

## Steps

1. Run the built-in update script for your operating system. It detects older PostgreSQL major versions, dumps your database, upgrades the volume layout to PostgreSQL 18.6, restores your data, pulls v2.0, rebuilds sequentially, and runs versioned SQL migrations on startup:

```tabs:os
=== Windows
powershell -ExecutionPolicy Bypass -File update.ps1
=== macOS and Linux
chmod +x update.sh
./update.sh
```

2. Wait for `api` and `db` to become healthy, then read the one-time setup bootstrap token:

```tabs:os
=== Windows
docker logs ars0n-framework-v2-api-1 2>&1 | Select-String -Pattern "bootstrap"
=== macOS and Linux
docker logs ars0n-framework-v2-api-1 2>&1 | grep -i bootstrap
```

3. Open `http://localhost/setup`, paste the bootstrap token, and create your initial `admin` account.
4. Reload the updated `extension/` folder at `chrome://extensions` and pair it once from **Account & Security > Extension Pairing**. See [Install and pair the browser extension](../guides/install-and-pair-the-browser-extension.md).
5. Mint a scoped `ars0n_mcp_...` token under **Account & Security** if you connect Claude Code or another AI assistant.

## Check that it worked

- Run `node scripts/doctor.mjs` and confirm PostgreSQL 18.x, `db-init`, and `api` report `[PASS]`.
- Sign in to Ars0n Framework and verify your previous Beta targets, subdomains, and scan results appear in the workspace.

## If something goes wrong

- **PostgreSQL refuses to start with `database files are incompatible with server`:** Your `postgres_data` volume still holds an older major version. Restore your pre-upgrade `.dump` file into a fresh PostgreSQL 18 volume, or re-run `update.sh` / `update.ps1` with the backup.
- **API keys saved in Beta cannot be read:** Check `api_secrets` volume persistence and re-enter any keys under **Settings > API keys** if needed.
- See [Updates and the database](../fix/updates-and-the-database.md).

## Related pages

- [Update the framework](./update-the-framework.md)
- [Create your account](../start/create-your-account.md)
- [Install and pair the browser extension](../guides/install-and-pair-the-browser-extension.md)
- [Updates and the database](../fix/updates-and-the-database.md)
