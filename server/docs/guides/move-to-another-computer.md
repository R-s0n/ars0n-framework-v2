---
title: Move to another computer
type: how-to
summary: Data, encryption key and wordlists.
---

## Before you start

- Decide whether you want to move **just your targets and scan results** (use `.rs0n` export/import) or **your entire instance** including user accounts, TOTP MFA, custom workflows, and encrypted API keys (use PostgreSQL backup plus Master KEK).
- On the new computer, install Docker Engine (with Compose v2) and Git. See [What you need](../start/what-you-need.md).

## Steps

### Option A: Move the entire instance (recommended)

1. **On the old computer**, create a PostgreSQL backup using `-f /tmp/backup.dump` + `docker cp` (never shell redirection on Windows PowerShell 5.1) and copy your Master KEK:

```bash
docker exec ars0n-framework-v2-db-1 pg_dump -U postgres -d ars0n -Fc -f /tmp/backup.dump
docker cp ars0n-framework-v2-db-1:/tmp/backup.dump ./ars0n-backup.dump
docker exec ars0n-framework-v2-db-1 rm -f /tmp/backup.dump
```

- **Local install:** Copy the auto-generated key:
  ```bash
  docker cp ars0n-framework-v2-api-1:/app/temp/.ars0n_master_key ./ars0n-master-key.backup
  ```
- **Server install:** Copy your `.env` file (especially `ARS0N_MASTER_KEY`, `ARS0N_BROKER_TOKEN`, and database passwords) securely.
- Also copy `./wordlists` if you added custom wordlist files.

2. Transfer `ars0n-backup.dump`, your Master KEK, and `./wordlists` to the new computer over an encrypted channel (for example `scp` or an encrypted drive).

3. **On the new computer**, clone `ars0n-framework-v2` and install the images (either GHCR pull or `build.ps1` / `build.sh`), then stop the app and leave only the database running:

```bash
docker compose stop api mcp-server session-keeper
docker compose up -d --wait db
```

4. Restore the database backup into the new PostgreSQL 18.6 container:

```bash
docker cp ./ars0n-backup.dump ars0n-framework-v2-db-1:/tmp/restore.dump
docker exec ars0n-framework-v2-db-1 dropdb -U postgres --force ars0n
docker exec ars0n-framework-v2-db-1 createdb -U postgres ars0n
docker exec ars0n-framework-v2-db-1 pg_restore -U postgres -d ars0n /tmp/restore.dump
docker exec ars0n-framework-v2-db-1 rm -f /tmp/restore.dump
```

5. Put your Master KEK in the file `.env` before you start `api`. For a local install, use the text in `ars0n-master-key.backup`:

```text
ARS0N_MASTER_KEY=<the 64 characters in ars0n-master-key.backup>
```

6. Copy your custom `./wordlists` folder into the new checkout (on Linux run `chown -R 1000:1000 ./wordlists`) and start the full stack:

```bash
docker compose up -d
```

### Option B: Move selected targets only

1. On the old computer, export your chosen targets from **Settings > Data > Export data** as a `.rs0n` file.
2. On the new computer, install Ars0n Framework v2, create your admin account at `/setup`, and import the `.rs0n` file from **Settings > Data > Import data**.
3. Re-enter your third-party API keys under **Settings > API keys** and re-pair your Chrome extension.

## Check that it worked

1. Run `node scripts/doctor.mjs` on the new computer and verify zero failures.
2. Sign in with your account and verify your targets, notes, custom workflows, and **Settings > API keys** open, and that no notice says that saved secrets cannot be read.
3. If your server hostname changed, re-register WebAuthn passkeys and re-pair the Chrome extension with the new URL.

## If something goes wrong

- **Saved API keys or TOTP codes cannot decrypt on the new computer:** Put the Master KEK of the old install in `.env` as `ARS0N_MASTER_KEY` and run `docker compose up -d`. See [How secrets are stored](../security/how-secrets-are-stored.md).
- **Old `session-keeper` cookies expired:** Re-record active logins with the browser extension if needed.

## Related pages

- [Back up](../run/back-up.md)
- [Restore a backup](../run/restore-a-backup.md)
- [Export your data](./export-your-data.md)
- [Uninstall](../run/uninstall.md)
