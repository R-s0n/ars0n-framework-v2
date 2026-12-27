---
title: Back up
type: how-to
summary: The database and the encryption key.
---

## Before you start

- Make sure `ars0n-framework-v2-db-1` is running.
- Keep your database backup and your Master KEK (`ARS0N_MASTER_KEY` or `.ars0n_master_key`) in safe storage. Without the matching key, saved API keys, TOTP secrets and session keeper passwords in a backup cannot be read.
- Store the backup on an encrypted drive. The logins and session tokens of your targets are in it in plain text. See [How secrets are stored](../security/how-secrets-are-stored.md).

> [!WARNING]
> **Never pipe `pg_dump -Fc > file.dump` in Windows PowerShell 5.1.** PowerShell 5.1 re-encodes stdout redirection and silently corrupts binary dump files. Always write the dump inside the container with `-f /tmp/backup.dump` and copy it out with `docker cp`.

## Steps

### 1. Back up the PostgreSQL database

Write a custom-format compressed dump inside the container, copy it to your host, and remove the temporary copy inside the container:

```tabs:os
=== Windows
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
docker exec ars0n-framework-v2-db-1 pg_dump -U postgres -d ars0n -Fc -f /tmp/backup.dump
docker cp ars0n-framework-v2-db-1:/tmp/backup.dump ".\ars0n-backup-$stamp.dump"
docker exec ars0n-framework-v2-db-1 rm -f /tmp/backup.dump
=== macOS and Linux
STAMP=$(date +%Y%m%d-%H%M%S)
docker exec ars0n-framework-v2-db-1 pg_dump -U postgres -d ars0n -Fc -f /tmp/backup.dump
docker cp ars0n-framework-v2-db-1:/tmp/backup.dump "./ars0n-backup-${STAMP}.dump"
docker exec ars0n-framework-v2-db-1 rm -f /tmp/backup.dump
```

### 2. Back up your Master KEK (encryption key)

- **Server install (`docker-compose.prod.yml`):** Save an encrypted offline copy of the `ARS0N_MASTER_KEY` value from your `.env` file (or `/run/secrets/ars0n_master_key`).
- **Local install (auto-generated key in the `api_secrets` volume):** Copy the generated key file out of the `api` container:

```bash
docker cp ars0n-framework-v2-api-1:/app/temp/.ars0n_master_key ./ars0n-master-key.backup
```

### 3. Back up custom wordlists (if you added your own)

If you uploaded or added custom files in `./wordlists`, copy that folder alongside your database dump.

## Check that it worked

Verify the dump archive is readable and non-empty using `pg_restore --list` inside the database container (or check its file size on disk):

```bash
docker cp ./ars0n-backup.dump ars0n-framework-v2-db-1:/tmp/verify.dump
docker exec ars0n-framework-v2-db-1 pg_restore --list /tmp/verify.dump | head -n 20
docker exec ars0n-framework-v2-db-1 rm -f /tmp/verify.dump
```

You should see a valid PostgreSQL table-of-contents listing with `schema_migrations`, `scope_targets`, and your scan tables.

## If something goes wrong

- **`pg_restore: input file appears to be a text format dump` or `invalid header`:** The dump was created with shell redirection in PowerShell 5.1. Recreate it using `-f /tmp/backup.dump` and `docker cp`.
- **`.ars0n_master_key` not found in `api`:** You supplied `ARS0N_MASTER_KEY` via `.env` or `ARS0N_MASTER_KEY_FILE`. Back up that secret directly instead.

## Related pages

- [Restore a backup](./restore-a-backup.md)
- [Update the framework](./update-the-framework.md)
- [Move to another computer](../guides/move-to-another-computer.md)
- [How secrets are stored](../security/how-secrets-are-stored.md)
