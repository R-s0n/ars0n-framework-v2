---
title: Restore a backup
type: how-to
summary: Bring everything back, step by step.
---

## Before you start

- Have your `.dump` file created with `pg_dump -Fc` (see [Back up](./back-up.md)).
- Have your matching Master KEK (`ARS0N_MASTER_KEY` or `ars0n-master-key.backup`) if you want saved API keys, TOTP secrets, and encrypted session credentials to remain readable after restore.
- Make sure `docker-compose.yml` stays pinned to PostgreSQL 18.6 (`postgres:18.6-trixie`).

> [!WARNING]
> **Restoring replaces the current database.** Stop `api` and `mcp-server` first so nothing writes to PostgreSQL while `pg_restore` runs.

## Steps

1. Stop the application containers while keeping the database container running:

```bash
docker compose stop api mcp-server session-keeper
docker compose up -d db
```

2. Wait until PostgreSQL is healthy, then copy your `.dump` file into the database container:

```bash
docker cp ./ars0n-backup.dump ars0n-framework-v2-db-1:/tmp/restore.dump
```

3. Restore the database and delete the temporary dump inside the container:

```bash
docker exec ars0n-framework-v2-db-1 pg_restore -U postgres -d ars0n --clean --if-exists /tmp/restore.dump
docker exec ars0n-framework-v2-db-1 rm -f /tmp/restore.dump
```

4. If you are restoring onto a new local machine (where `ARS0N_MASTER_KEY` is not set in `.env`), restore your Master KEK file into the `api_secrets` volume before starting `api`, or set `ARS0N_MASTER_KEY` in `.env` to match the backed-up key.

5. Re-run role provisioning (in case roles were recreated) and bring the full stack back up:

```bash
docker compose up -d db-init
docker compose up -d
```

On startup, `api` checks `schema_migrations` and applies any newer SQL migrations automatically.

## Check that it worked

1. Run `node scripts/doctor.mjs` and confirm all core checks pass.
2. Sign in to Ars0n Framework and check your targets, scan results, and **Settings > API keys** (if keys decrypt without errors, the Master KEK matches).
3. Inspect `docker logs ars0n-framework-v2-api-1 --tail 50` to verify zero decryption or migration errors.

## If something goes wrong

- **`pg_restore` reports role errors for `ars0n_app` or `ars0n_mcp_ro`:** Run `docker compose up -d db-init` first so both roles exist, then re-run `pg_restore`.
- **Saved API keys or TOTP codes fail to decrypt after restore:** The `ARS0N_MASTER_KEY` (or `/app/temp/.ars0n_master_key`) does not match the key used when the backup was taken. Restore the original key and restart `api`.
- **Restoring onto an older version:** Check out the matching git tag before starting `api` so the code matches the restored schema. See [Go back to an older version](./go-back-to-an-older-version.md).

## Related pages

- [Back up](./back-up.md)
- [Go back to an older version](./go-back-to-an-older-version.md)
- [Move to another computer](../guides/move-to-another-computer.md)
- [Updates and the database](../fix/updates-and-the-database.md)
