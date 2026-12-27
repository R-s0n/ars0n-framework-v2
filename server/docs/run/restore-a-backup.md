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
docker compose up -d --wait db
docker compose up -d db-init
```

2. Wait until PostgreSQL is healthy, then copy your `.dump` file into the database container:

```bash
docker cp ./ars0n-backup.dump ars0n-framework-v2-db-1:/tmp/restore.dump
```

3. Remove the current database, make an empty one, and restore into it. Then delete the copy inside the container:

```bash
docker exec ars0n-framework-v2-db-1 dropdb -U postgres --force ars0n
docker exec ars0n-framework-v2-db-1 createdb -U postgres ars0n
docker exec ars0n-framework-v2-db-1 pg_restore -U postgres -d ars0n /tmp/restore.dump
docker exec ars0n-framework-v2-db-1 rm -f /tmp/restore.dump
```

4. On a new computer, or if the `api_secrets` volume is gone, put the key from your backup in `.env`. Use the text in `ars0n-master-key.backup`:

```text
ARS0N_MASTER_KEY=<the 64 characters in ars0n-master-key.backup>
```

5. Start everything. This also gives the app its rights on the restored database:

```bash
docker compose up -d
```

On startup, `api` checks `schema_migrations` and applies any newer SQL migrations automatically.

## Check that it worked

1. Run `node scripts/doctor.mjs` and confirm all core checks pass.
2. Sign in to Ars0n Framework and check your targets, scan results, and **Settings > API keys** (if no page shows a notice about secrets that cannot be read, the Master KEK matches).
3. Inspect `docker logs ars0n-framework-v2-api-1 --tail 50` to verify zero decryption or migration errors.

## If something goes wrong

- **`pg_restore` reports role errors for `ars0n_app` or `ars0n_mcp_ro`:** Run `docker compose up -d db-init` first so both roles exist, then re-run `pg_restore`.
- **Saved API keys or TOTP codes fail to decrypt after restore:** The `ARS0N_MASTER_KEY` (or `/app/temp/.ars0n_master_key`) does not match the key used when the backup was taken. Put the original key in `.env` as `ARS0N_MASTER_KEY` and run `docker compose up -d`. If you do not have it any more, see [How secrets are stored](../security/how-secrets-are-stored.md).
- **Restoring onto an older version:** Check out the matching git tag before starting `api` so the code matches the restored schema. See [Go back to an older version](./go-back-to-an-older-version.md).

## Related pages

- [Back up](./back-up.md)
- [Go back to an older version](./go-back-to-an-older-version.md)
- [Move to another computer](../guides/move-to-another-computer.md)
- [Updates and the database](../fix/updates-and-the-database.md)
