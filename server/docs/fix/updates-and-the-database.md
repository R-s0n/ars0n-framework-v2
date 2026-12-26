---
title: Updates and the database
type: troubleshooting
summary: Versions, migrations and restores.
---

## What you see

PostgreSQL refuses to start after an update, a SQL migration fails on `api` boot, a `.dump` restore fails with a format error, or saved API keys become unreadable after an upgrade.

## Why it happens

PostgreSQL major versions cannot read data directories from older major versions directly, Windows PowerShell 5.1 corrupts binary `pg_dump` output when redirected with `>`, and encrypted secrets require the same Master KEK across updates and restores.

## Fix

### `database files are incompatible with server` (PostgreSQL major-version mismatch)

Never edit the `postgres:18.6-trixie` image pin in `docker-compose.yml` to another major version. If you are upgrading from an older Beta using PostgreSQL 14, 15, 16, or 17, run the built-in update script (`./update.sh` or `.\update.ps1`), which dumps your old database, recreates the volume cleanly on PostgreSQL 18.6, and restores it automatically. See [Upgrade from the beta](../run/upgrade-from-the-beta.md).

### `pg_restore` says `input file appears to be a text format dump` or `invalid header`

The backup file was piped through stdout redirection (`>`) in Windows PowerShell 5.1, which altered the binary bytes. Always create dumps inside the container and copy them out:

```bash
docker exec ars0n-framework-v2-db-1 pg_dump -U postgres -d ars0n -Fc -f /tmp/backup.dump
docker cp ars0n-framework-v2-db-1:/tmp/backup.dump ./ars0n-backup.dump
docker exec ars0n-framework-v2-db-1 rm -f /tmp/backup.dump
```

### `api` fails during automatic SQL migrations

1. Inspect the exact migration error:

```bash
docker logs --tail 100 ars0n-framework-v2-api-1
```

2. Check that `db-init` exited `0` (`docker ps -a --filter name=db-init`) so `ars0n_app` and `ars0n_mcp_ro` roles exist. If not, run `docker compose up -d db-init`.
3. Because migrations run inside a PostgreSQL transaction with an advisory lock, a failed migration rolls back cleanly without leaving half-applied tables. If you need to return to your previous release immediately, follow [Go back to an older version](../run/go-back-to-an-older-version.md).

### Saved API keys or TOTP secrets cannot decrypt after an update or move

The Master KEK (`ARS0N_MASTER_KEY` or `/app/temp/.ars0n_master_key` in the `api_secrets` volume) changed or was not restored. Verify `docker volume ls` still shows the original `api_secrets` volume (do not run `docker compose down -v`), or restore your backed-up key and restart `api`.

### Version mismatch between API and MCP after updating

Confirm both services pulled or rebuilt the same tag:

```bash
curl -sS http://localhost/api/version
curl -sS http://127.0.0.1:3001/health
```

If one is behind, re-run `./update.sh`, `.\update.ps1`, or `docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d`.

## Still stuck

- Run `node scripts/doctor.mjs` and inspect `docker logs ars0n-framework-v2-db-1`.
- See [Update the framework](../run/update-the-framework.md), [Back up](../run/back-up.md), and [Restore a backup](../run/restore-a-backup.md).
