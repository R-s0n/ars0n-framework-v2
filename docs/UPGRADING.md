# Upgrading Guide

Ars0n Framework v2 stores all scan data, scope targets, encrypted API keys, user accounts, and settings in persistent Docker volumes (`postgres_data`, `temp_data`, `session_keeper_ipc`, `mcp_exports`). Upgrading preserves your data and runs database migrations automatically when `api` starts.

## Before You Upgrade

1. **Back up PostgreSQL** before major or minor upgrades:
   ```bash
   docker exec ars0n-framework-v2-db-1 pg_dump -U postgres -d ars0n -Fc > ars0n-backup-$(date +%Y%m%d-%H%M%S).dump
   ```
2. **Back up your Master KEK** if running in production mode (`ARS0N_MASTER_KEY` or `/run/secrets/ars0n_master_key`). On a local install the generated key is in the `api_secrets` Docker volume and survives updates. A PostgreSQL backup does not contain it, so back it up as well:
   ```bash
   docker cp ars0n-framework-v2-api-1:/app/temp/.ars0n_master_key ./ars0n-master-key.backup
   ```
3. **Check `CHANGELOG.md`** for any new required environment variables or overlay changes.

## Standard Upgrade (Built-in Update Scripts)

### Linux / macOS

```bash
chmod +x update.sh
./update.sh
```

### Windows (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File update.ps1
```

### What `update.sh` / `update.ps1` Do

1. Verify Docker and Git prerequisites.
2. Detect your current PostgreSQL major version on the `postgres_data` volume.
   - If you are upgrading from an older **PostgreSQL 14, 15, 16, or 17** installation to **PostgreSQL 18.6**, the updater automatically creates a full `pg_dump` backup, migrates the volume layout cleanly to PostgreSQL 18 (`/var/lib/postgresql/18/docker`), and restores your database so you do not hit PostgreSQL major-version incompatibility errors.
3. Back up customized `docker-compose.yml` or `wordlists/` if modified.
4. Pull the latest release tag (or `main` if no tag is published).
5. Rebuild updated images sequentially (never using raw `docker compose up --build`, avoiding Docker 29 containerd parallel-export races).
6. Start the stack so `api` applies any pending SQL schema migrations automatically.

## Upgrading a GHCR Deployment

If you installed via `docker-compose.ghcr.yml`:

```bash
# Optional: pin a specific release tag
export ARS0N_IMAGE_TAG=v2.0.0-rc.1

git pull --ff-only
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
```

For production VPS deployments, include `-f docker-compose.prod.yml` in both commands:

```bash
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.prod.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.prod.yml up -d
```

## Upgrading from Pre-2.0 (`Beta 0.1.x`) to `v2.0.0`

Upgrading from `Beta 0.1.x` introduces four important changes:

1. **First-run Admin Account (`/setup`):** Because v2.0 adds multi-user authentication and RBAC, existing databases start with an empty `users` table. After the upgrade starts, read the one-time bootstrap token from `docker logs ars0n-framework-v2-api-1` and visit `/setup` to create your admin account. All existing scope targets and scan results remain intact and accessible to the admin.
2. **Docker Execution Broker (`docker-broker`):** `/var/run/docker.sock` moved from `api` to `docker-broker`. If you kept a custom `docker-compose.yml`, use the new v2.0 `docker-compose.yml` (and put personal tweaks into a separate override file instead).
3. **PostgreSQL 18.6 Pin:** Never change the PostgreSQL major version (`18`) in `docker-compose.yml`. If upgrading from an earlier PostgreSQL major version, always use `./update.sh` / `.\update.ps1` or dump/restore manually via `pg_dump -Fc` and `pg_restore`.
4. **Chrome Extension Re-Pairing:** After updating the Chrome extension to v2.0, pair it once from **Account / Extension Pairing** in the UI to issue a scoped `ars0n_ext_` Bearer token.

## Rolling Back an Upgrade

If an upgrade encounters an issue:

1. Stop the stack (volumes remain untouched):
   ```bash
   docker compose down
   ```
2. Check out the previous git tag or commit:
   ```bash
   git checkout <previous-tag>
   ```
3. Restore your pre-upgrade `pg_dump` backup if a schema migration changed tables:
   ```bash
   docker compose up -d db
   docker cp ars0n-backup-YYYYMMDD-HHMMSS.dump ars0n-framework-v2-db-1:/tmp/restore.dump
   docker exec ars0n-framework-v2-db-1 pg_restore -U postgres -d ars0n --clean --if-exists /tmp/restore.dump
   docker exec ars0n-framework-v2-db-1 rm -f /tmp/restore.dump
   ```
4. Rebuild or pull the previous tag's images and start the stack.

## Post-Upgrade Health Check

After every upgrade, run:

```bash
node scripts/doctor.mjs
```

Confirm the API and MCP versions match `VERSION`:

```bash
curl -sS http://localhost/api/version
curl -sS http://127.0.0.1:3001/health
```
