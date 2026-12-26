---
title: Update the framework
type: how-to
summary: Get the newest version and keep your data.
---

> [!NOTE]
> **Your data stays.** Targets, results, keys, and settings live in Docker volumes that the update does not touch. The database is brought up to date automatically when the app starts.

## Before you start

1. Back up the database. Write the dump inside the container and copy it out so Windows PowerShell does not corrupt the binary file.

```bash
docker exec ars0n-framework-v2-db-1 pg_dump -U postgres -d ars0n -Fc -f /tmp/backup.dump
docker cp ars0n-framework-v2-db-1:/tmp/backup.dump ./ars0n-backup.dump
```

2. Back up the encryption key. The database backup does not contain it, and without it saved API keys cannot be read.

```bash
docker cp ars0n-framework-v2-api-1:/app/temp/.ars0n_master_key ./ars0n-master-key.backup
```

## Update

Run this in the folder where you installed the framework.

```tabs:os
=== Windows
powershell -ExecutionPolicy Bypass -File update.ps1
=== macOS and Linux
chmod +x update.sh
./update.sh
=== Ready-made images
git pull --ff-only
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
```

## What the script does

1. Checks Docker and Git.
2. Checks your PostgreSQL major version. If it is older than PostgreSQL 18, it backs up and migrates your data to PostgreSQL 18.6.
3. Keeps a copy of your local changes to `docker-compose.yml` and `wordlists`.
4. Pulls the newest release and builds changed images one at a time.
5. Starts the app, which runs pending SQL migrations automatically.

> [!WARNING]
> **Do not use `docker compose up --build`.** Building everything at once makes Docker fail on many computers. The build and update scripts build one image after another.

## Check that it worked

```bash
node scripts/doctor.mjs
```

Every line should start with `[PASS]`. Open the app and check the version badge next to **Docs** at the top.

## If something goes wrong

- [Updates and the database](../fix/updates-and-the-database.md)
- [Go back to an older version](./go-back-to-an-older-version.md)
- [Find your error message](../fix/find-your-error-message.md)
