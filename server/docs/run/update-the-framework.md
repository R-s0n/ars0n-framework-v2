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
./update.sh
```

The same command works for ready-made images, for a build from source and for a server. If you still have Beta 0.1, follow [Upgrade from the beta](./upgrade-from-the-beta.md) instead.

The history of the repository was rewritten on 2026-12-27, so `git pull` fails in an older copy. The update script still works.

Did you update from a version where a URL target covered its whole domain? Then open **Hosts** in the results of **Manual crawling** once for each URL target, and allow the hosts that your program covers. See [What a URL target covers](../guides/set-scope-rules.md#what-a-url-target-covers).

## Stay on one version

- The update script always goes to the newest version, betas included. Do not run it if you want to stay where you are.
- Ready-made images come from the tag `latest`, which is also always the newest version, betas included. So `docker compose pull` alone can bring you images of a newer version. To prevent that, put `ARS0N_IMAGE_TAG=<version>` in `.env`, for example `ARS0N_IMAGE_TAG=v2.0.0-beta.1`.
- Take that line out again before you update. The script stops and tells you if you forget.

## What the script does

1. Looks for the newest version, betas included. If you already have it, the script stops here. It never goes back to an older version.
2. Backs up the database, `docker-compose.yml` and `wordlists` to a folder that starts with `.ars0n-backup-`.
3. Stops the app. If you changed files of the framework, it puts your changes aside with `git stash`.
4. Gets the new version. Then it downloads the ready-made images or builds them one at a time, the way you installed it.
5. Starts the app, which brings the database up to date.

If your database was made by another PostgreSQL version than 18, the script also moves it to PostgreSQL 18. The old database files stay in the volume.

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
