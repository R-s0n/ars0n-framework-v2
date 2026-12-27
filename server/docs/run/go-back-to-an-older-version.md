---
title: Go back to an older version
type: how-to
summary: When an update does not work out.
---

## Before you start

- Know the exact git tag or commit you want to return to (for example `v2.0.0-beta.1`).
- Have the database backup from before the update. The update script puts it in a folder that starts with `.ars0n-backup-`, as `ars0n-pre-update.dump`. An older version cannot use a database that a newer one has changed.

## Steps

1. Stop the running stack (Docker volumes stay untouched):

```bash
docker compose --profile '*' down
```

2. Check out the previous git tag or commit:

```bash
git checkout <previous-tag>
```

3. Put the backup from before the update back. Everything saved after that backup is lost. The database is removed and made again first, because tables of the newer version would break the older one.

```bash
docker compose up -d --wait db
docker cp ./ars0n-pre-update.dump ars0n-framework-v2-db-1:/tmp/restore.dump
docker exec ars0n-framework-v2-db-1 dropdb -U postgres --force ars0n
docker exec ars0n-framework-v2-db-1 createdb -U postgres ars0n
docker exec ars0n-framework-v2-db-1 pg_restore -U postgres -d ars0n /tmp/restore.dump
docker exec ars0n-framework-v2-db-1 rm -f /tmp/restore.dump
```

4. Get the images of the older version and start the app. For ready-made images, first put `ARS0N_IMAGE_TAG=<previous-tag>` in `.env`. Remove that line again before the next update.

```tabs:os
=== Ready-made images
docker compose pull
docker compose up -d
=== Build from source (Windows)
powershell -ExecutionPolicy Bypass -File build.ps1
=== Build from source (macOS and Linux)
./build.sh
```

## Check that it worked

1. Run `node scripts/doctor.mjs` and confirm all checks pass.
2. Confirm both API and MCP report the expected older version:

```bash
curl -sS http://localhost/api/version
curl -sS http://127.0.0.1:3001/health
```

## If something goes wrong

- **`api` logs show an unknown migration or missing column:** The database is still the one of the newer version. Stop the app and do step 3.
- **Docker Hub rate limit during rebuild:** Run `docker login` or pull the tagged GHCR images instead.

## Related pages

- [Update the framework](./update-the-framework.md)
- [Back up](./back-up.md)
- [Restore a backup](./restore-a-backup.md)
- [Updates and the database](../fix/updates-and-the-database.md)
