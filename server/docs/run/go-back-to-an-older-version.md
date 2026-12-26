---
title: Go back to an older version
type: how-to
summary: When an update does not work out.
---

## Before you start

- Know the exact git tag or commit you want to return to (for example `v2.0.0-rc.1`).
- Have the pre-upgrade PostgreSQL `.dump` backup you created before updating (see [Back up](./back-up.md)) if the newer version applied a SQL schema migration.

## Steps

1. Stop the running stack (Docker volumes stay untouched):

```bash
docker compose down
```

2. Check out the previous git tag or commit:

```bash
git checkout <previous-tag>
```

3. If the newer release ran a database migration, restore your pre-upgrade `.dump` backup so the schema matches the older API binary:

```bash
docker compose up -d db
docker cp ./ars0n-backup.dump ars0n-framework-v2-db-1:/tmp/restore.dump
docker exec ars0n-framework-v2-db-1 pg_restore -U postgres -d ars0n --clean --if-exists /tmp/restore.dump
docker exec ars0n-framework-v2-db-1 rm -f /tmp/restore.dump
```

4. Pull or rebuild the previous version's images and start the stack:

```tabs:os
=== Ready-made images (GHCR)
export ARS0N_IMAGE_TAG=<previous-tag>
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml up -d
=== Build from source (Windows)
powershell -ExecutionPolicy Bypass -File build.ps1
=== Build from source (macOS and Linux)
chmod +x build.sh
./build.sh
```

Include `-f docker-compose.prod.yml` if you are rolling back a server deployment.

## Check that it worked

1. Run `node scripts/doctor.mjs` and confirm all checks pass.
2. Confirm both API and MCP report the expected older version:

```bash
curl -sS http://localhost/api/version
curl -sS http://127.0.0.1:3001/health
```

## If something goes wrong

- **`api` logs show an unknown migration or missing column:** You skipped step 3 and left a newer schema on disk. Restore the pre-upgrade `.dump` file and restart `api`.
- **Docker Hub rate limit during rebuild:** Run `docker login` or pull the tagged GHCR images instead.

## Related pages

- [Update the framework](./update-the-framework.md)
- [Back up](./back-up.md)
- [Restore a backup](./restore-a-backup.md)
- [Updates and the database](../fix/updates-and-the-database.md)
