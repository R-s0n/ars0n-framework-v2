---
title: Uninstall
type: how-to
summary: Remove the app, with or without your data.
---

## Before you start

- If you ever want to come back to your scan results, targets, or encrypted API keys, create a backup first. See [Back up](./back-up.md) or [Export your data](../guides/export-your-data.md).
- Decide whether you want to **keep your Docker volumes** (so reinstalling later restores your database and keys) or **delete everything permanently**.

## Steps

### Option A: Remove containers and keep your data

Run this in your `ars0n-framework-v2` directory. This stops and removes all containers and networks while preserving `postgres_data`, `api_secrets`, `api_temp`, `session_keeper_ipc`, `ffuf_ipc`, `mcp_exports`, and Caddy volumes:

```bash
docker compose down
```

If you deployed with production or profile overlays, include the same `-f` flags:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml down
```

### Option B: Remove containers, volumes, and all data permanently

> [!WARNING]
> **This deletes your PostgreSQL database, local encryption key, and all scan data permanently.** Make sure you have verified backups before running `docker compose down -v`.

1. Stop and remove containers, networks, and all 8 named Docker volumes:

```bash
docker compose down -v
```

2. Remove the local container images to reclaim disk space (replace `ars0n-framework-v2` only if you changed the Compose project name):

```bash
docker compose down --rmi local -v
```

3. Remove the Chrome extension (if installed): open `chrome://extensions`, find **Ars0n Framework**, and click **Remove**.

4. Remove MCP client entries (if connected): run `claude mcp remove ars0n-framework` or remove the `ars0n-framework` entry from your client's MCP config file.

5. On a Linux VPS where you installed the scanner egress firewall systemd service, disable and remove it if the server will no longer run Ars0n Framework:

```bash
sudo systemctl disable --now ars0n-egress-firewall.service
```

6. Delete the `ars0n-framework-v2` source directory from your computer once you confirm you no longer need `.env`, `./wordlists`, or local backups inside it.

## Check that it worked

```bash
docker ps -a --filter name=ars0n-framework-v2-
docker volume ls --filter name=ars0n-framework-v2
```

Option A leaves the volumes listed and zero containers running; Option B returns empty lists for both.

## If something goes wrong

- **Disk space still looks used after removing images:** Run `docker builder prune` if you previously built images from source and want to clear BuildKit cache layers.

## Related pages

- [Back up](./back-up.md)
- [Move to another computer](../guides/move-to-another-computer.md)
- [Install](../start/install.md)
- [Containers, ports and volumes](../reference/containers-ports-and-volumes.md)
