---
title: Known issues
type: reference
summary: What we know about, and how to work around it.
---

## The list

Known limitations and operational quirks in the current `v2.0.0-rc.1` release line, along with the verified workaround for each:

| Issue | What happens | Workaround |
| --- | --- | --- |
| **Parallel Docker builds on Docker 29** | Running `docker compose up -d --build` compiles ~57 images concurrently and triggers containerd snapshot races (`image "...": already exists`, `parent snapshot does not exist`) or BuildKit `context deadline exceeded`. | Always build sequentially with `.\build.ps1` (Windows) or `./build.sh` (macOS/Linux), or pull prebuilt images via `docker-compose.ghcr.yml`. |
| **PowerShell 5.1 binary redirect on `pg_dump`** | Running `docker exec ... pg_dump -Fc > backup.dump` in Windows PowerShell 5.1 corrupts the binary dump file. | Always write inside the container (`-f /tmp/backup.dump`) and copy out with `docker cp`. See [Back up](../run/back-up.md). |
| **`crt.sh` intermittent `429` / `503` errors** | Public certificate transparency lookups via **CTL** can throttle or time out when `crt.sh` is under heavy global load. | Lower the **CTL** rate limit under **Settings > Rate limits**, rely on **Passive OSINT** and **Subfinder** in parallel, and retry **CTL** later. |
| **Cloudflare 100-second idle timeout on legacy `/sse`** | Proxying a self-hosted VPS through Cloudflare orange-cloud drops idle legacy SSE MCP streams after 100 seconds. | Use **Streamable HTTP** (`/mcp`) instead of `/sse`, or switch your dedicated hunting subdomain to DNS-only in Cloudflare. |
| **npm 11.10+ rejects `--before` with `min-release-age`** | Running `npx --before=2026-10-15T00:00:00Z mcp-remote@0.1.38` fails if your global `~/.npmrc` sets `min-release-age`. | Add `"--userconfig=/path/to/empty-npmrc"` to the `args` array for `mcp-remote`. See [Connect another assistant](../assistants/connect-another-assistant.md). |
| **Local Burp Suite bridge unavailable in production mode** | **Tools > Populate Burp** cannot reach `127.0.0.1:8080` on a cloud VPS because `docker-compose.prod.yml` sets `ARS0N_ENABLE_LOCAL_BURP=false` and removes `host.docker.internal`. | Use Burp Suite population on a local install, or export endpoints/URLs and import them into Burp locally. |
| **Linux `./wordlists` bind-mount ownership** | On Linux hosts where `./wordlists` is owned by `root`, uploading custom wordlists through the UI fails with permission denied because `api` runs as non-root UID `1000`. | Run `chown -R 1000:1000 ./wordlists` once on the host. |
| **Eight planned target types cannot be created yet** | **API**, **Mobile**, **Source code**, **Network range**, **Desktop app**, **AI app**, **Smart contract**, and **Hardware and IoT** cards appear as **Under construction** in **Add scope target** and **Workflows**. | Use **Company**, **Wildcard**, and **URL** targets today. APIs can already be tested through the **URL** workflow and the **Tools > OpenAPI / Swagger** parser. |

## Notes

- Check [Release notes](./release-notes.md) after updating to see which known issues have been resolved.
- Found a reproducible bug not listed here? Follow [Report a bug](../fix/report-a-bug.md).

## Related pages

- [Find your error message](../fix/find-your-error-message.md)
- [Release notes](./release-notes.md)
- [Roadmap](./roadmap.md)
- [Report a bug](../fix/report-a-bug.md)
