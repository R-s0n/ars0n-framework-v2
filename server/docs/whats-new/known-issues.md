---
title: Known issues
type: reference
summary: What we know about, and how to work around it.
---

## The list

What we know about in `2.0.0-beta.1`, and what you can do about it:

| Issue | What happens | What to do |
| --- | --- | --- |
| **Many Docker images built at once** | `docker compose up -d --build` builds about 57 images at the same time. Docker 29 then stops with `image "...": already exists`, `parent snapshot does not exist` or `context deadline exceeded`. | Build one after the other with `./build.sh` or `.\build.ps1`, or use the ready-made images. |
| **Upgrade from beta-0.1** | We tested the upgrade on Windows with Docker Desktop. We have not run it on a Linux server or a Mac with an old install. | Make a backup first. See [Upgrade from the beta](../run/upgrade-from-the-beta.md). |
| **`pg_dump` in Windows PowerShell 5.1** | `docker exec ... pg_dump -Fc > backup.dump` writes a broken file, because PowerShell changes the bytes. | Write the file inside the container and copy it out with `docker cp`. See [Back up](../run/back-up.md). |
| **Wordlists folder on Linux** | Uploading a wordlist fails with "permission denied" when `./wordlists` belongs to `root`. | Run `chown -R 1000:1000 ./wordlists` once. |
| **crt.sh is often busy** | The CTL scan fails with `429`, `502` or `503`. | Run it again later. Passive OSINT and Subfinder read the same kind of data in the meantime. |
| **Censys needs a new key** | An App ID and secret no longer work, because Censys switched that API off. | Save a personal access token and an organization ID. Censys gives these to paid plans only. |
| **Paid services** | SecurityTrails, Shodan, Censys and GitHub searches follow the documentation of each service. We have not tested every paid plan. | [Report](../fix/report-a-bug.md) the message you see if a valid key is refused. |
| **Tools without a speed option** | Some tools cannot follow your rate limit, or cannot send your header. | [Custom HTTP](../reference/custom-http.md) lists them. Leave them out when a program has a strict limit. |
| **Nuclei with browser templates** | Such a scan uses the browser for up to 90 minutes. Screenshots wait for it. | Leave browser templates off unless you need them. |
| **Burp Suite on a server** | **Populate Burp** cannot reach the Burp Suite on your own computer. | Use a local install for this. See [Send URLs or an API file to Burp](../guides/send-urls-or-an-api-file-to-burp.md). |
| **MCP over `/sse` behind Cloudflare** | Cloudflare closes a quiet connection after 100 seconds. | Use the `/mcp` address. |
| **`npx --before` in npm 11.10 and later** | `mcp-remote` does not start when your `~/.npmrc` sets `min-release-age`. | Add `"--userconfig=/path/to/empty-npmrc"` to its `args`. See [Connect another assistant](../assistants/connect-another-assistant.md). |
| **Target types that are not ready** | API, Mobile, Source code, Network range, Desktop app, AI app, Smart contract, and Hardware and IoT are shown as **Under construction**. | Use Company, Wildcard and URL. You can test an API in the URL workflow with the **API populator**. |

## Notes

- [Release notes](./release-notes.md) says what each version fixed.
- Found something that is not listed here? [Report a bug](../fix/report-a-bug.md).

## Related pages

- [Find your error message](../fix/find-your-error-message.md)
- [Release notes](./release-notes.md)
- [Roadmap](./roadmap.md)
- [Report a bug](../fix/report-a-bug.md)
