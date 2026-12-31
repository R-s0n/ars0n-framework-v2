---
title: A scan fails or finds nothing
type: troubleshooting
summary: Read the run details, then check keys, limits and scope.
---

## What you see

A scan finishes with status **Failed**, shows a red run strip, stops early, or finishes **Completed** with `0` results when you expected findings.

## Why it happens

Most failed or empty scans come from one of six causes: missing prerequisite data from an earlier step, a missing or expired third-party API key, target rate limiting (`429` or WAF blocking), hosts that are not in scope yet, expired target session cookies, or a missing scanner image on a lightweight Compose profile.

## Fix

### 1. Start with "How to fix it" and "View details"

1. On the failed tool card's run strip, click **How to fix it** to open the right Help panel straight to **Problems** with the matched fix for that error.
2. Click **View details** next to it to read the exact command status, stderr message, and execution time.
3. You can also paste any error text directly into [Find your error message](./find-your-error-message.md).

### 2. Check prerequisite inputs

- **httpx, Screenshots, Metadata, or Nuclei found nothing:** Confirm **Consolidate** ran in the current round and produced subdomains or live web servers first.
- **"The last httpx run found no live web servers":** Later tools use the newest finished **httpx** run, also when it found nothing. Check the ports and filters under **Configure** on the **httpx** card, then run it again.
- **A server is missing from Metadata or the ROI report:** It did not answer the last **httpx** run. Turn on **Show servers that are no longer live** to see it.
- **"N of M pages gave no screenshot":** These pages did not load in time, also not on a second try alone. Open one in your browser. If it loads there, run **Screenshots** again.
- **"N of M web servers did not answer" on Metadata:** These servers were live before, but gave no answer during this run. They keep what an earlier run found and are marked **older data** in the results. The server can be down, or it blocks you after many requests. Wait, then run **httpx** and **Metadata** again.
- **Nuclei says that templates did not run:** The scan names them and the reason. Change your choice under **Configure** on the **Nuclei** card.
- **URL crawlers or attack steps found nothing:** Confirm you ran **Manual crawling** or **Target URL endpoints > Consolidate** and **Consolidate attack vectors** so endpoints and insertion points exist.

### 3. Check API keys and provider quotas

- Tools under **Root domains (API key)** (**SecurityTrails**, **GitHub Recon Tools**, **Shodan CLI / API**, **Censys**) require valid keys under **Settings > API keys**. The card says whether the service refused the key, the plan or the number of requests, or does not know the company. **Shodan** and **Censys** only let paid plans search.
- **CTL** queries `crt.sh`, which occasionally returns `429` or `503` under heavy load. Retry after a few minutes.

### 4. Check target rate limiting, WAF blocking, and sessions

- Run [Routing and WAF probe](../tools/routing-and-waf-probe.md) on URL targets to find a safe request rate before fuzzing or crawling.
- Lower tool rate limits under **Settings > Rate limits** or the tool card's **Configure** dialog. See [Slow down or speed up](../guides/slow-down-or-speed-up.md).
- For authenticated URL targets, check the **Authentication** step to confirm your session token has not expired (or add a session keeper). See [Keep a session alive](../guides/keep-a-session-alive.md).

### 5. Check which hosts are in scope

- **Addresses were left out, or an API is missing from the results:** A URL target covers its own host and the hosts you opened while recording or allowed. The other hosts of its domain wait. Click **Results** on **Manual crawling**, open **Hosts**, allow what your program covers, then click **Consolidate** in **Target URL endpoints** and start the scan again.
- **A tool says that nothing is in scope:** An allow rule in **Scope rules** replaces the hosts of the target. Add one for the target itself, or remove the rule.
- See [What a URL target covers](../guides/set-scope-rules.md#what-a-url-target-covers).

### 6. Check container availability and private-IP guards

- If you started with `docker-compose.profiles.yml` and never built or pulled that scanner's image, pull or build it once so `docker-broker` can start it on demand:
  ```bash
  docker compose build <service-name>
  ```
- If you are intentionally scanning an authorized local or private lab (`127.0.0.1`, `10.x`, `192.168.x`), remember that a server install refuses private addresses until you put `ARS0N_ALLOW_PRIVATE_TARGETS=true` in `.env` and run `docker compose up -d`.
- If an active vector tool withholds a clean verdict, check whether the internal canary `oracle` container is healthy (`docker ps --filter name=oracle`).

## Still stuck

- Check `docker logs --tail 100 ars0n-framework-v2-api-1` and `docker logs --tail 100 ars0n-framework-v2-docker-broker-1`.
- Run `node scripts/doctor.mjs` and see [Find your error message](./find-your-error-message.md) or [Get help](./get-help.md).
