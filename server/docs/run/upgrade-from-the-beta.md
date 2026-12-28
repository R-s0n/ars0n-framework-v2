---
title: Upgrade from the beta
type: how-to
summary: What changes between Beta 0.1 and 2.0.
---

## Before you start

> [!WARNING]
> **Do not run the `update.sh` or `update.ps1` that came with the beta.** It cannot install v2 and leaves the app stopped. Use the v2 script from step 1. If you already ran the old one, see [below](#if-something-goes-wrong).

- Leave the beta running, so that the script can back up your database. The script keeps your data in the same Docker volume.
- Set aside 25 to 45 minutes, because the images are built on your computer.
- If you edited `docker-compose.yml` directly in Beta 0.1, move your personal changes into a separate override file (`docker-compose.override.yml`) so you can adopt the v2.0 `docker-compose.yml` cleanly.

### Five major changes between Beta 0.1.x and v2.0

1. **Built-in authentication and RBAC (`/setup`):** Every v2.0 install requires sign-in (Argon2id passwords, Passkeys, TOTP MFA, `admin`/`member` roles, and `workspace`/`restricted` targets). Because an upgraded Beta database has an empty `users` table, you will create your initial `admin` account once at `/setup`. All existing targets and scan results stay intact and visible to your admin account.
2. **Docker Execution Broker (`docker-broker`):** `/var/run/docker.sock` moved out of `api` into the isolated `docker-broker` service on `control-net`.
3. **PostgreSQL 18.6 upgrade:** v2.0 pins `postgres:18.6-trixie`. If your beta used another version, the v2 update script moves your data to PostgreSQL 18. The old database files stay in the volume.
4. **Scoped Chrome Extension pairing:** The v2.0 Chrome extension uses 1-click pairing (`ars0n_ext_...`) instead of unauthenticated localhost posts.
5. **A URL target covers its own host:** It no longer covers every host of its domain. Hosts where you opened a page in an earlier recording, and hosts that you allowed, stay in scope. The other hosts wait for you.

## Steps

1. Open a terminal in the folder where you installed the beta. Download the v2 update script next to the old one and run it:

```tabs:os
=== Windows
curl.exe -fL -o update-v2.ps1 https://raw.githubusercontent.com/R-s0n/ars0n-framework-v2/main/update.ps1
powershell -ExecutionPolicy Bypass -File update-v2.ps1
=== macOS and Linux
curl -fL -o update-v2.sh https://raw.githubusercontent.com/R-s0n/ars0n-framework-v2/main/update.sh
bash update-v2.sh
```

The script backs up your database to a folder that starts with `.ars0n-backup-`, moves the folder to v2, builds the images one at a time and starts the app. This also works if you downloaded the beta as a zip file. From now on, use the `update.sh` or `update.ps1` in the folder.

2. Wait for `api` and `db` to become healthy, then read the one-time setup bootstrap token:

```tabs:os
=== Windows
docker logs ars0n-framework-v2-api-1 2>&1 | Select-String -Pattern "bootstrap"
=== macOS and Linux
docker logs ars0n-framework-v2-api-1 2>&1 | grep -i bootstrap
```

3. Open `http://localhost/setup`, paste the bootstrap token, and create your initial `admin` account.
4. Reload the updated `extension/` folder at `chrome://extensions` and pair it once from **Account security > Tokens**. See [Install and pair the browser extension](../guides/install-and-pair-the-browser-extension.md).
5. Mint a scoped `ars0n_mcp_...` token under **Account security** if you connect Claude Code or another AI assistant.
6. Go through your URL targets once: click **Results** on **Manual crawling**, open **Hosts**, and allow the hosts that your program covers. See [What a URL target covers](../guides/set-scope-rules.md#what-a-url-target-covers).

## Check that it worked

- Run `node scripts/doctor.mjs` and confirm PostgreSQL 18.x, `db-init`, and `api` report `[PASS]`.
- Sign in to Ars0n Framework and verify your previous Beta targets, subdomains, and scan results appear in the workspace.

## If something goes wrong

- **You ran the old update script and the app is stopped:** Your data is still there. Look for a file named `VERSION` in the folder. If it is there, run `./build.sh` (Windows: `powershell -ExecutionPolicy Bypass -File build.ps1`). If it is not there, start with step 1 above.
- **The script stops because of the database:** Nothing is deleted. The message names the backup file and the place of the old database files. Ask for help in [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions) with the text of the message.
- **API keys saved in Beta cannot be read:** Check `api_secrets` volume persistence and re-enter any keys under **Settings > API keys** if needed.
- See [Updates and the database](../fix/updates-and-the-database.md).

## Related pages

- [Update the framework](./update-the-framework.md)
- [Create your account](../start/create-your-account.md)
- [Install and pair the browser extension](../guides/install-and-pair-the-browser-extension.md)
- [Updates and the database](../fix/updates-and-the-database.md)
