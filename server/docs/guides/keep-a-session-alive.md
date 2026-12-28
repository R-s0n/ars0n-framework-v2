---
title: Keep a session alive
type: how-to
summary: Renew short-lived tokens while a scan runs.
---

## Before you start

- Record a working login flow for your URL target (see [Record a login](./record-a-login.md)) and confirm that the page to keep open is on the domain of your target. If you wrote an allow rule, it has to cover that host. See [Set scope rules](./set-scope-rules.md).
- If the login is on another domain, such as a single sign-on service, mark its host **Sign-in only**: click **Results** on **Manual crawling** and open **Hosts**.
- Make sure the `session-keeper` container is running (`docker ps --filter name=session-keeper`). It runs by default in the core stack.

## Steps

1. Open your URL target in Ars0n Framework, go to the **Authentication** step, and click **Manage sessions**. Save the session you captured there if it is not in the list yet.
2. Click **Session keepers**.
3. Fill in the form at the bottom:
   - **Account label:** The account this keeper is for, such as `A` or `B`.
   - **SPA URL:** The page to keep open. Leave it blank to use the target.
   - **Reload (s):** How often `session-keeper` reloads the target page inside its persistent headless Chromium profile to trigger normal SPA token refresh.
4. Click **Add keeper**, then **Adopt cookies** on its row to give it the captured session, then **Start**.
5. Optional: click **Auto-login** on the row. Leave it off if a refresh cookie is enough. Turn it on only if you want `session-keeper` to re-submit stored test credentials when the refresh token itself expires.

### How `session-keeper` stays isolated and safe

- **Isolated network and IPC:** `session-keeper` runs on `keeper-egress-net` with zero network path to PostgreSQL or `docker-broker`. The API writes desired state to the shared `session_keeper_ipc` volume (`/run/session-keeper/desired/`), and `session-keeper` writes freshly harvested tokens back to `/run/session-keeper/harvest/`.
- **Persistent browser profile:** Up to 6 concurrent keepers can run at once, each with its own persistent `userDataDir` so rotated refresh cookies survive container restarts.
- **Network-layer harvesting:** `session-keeper` reloads the unmodified target app and captures refreshed `Authorization` headers and token-endpoint JSON responses directly from the network layer.
- **Fail-closed scope and SSRF proxy:** Every outbound browser request passes through `egressProxy.mjs`, which allows only hosts in scope, the domain of the target and hosts for signing in. The domain is allowed because the page has to reach its own API to stay signed in. With an allow rule, only what the rules name is allowed. The proxy refuses paths that a scope rule denies, attaches custom bug bounty headers only to hosts in scope (never to third-party identity providers), and blocks loopback, RFC1918 private IPs, and cloud metadata (`169.254.169.254`) unless `ARS0N_ALLOW_PRIVATE_TARGETS=true` is explicitly set.
- **Challenge parking:** Opt-in auto-login is capped at 2 attempts per reload cycle and immediately parks in `needs_recapture` if it sees a CAPTCHA, MFA, or OTP challenge so it never locks out your test account.

## Check that it worked

- The keeper status changes to **Running** (or **Active**) and displays the timestamp of the most recent harvested token.
- Subsequent crawls, request replays, and active scans automatically pick up the refreshed token without failing with `401 Unauthorized`.

## If something goes wrong

- **Status changes to `needs_recapture`:** The identity provider revoked the refresh cookie or prompted for MFA or a CAPTCHA. Sign in again using the browser extension to re-seed the keeper.
- **Testing a local or private staging lab:** Put `ARS0N_ALLOW_PRIVATE_TARGETS=true` in `.env` and run `docker compose up -d`.
- **Imported `.rs0n` file:** Imported session keepers and self-refreshing tokens always arrive switched off so importing a file never starts unexpected traffic. Turn them on manually when you are ready.

## Related pages

- [Record a login](./record-a-login.md)
- [Sessions and the extension](../fix/sessions-and-the-extension.md)
- [How scanners are kept apart](../security/how-scanners-are-kept-apart.md)
- [Authentication](../workflows/url/authentication.md)
