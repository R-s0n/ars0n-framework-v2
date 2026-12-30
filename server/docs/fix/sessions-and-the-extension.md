---
title: Sessions and the extension
type: troubleshooting
summary: Pairing, expired logins and recapture.
---

## What you see

The Chrome extension refuses to pair, captures zero requests, drops response bodies, or `session-keeper` stops renewing tokens and switches to `needs_recapture`.

## Why it happens

The extension enforces HTTPS for non-loopback hosts, records only the domain of the target and the hosts you allowed, and keeps `debugger` Deep Capture opt-in. `session-keeper` deliberately parks when an identity provider revokes a refresh cookie, blocks automated login with MFA/CAPTCHA, or resolves to a private IP blocked by SSRF protection.

## Fix

### Extension says `HTTPS required`

Plain `http://` is only allowed for `localhost` and `127.0.0.1`. When pairing with a remote VPS, enter `https://your-domain.example` backed by `docker-compose.prod.yml` and Caddy.

### The extension is not connected to your account

Open Ars0n Framework in the same browser, sign in, and reload the page once if it was open before you loaded the extension. Then click **Start recording** again. The extension connects itself.

### Pairing code fails

Pairing codes are short-lived and single-use. Sign in to Ars0n Framework, open **Account security > Tokens**, generate a fresh code, and paste it into the extension popup immediately.

### Manual crawl records zero requests

1. Confirm you selected the right **URL** scope target in the extension popup.
2. Check that the page belongs to the domain of that target. Requests to other sites and to hosts you excluded are dropped before they leave Chrome.
3. Check the target's [Scope rules](../guides/set-scope-rules.md). What a deny rule names is not recorded. If there is an allow rule, only what the rules allow is recorded.
4. Make sure you clicked **Start recording** before browsing.

### Requests are recorded, but no tool uses the host

The host waits for you. Only a page that you opened puts its host in scope, not a request that a page made. Click **Results** on **Manual crawling**, open **Hosts** and allow the host if your program covers it. See [What a URL target covers](../guides/set-scope-rules.md#what-a-url-target-covers).

### A login on another site cannot be used

A login that you saved on the domain of the target can be replayed and refreshed as it is. For a login page on another domain, choose **Sign-in only** for its host under **Hosts**. The framework may then sign in there, and no tool scans it.

### Response bodies are missing from captured requests

Standard capture records URLs, methods, status codes, and headers via `webRequest`. Toggle **Deep Capture** on in the extension popup to record full HTML, JSON, and script bodies. If the switch does nothing, reload the extension on `chrome://extensions`, and close DevTools on the tab: only one of the two can be attached to it.

Chrome hands over the body of a page only if Deep Capture was connected before the page was requested. Start recording first, then click **Open target** on the **Manual crawling** card: the first page and the pages after redirects and a sign-in are complete. A page that a site opens in a new tab by itself is recorded without its body. Reload that tab to get it.

### Session keeper enters `needs_recapture`

1. Open the **Authentication** step on your URL target and inspect the keeper's status message (or run `docker logs --tail 100 ars0n-framework-v2-session-keeper-1`).
2. `session-keeper` parks automatically after 2 failed auto-login attempts or when it detects a CAPTCHA, MFA, or OTP challenge so it never locks out your test account.
3. Record a fresh login with the browser extension (see [Record a login](../guides/record-a-login.md)) and restart the keeper.

### Session keeper or API blocks a local or staging lab target

`session-keeper` refuses private addresses, and on a server `api` does too. For an internal lab that you are allowed to test, put `ARS0N_ALLOW_PRIVATE_TARGETS=true` in `.env` and run `docker compose up -d`. Cloud metadata (`169.254.169.254`) stays refused.

## Still stuck

- Check `docker logs --tail 100 ars0n-framework-v2-session-keeper-1` and `docker logs --tail 100 ars0n-framework-v2-api-1`.
- See [Install and pair the browser extension](../guides/install-and-pair-the-browser-extension.md), [Keep a session alive](../guides/keep-a-session-alive.md), and [Get help](./get-help.md).
