---
title: Sessions and the extension
type: troubleshooting
summary: Pairing, expired logins and recapture.
---

## What you see

The Chrome extension refuses to pair, captures zero requests, drops response bodies, or `session-keeper` stops renewing tokens and switches to `needs_recapture`.

## Why it happens

The extension enforces HTTPS for non-loopback hosts, drops out-of-scope traffic client-side, and keeps `debugger` Deep Capture opt-in. `session-keeper` deliberately parks when an identity provider revokes a refresh cookie, blocks automated login with MFA/CAPTCHA, or resolves to a private IP blocked by SSRF protection.

## Fix

### Extension says `HTTPS required`

Plain `http://` is only allowed for `localhost` and `127.0.0.1`. When pairing with a remote VPS, enter `https://your-domain.example` backed by `docker-compose.prod.yml` and Caddy.

### Pairing code fails

Pairing codes are short-lived and single-use. Sign in to Ars0n Framework, open **Account & Security > Extension Pairing**, generate a fresh code, and paste it into the extension popup immediately.

### Manual crawl records zero requests

1. Confirm you selected the right **URL** scope target in the extension popup.
2. Check the target's [Scope rules](../guides/set-scope-rules.md). Any domain not matching the include rules (or matching an exclude rule) is dropped before leaving Chrome.
3. Make sure you clicked **Start Crawl** before browsing.

### Response bodies are missing from captured requests

Standard capture records URLs, methods, status codes, and headers via `webRequest`. Toggle **Deep Capture** on in the extension popup and approve Chrome's optional `debugger` permission prompt to record full HTML, JSON, and script bodies.

### Session keeper enters `needs_recapture`

1. Open the **Authentication** step on your URL target and inspect the keeper's status message (or run `docker logs --tail 100 ars0n-framework-v2-session-keeper-1`).
2. `session-keeper` parks automatically after 2 failed auto-login attempts or when it detects a CAPTCHA, MFA, or OTP challenge so it never locks out your test account.
3. Record a fresh login with the browser extension (see [Record a login](../guides/record-a-login.md)) and restart the keeper.

### Session keeper or API blocks a local or staging lab target

By default, `api` and `session-keeper` block loopback, RFC1918 private networks, and cloud metadata (`169.254.169.254`). For authorized internal labs, set `ARS0N_ALLOW_PRIVATE_TARGETS=true` on both `api` and `session-keeper` in a local Compose override file.

## Still stuck

- Check `docker logs --tail 100 ars0n-framework-v2-session-keeper-1` and `docker logs --tail 100 ars0n-framework-v2-api-1`.
- See [Install and pair the browser extension](../guides/install-and-pair-the-browser-extension.md), [Keep a session alive](../guides/keep-a-session-alive.md), and [Get help](./get-help.md).
