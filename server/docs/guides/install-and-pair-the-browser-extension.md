---
title: Install and pair the browser extension
type: how-to
summary: One pairing code, no password in the extension.
---

## Before you start

- Use Google Chrome or a Chromium-based browser on the machine where you browse targets.
- Make sure your Ars0n Framework v2 instance is running (`http://localhost` locally, or `https://your-domain.example` on a server).
- The extension never asks for your password or browser session cookie. It exchanges a one-time pairing code for a revocable, least-privilege token (`ars0n_ext_...`) scoped strictly to `targets:read`, `scope_rules:read`, `crawl:write`, and `auth_recording:write`.

## Steps

### 1. Load the extension in Chrome

1. Open `chrome://extensions` in Chrome.
2. Turn on **Developer mode** in the top-right corner.
3. Click **Load unpacked** and select the `extension/` folder inside your `ars0n-framework-v2` repository.
   (If you need a clean zip archive for distribution, run `node scripts/package-extension.mjs` to create `dist/ars0n-manual-crawl-extension-<version>.zip`.)
4. Pin the **Ars0n Framework** extension icon to your Chrome toolbar so you can reach it while browsing.

### 2. Pair the extension with your instance

1. Sign in to Ars0n Framework v2 in your browser.
2. Open **Account & Security** (or **Extension Pairing** from the account menu) and click **Generate pairing code**.
3. Click the Ars0n extension icon in Chrome.
4. Enter your framework address:
   - Local install: `http://localhost`
   - Server install: `https://your-domain.example`
5. Paste the short-lived pairing code and click **Pair**.

> [!NOTE]
> **HTTPS is required for remote servers.** The extension allows plain `http://` only for `localhost` and `127.0.0.1`. Any remote host must use `https://` so captured target cookies and requests never travel in cleartext.

## Check that it worked

- The extension popup shows **Connected** along with your active URL scope target and its scope rules.
- In Ars0n Framework **Account & Security**, the new `ars0n_ext_...` token appears under active extension tokens and can be revoked at any time with one click.

## If something goes wrong

- **Extension says `HTTPS required`:** Use `https://` for any non-loopback address. See [Run it on a server](../run/run-it-on-a-server.md).
- **Pairing code rejected or expired:** Pairing codes are short-lived and single-use. Generate a fresh code and paste it right away.
- **No targets appear in the popup:** Create or select a URL scope target first, or confirm your account has access to the target.
- See [Sessions and the extension](../fix/sessions-and-the-extension.md).

## Related pages

- [Record a manual crawl](./record-a-manual-crawl.md)
- [Record a login](./record-a-login.md)
- [What the extension can see](../security/what-the-extension-can-see.md)
- [Sessions and the extension](../fix/sessions-and-the-extension.md)
