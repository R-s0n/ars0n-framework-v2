# Ars0n Framework v2 - Manual Crawling Chrome Extension

Built by **Ars0n Security** (`rs0n`) for **Ars0n Framework v2**. Captures authorized HTTP/HTTPS traffic and authentication flows during manual application exploration and streams them straight into your self-hosted Ars0n Framework instance.

## Key Capabilities
- **Scoped Manual Crawling:** Captures endpoints, parameters, headers, cookies, and response bodies only for your active target's scope rules.
- **Authentication Flow Recording:** Records step-by-step login and session-refresh sequences for authenticated scanning and the durable `session-keeper`.
- **Opt-In Deep Capture:** Uses Chrome's optional `debugger` permission (requested only if you toggle Deep Capture on) to capture full navigation and subresource response bodies.
- **1-Click Scoped Pairing:** Connects with a revocable `ars0n_ext_...` Bearer token generated in **Account Security** inside the Ars0n Framework web UI. Non-loopback endpoints enforce `https://` by default.
- **Zero Idle Overhead:** Keepalive ports stay closed whenever no capture or auth recording session is active.

## Load Unpacked (Local Development)
1. Ensure Ars0n Framework v2 is running (`http://localhost` or your HTTPS VPS URL).
2. Open Chrome and navigate to `chrome://extensions/`.
3. Enable **Developer mode** (top right) and click **Load unpacked**.
4. Select the `extension/` directory in your `ars0n-framework-v2` checkout.
5. Pin the extension icon to your toolbar.

## Pairing With Ars0n Framework v2
1. Sign in to Ars0n Framework v2 and click the **Account Security** shield icon in the header.
2. Under **Chrome Extension Pairing**, click **Generate 1-Click Pairing Code** (valid for 5 minutes).
3. Open the extension popup, confirm your framework URL (`http://localhost` or `https://your-vps.example`), paste the pairing code, and click **Pair**.
4. Select your active URL target and click **Start Capture** (or **Record Auth Flow**).

## Packaging for Chrome Web Store
```bash
node scripts/package-extension.mjs
```
See [CHROMEWEBSTORE.md](./CHROMEWEBSTORE.md) for permission justifications and store submission checklist.

## Running Extension Tests
```bash
cd extension
node popup.test.mjs
node injected.test.mjs
node scoperules.test.mjs
node lib/scope.test.mjs
node lib/state.test.mjs
node lib/deepcapture.test.mjs
node lib/captureStages.test.mjs
node lib/auth.test.mjs
```
