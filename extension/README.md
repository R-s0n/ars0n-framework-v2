# Ars0n Framework v2 - Manual Crawling Chrome Extension

Built by **Ars0n Security** (`rs0n`) for **Ars0n Framework v2**. Captures authorized HTTP/HTTPS traffic and authentication flows during manual application exploration and streams them straight into your self-hosted Ars0n Framework instance.

## Key Capabilities
- **Scoped Manual Crawling:** Records endpoints, parameters, headers, cookies, and response bodies of your active target's domain and of the hosts you allowed, and leaves out what a scope rule denies. Recording a host does not put it in scope: tools request it only after you opened a page there or allowed it.
- **Authentication Flow Recording:** Records step-by-step login and session-refresh sequences for authenticated scanning and the durable `session-keeper`.
- **Opt-In Deep Capture:** Captures full navigation and subresource response bodies with Chrome's `debugger` permission. It is off until you switch it on in the popup, and Chrome shows a banner while it runs.
- **Scoped Pairing Without a Code:** Connects itself through the framework page you are signed in to, with a revocable `ars0n_ext_...` Bearer token that is listed in **Account security**. Non-loopback endpoints enforce `https://` by default.
- **Zero Idle Overhead:** Keepalive ports stay closed whenever no capture or auth recording session is active.

## What Is Recorded and What Is in Scope
The framework decides both, and the extension reads it when you choose a target and while it records. If it cannot, it says so and does not start.

- **In scope:** the target itself, hosts of its domain where you opened a page while recording, and hosts you allowed. Tools only use these. A host that only delivered a script, an image, an API answer or an iframe is not one you opened.
- **Recorded:** the whole domain of the target, plus hosts you allowed or marked "Sign-in only" elsewhere. Nothing has to be recorded again when you allow a host later. Hosts you switched off or denied are not recorded.
- **Not in scope yet:** hosts of the domain that wait for you. Click **Allow** or **Sign-in only** in the popup, or decide in the framework.
- Allow rules of the target replace all of this. Deny rules always win.

## Load Unpacked (Local Development)
1. Ensure Ars0n Framework v2 is running (`http://localhost` or your HTTPS VPS URL).
2. Open Chrome and navigate to `chrome://extensions/`.
3. Enable **Developer mode** (top right) and click **Load unpacked**.
4. Select the `extension/` directory in your `ars0n-framework-v2` checkout.
5. Pin the extension icon to your toolbar.

## Pairing With Ars0n Framework v2
1. Sign in to Ars0n Framework v2 in the same browser. Reload the page once if it was open before you loaded the extension.
2. Open the extension popup. It connects itself. For a server, enter its address (`https://your-vps.example`) under **Connection Settings** first.
3. Click **Start recording**, then **Open target** on the **Manual crawling** card of your URL target. You can also start on a tab of the target: the popup finds it by its name or its IP address.

To pair with a code instead, open **Account security > Tokens**, click **Generate pairing code** (valid for 5 minutes) and paste it under **Connection Settings**.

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
node background.test.mjs
```
