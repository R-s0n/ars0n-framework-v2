# Chrome Web Store Submission Guide: Ars0n Framework Manual Crawling Extension

## Single-Purpose Statement
Captures authorized HTTP/HTTPS traffic and login sequences from the domain of the chosen bug bounty target, and hosts the operator allowed, during an operator-initiated manual crawl or authentication recording session, and forwards them to the operator's own self-hosted Ars0n Framework v2 instance.

## Permission Justifications

| Permission | Scope | Justification |
|---|---|---|
| `tabs` | Required | Compare tab URLs with the hosts recorded for the target, so that Deep Capture attaches only there, show the recording overlay, and notice when a page Chrome loaded ahead is opened. |
| `storage` | Required | Persist connection settings (framework URL, scoped extension token via `chrome.storage.session` / `local`, scope rules, and capture toggles) across service worker restarts. |
| `alarms` | Required | Drive periodic flush batches and session heartbeat reconciliation while a capture session is active without keeping an idle persistent background page alive. |
| `webRequest` | Required | Observe HTTP request/response metadata (methods, URLs, status codes, headers) for the hosts recorded for the target during an active manual crawl, and for every host during an authentication flow recording, because a sign-in usually leaves the target's domain. |
| `debugger` | **Optional (`optional_permissions`)** | Requested strictly on user click when the operator opts into **Deep Capture** to record full document navigation and subresource response bodies via Chrome DevTools Protocol (`Network.getResponseBody`). Not requested or attached unless explicitly enabled. |
| `<all_urls>` (`host_permissions`) | Required | Authorized bug bounty and penetration testing targets span arbitrary customer-owned domains chosen dynamically by the operator inside Ars0n Framework v2. During a manual crawl, only the target's own domain and hosts the operator allowed or marked for signing in are recorded; other hosts are only counted by name. What is recorded never goes anywhere but the operator's configured Ars0n Framework endpoint. |

## Privacy & Data Handling Disclosure
- **Privacy Policy URL:** `https://ars0nsecurity.com/privacy/extension`
- **No Third-Party Telemetry or Cloud Relay:** All captured HTTP metadata and bodies are sent exclusively to the operator's explicitly paired Ars0n Framework v2 instance (`http://localhost` or their own HTTPS VPS). Zero data is transmitted to Ars0n Security servers or third-party analytics providers.
- **Scoped Authentication:** Extension pairing uses a dedicated, revocable Bearer token (`ars0n_ext_...`) scoped strictly to `targets:read`, `scope_rules:read`, `crawl:write`, and `auth_recording:write`. Non-loopback hosts enforce `https://` by default.
- **Zero Idle Keepalive Ports:** Content scripts do not hold open keepalive ports when neither manual crawling nor auth recording is active.

## Packaging Command
```bash
node scripts/package-extension.mjs
```
This builds a deterministic ZIP under `dist/ars0n-manual-crawl-extension-<version>.zip` excluding all `*.test.mjs` and `*.md` files.
