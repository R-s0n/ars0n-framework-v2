# Chrome Web Store Submission Guide: Ars0n Framework Manual Crawling Extension

## Single-Purpose Statement
Captures authorized HTTP/HTTPS traffic and login sequences from in-scope bug bounty target domains during an operator-initiated manual crawl or authentication recording session, and forwards them to the operator's own self-hosted Ars0n Framework v2 instance.

## Permission Justifications

| Permission | Scope | Justification |
|---|---|---|
| `tabs` | Required | Compare active tab URLs with the domain and the scope rules of the operator's target, and attach/detach capture overlays only on the tabs that are recorded. |
| `storage` | Required | Persist connection settings (framework URL, scoped extension token via `chrome.storage.session` / `local`, scope rules, and capture toggles) across service worker restarts. |
| `alarms` | Required | Drive periodic flush batches and session heartbeat reconciliation while a capture session is active without keeping an idle persistent background page alive. |
| `webRequest` | Required | Observe HTTP request/response metadata (methods, URLs, status codes, headers) for the domain of the target and the hosts the operator allowed during an active manual crawl, and of every request, in order, during an active authentication flow recording. |
| `debugger` | **Optional (`optional_permissions`)** | Requested strictly on user click when the operator opts into **Deep Capture** to record full document navigation and subresource response bodies via Chrome DevTools Protocol (`Network.getResponseBody`). Not requested or attached unless explicitly enabled. |
| `<all_urls>` (`host_permissions`) | Required | Authorized bug bounty and penetration testing targets span arbitrary customer-owned domains chosen dynamically by the operator inside Ars0n Framework v2. During a manual crawl, traffic is filtered client-side by the domain and the scope rules of the active target. An authentication flow recording is not filtered, because a login often passes through other sites. Traffic never leaves the operator's configured Ars0n Framework endpoint. |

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
