# Authenticated Scanning Guide

Testing modern web applications effectively requires capturing real browser traffic, modeling authentication flows, and keeping short-lived session tokens fresh without interrupting active scans. Ars0n Framework v2 combines three components to make authenticated testing reliable:

1. **Chrome Manual Crawl & Auth Recording Extension** (`extension/`)
2. **Auth Flow Recorder, Replay Engine, and Token Lifetime Analyzer** (`server/`)
3. **Durable Headless Session Keeper** (`docker/session-keeper/`)

## Part 1: Installing and Pairing the Chrome Extension

### Load the Extension in Chrome / Chromium

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` directory in this repository (or package a clean distribution zip with `node scripts/package-extension.mjs`).

### 1-Click Scoped Pairing

The extension never asks for your admin password or session cookie. Instead, it uses a dedicated, revocable Bearer token (`ars0n_ext_...`) scoped strictly to `targets:read`, `scope_rules:read`, `crawl:write`, and `auth_recording:write`:

1. Sign in to Ars0n Framework v2 in your browser.
2. Open **Account / Extension Pairing** and generate a short-lived pairing code.
3. Click the Ars0n extension icon in Chrome, enter your framework URL (`http://localhost` for local dev, or `https://your-domain.example` for remote VPS), and paste the pairing code.
4. Click **Pair**. The extension exchanges the code for a scoped token stored in extension storage.

> **Transport security:** For any non-loopback host, the extension enforces `https://` by default so captured target traffic and tokens are never transmitted in cleartext across a network.

### Permissions & Opt-In Deep Capture

- **Standard capture** uses `tabs`, `storage`, `alarms`, and `webRequest` to observe HTTP metadata (URLs, methods, status codes, headers) strictly for domains matching your active target's scope rules.
- **Deep Capture (optional):** The `debugger` permission is declared under `optional_permissions` and is **never requested** unless you explicitly toggle Deep Capture on inside the popup. When enabled, it attaches Chrome DevTools Protocol (`Network.getResponseBody`) to capture full document navigation and subresource response bodies.
- **Zero idle keepalive ports:** When neither manual crawling nor auth recording is active, content scripts hold zero open background ports.
- **Shadow DOM overlay:** The recording indicator badge renders inside an isolated Shadow DOM container so it never collides with target application CSS or leaks into target DOM queries.

## Part 2: Capturing a Manual Crawl & Recording an Auth Flow

### Manual Crawl

1. Select your active scope target in the extension popup and verify the in-scope rules.
2. Click **Start Crawl** and browse the target application normally (clicking navigation flows, forms, API views, and settings).
3. Captured endpoints, parameters, headers, and bodies batch-flush to your Ars0n Framework instance and populate the URL Workflow attack surface and Request Repeater corpus.

### Authentication Flow Recording

1. In the extension popup, switch to **Auth Recording**, enter a label (for example `Standard User Login`), and click **Start Recording**.
2. Log into the target application using a test account you own.
3. Click **Stop Recording**. Ars0n Framework classifies the recorded request sequence, detects token issuance points (cookies, `Authorization: Bearer` headers, CSRF tokens, refresh endpoints), and lets you inspect or replay individual steps in the UI or via MCP (`manage_auth_recording`, `import_auth_flow_from_captures`, `replay_auth_flow`).

## Part 3: Durable Session Keeper (`session-keeper`)

Short-lived OAuth / JWT access tokens (5 to 15 minutes) routinely expire mid-scan. `session-keeper` solves this with an isolated headless Chromium container that keeps sessions alive without interfering with your own browser:

### How It Works

1. **Isolated IPC:** `api` writes desired session state to the shared `session_keeper_ipc` volume (`/run/session-keeper/desired/<id>.json`). `session-keeper` runs on `keeper-egress-net` with no network access to PostgreSQL or the Docker broker.
2. **Persistent Chromium Profile:** Each active keeper (up to 6 concurrent keepers) gets a persistent `userDataDir` on the volume so rotated refresh cookies survive container restarts.
3. **Network-Layer Harvesting:** On a configurable cadence, `session-keeper` reloads the unmodified target SPA and harvests newly minted Bearer tokens and cookies directly at the network layer (`Authorization` request headers and token-endpoint JSON responses), then writes the refreshed credential back to `/run/session-keeper/harvest/`.
4. **Fail-Closed Scope & Egress Proxy (`egressProxy.mjs`):**
   - Every browser request is checked against the keeper's explicit allowlist (`in-scope hosts UNION classified auth hosts`). All other hosts are aborted.
   - Custom bug bounty attribution headers are attached only to in-scope app hosts, never leaked to third-party identity providers.
   - The local CONNECT egress proxy resolves DNS before dialing and blocks loopback, RFC1918 private IPs, and cloud metadata (`169.254.169.254`) unless `ARS0N_ALLOW_PRIVATE_TARGETS=true` is explicitly set.
5. **Safe Opt-In Auto-Login & Challenge Parking:** If a refresh token expires completely and opt-in credentials are configured, auto-login is capped at 2 attempts per reload cycle and immediately **parks** (requiring human re-capture) if it detects CAPTCHA, MFA, or OTP challenge hints so it never hammers or locks out a test account.

## Troubleshooting Authenticated Scans

- **Extension says `HTTPS required`:** When pointing at a remote VPS, use `https://your-domain.example` (set up via `docker-compose.prod.yml`). Plain HTTP is restricted to `localhost` / `127.0.0.1`.
- **Keeper enters `needs_recapture` state:** Check the keeper status in the UI (`manage_session_keeper`). Usually the upstream IdP rotated or revoked the refresh cookie or presented an MFA/CAPTCHA challenge. Record a fresh login or re-seed cookies from the extension.
- **Testing internal/staging labs:** By default, private IPs are blocked by SSRF/IMDS guards. For authorized internal lab testing, set `ARS0N_ALLOW_PRIVATE_TARGETS=true` on `api` and `session-keeper` in a local override file.
