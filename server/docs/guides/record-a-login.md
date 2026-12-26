---
title: Record a login
type: how-to
summary: Turn a real sign-in into steps that can be replayed.
---

## Before you start

- Install and pair the browser extension. See [Install and pair the browser extension](./install-and-pair-the-browser-extension.md).
- Select an active **URL** scope target (for example `https://app.northwind.example`).
- Have a dedicated test account that you own on the target application. Start in a clean tab or signed-out state so the full login handshake is captured from the first request.

## Steps

1. Click the Ars0n extension icon in Chrome and switch to **Auth Recording**.
2. Enter a clear label for the flow (for example `Northwind Standard User` or `Northwind Admin`).
3. Click **Start Recording**.
4. Sign in to the target application normally in your browser, completing any redirects, SSO hops, CSRF token fetches, and post-login landing requests until the app finishes loading your authenticated session.
5. Click **Stop Recording** in the extension popup.
6. Return to Ars0n Framework and open the **Authentication** step on your URL target.
7. Review the newly recorded auth flow. The framework classifies the request sequence automatically and identifies:
   - Login and token issuance endpoints
   - Session cookies, `Authorization: Bearer` headers, and CSRF tokens
   - Refresh endpoints (such as OAuth `/oauth/token` or silent refresh calls)
8. Open the flow details and click **Replay** (or test an individual step) to verify that the recorded steps mint a fresh working session on demand.

> [!NOTE]
> **Credentials and session tokens are encrypted at rest.** Captured passwords, cookies, and Bearer tokens are stored in PostgreSQL encrypted with AES-256-GCM under your Master KEK, and are redacted by default when you export a `.rs0n` file.

## Check that it worked

- The auth flow appears under the **Authentication** step with its steps in order and extracted tokens highlighted.
- Replaying the flow returns HTTP `200` (or the expected redirect) and populates a live session token in the target's session store.

## If something goes wrong

- **Login replay fails with `401` or `403`:** Check whether a CSRF token, nonce, or PKCE verifier from an earlier step needs to be extracted and passed into the login `POST` step. You can inspect and edit step extractions in the **Authentication** step.
- **Target uses a short-lived SPA token or rotates refresh cookies:** Attach the recorded flow to the durable session keeper so headless Chromium renews the token in the background. See [Keep a session alive](./keep-a-session-alive.md).
- **SSO / IdP requests were missing:** Make sure the identity provider host is allowed during auth recording, or check [Sessions and the extension](../fix/sessions-and-the-extension.md).

## Related pages

- [Authentication](../workflows/url/authentication.md)
- [Keep a session alive](./keep-a-session-alive.md)
- [Test with more than one account](./test-with-more-than-one-account.md)
- [Sessions and the extension](../fix/sessions-and-the-extension.md)
