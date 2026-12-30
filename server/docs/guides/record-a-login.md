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

1. Click the Ars0n extension icon in Chrome and open **Record Auth Flow**.
2. Enter a clear label for the flow (for example `Northwind Standard User` or `Northwind Admin`).
3. Click **Record this flow**.
4. Sign in to the target application normally in your browser, completing any redirects, SSO hops, CSRF token fetches, and post-login landing requests until the app finishes loading your authenticated session.
5. Click **Stop and save the flow** in the extension popup.
6. Return to Ars0n Framework, open the **Authentication** step on your URL target and choose **Record auth flows**.
7. Select the new flow in the list. It shows every recorded step in order, with the answer each one got.
8. Click **Replay**. The steps are sent to the target again, in order. Each step then shows its new answer, how long it took, what it gave out and what it kept for later steps. Above the steps you see which session the login produced, or the step where it stopped.
9. Click **Save as session** next to the session cookie or token. The framework stores it, links it to this flow and checks it against the target.

> [!WARNING]
> **Recorded logins and session tokens are not encrypted.** The password you typed, cookies and Bearer tokens are in the database in plain text, because the framework sends them again. Use a test account. A `.rs0n` export replaces them with marks unless you choose otherwise. See [How secrets are stored](../security/how-secrets-are-stored.md).

## Check that it worked

- The flow is in the list in **Record auth flows**, with its steps in order.
- After **Replay** you see **This login produced**, followed by the name of the session cookie or token.
- After **Save as session** the target accepts the session, and it is in the list in **Manage sessions**.

## If something goes wrong

- **Login replay fails with `401` or `403`:** The login probably needs a fresh value from an earlier step, such as a CSRF token or nonce. Replay shows for each step which values it kept and filled in. The app has no editor for these rules. A connected assistant can add one with `update_auth_flow_step`.
- **The login asks for a one-time code:** An old code does not work twice, and Replay cannot ask you for a new one. Open the flow in **Manual auth flows** and mark the step that sends the code. Then use **Refresh sessions**, which stops at that step and asks you. If the step needs no new code, choose **It needs no new code**.
- **Target uses a short-lived SPA token or rotates refresh cookies:** Attach the recorded flow to the durable session keeper so headless Chromium renews the token in the background. See [Keep a session alive](./keep-a-session-alive.md).
- **Replay or refresh says that a host is not in scope:** A login on the domain of the target works without an extra step. A login page on another domain, such as a single sign-on service, needs your permission: click **Results** on **Manual crawling**, open **Hosts** and choose **Sign-in only** for it. If the host is not in the list, add the rule `@=login.example.net` under **Scope rules**. The framework may then sign in there, and no tool scans it.
- **Requests of the login are missing:** See [Sessions and the extension](../fix/sessions-and-the-extension.md).

## Related pages

- [Authentication](../workflows/url/authentication.md)
- [Keep a session alive](./keep-a-session-alive.md)
- [Test with more than one account](./test-with-more-than-one-account.md)
- [Sessions and the extension](../fix/sessions-and-the-extension.md)
