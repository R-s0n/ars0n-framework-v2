---
title: Record a manual crawl
type: how-to
summary: Use the app yourself while the requests are saved.
---

## Before you start

- Install and pair the browser extension. See [Install and pair the browser extension](./install-and-pair-the-browser-extension.md).
- Select an active **URL** scope target (for example `https://app.northwind.example`) and review its [Scope rules](./set-scope-rules.md) so only in-scope hosts are recorded.

## Steps

1. Click the Ars0n extension icon in Chrome and confirm the right URL target is selected.
2. Optional: if you want full response bodies captured (HTML, JSON API payloads, JavaScript responses), toggle **Deep Capture** on in the popup. Chrome will prompt once to grant the optional `debugger` permission. Leave it off if you only want request/response metadata and headers.
3. Click **Start Capture**. A small recording indicator appears inside an isolated Shadow DOM badge so it does not interfere with the target page's CSS or DOM.
4. Browse the target application like a real user:
   - Open navigation menus, dashboards, settings pages, search forms, and modals.
   - Submit forms, trigger client-side API calls, edit records, and visit error states.
5. Watch the captured request counter in the popup. Requests flush in batches to your Ars0n Framework instance automatically.
6. When you finish exploring, click **Stop Capture** in the popup. When capturing is stopped, the extension closes its capture hooks and holds zero idle keepalive ports.

## Check that it worked

1. Open your URL target in Ars0n Framework and go to the **Starting point** step (**Manual crawling** card) or **HTTP request flows**.
2. Confirm the endpoints, methods, query parameters, JSON bodies, and headers you triggered appear in the captured requests table.
3. If you enabled **Deep Capture**, open a captured request and verify its response body is stored.

## If something goes wrong

- **Zero requests captured:** Check that the domain you are browsing matches the target's in-scope rules in the popup. Out-of-scope domains and third-party CDNs are dropped client-side before anything leaves Chrome.
- **Missing response bodies:** Standard capture uses `webRequest` metadata only. Enable **Deep Capture** in the popup and approve Chrome's `debugger` prompt to capture full response bodies.
- **Requests fail to flush:** Confirm your framework instance is reachable and your `ars0n_ext_...` token has not been revoked under **Account security**.

## Related pages

- [Starting point](../workflows/url/starting-point.md)
- [HTTP request flows](../workflows/url/request-flows.md)
- [Record a login](./record-a-login.md)
- [What the extension can see](../security/what-the-extension-can-see.md)
