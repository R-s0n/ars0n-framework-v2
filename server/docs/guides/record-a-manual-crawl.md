---
title: Record a manual crawl
type: how-to
summary: Use the app yourself while the requests are saved.
---

## Before you start

- Install and pair the browser extension. See [Install and pair the browser extension](./install-and-pair-the-browser-extension.md).
- Select an active **URL** scope target (for example `https://app.northwind.example`) and review its [Scope rules](./set-scope-rules.md). Deny what must not be touched, such as `!/logout`.

## Steps

1. Open the **Starting point** step of your URL target in Ars0n Framework and click the Ars0n extension icon. Under **Testing** the popup shows this target. If it is another one, click **Switch target**. You can also start on a tab of the target: the popup finds it by its name or its IP address.
2. Optional: if you want full response bodies captured (HTML, JSON API payloads, JavaScript responses), toggle **Deep Capture** on in the popup. Chrome shows a banner while it runs. Leave it off if you only want request/response metadata and headers.
3. Click **Start recording**, then **Open target** on the **Manual crawling** card, or the arrow next to the target's name at the top. The target opens in a new tab and is recorded from the first request on, with every redirect in scope. A small recording indicator appears inside an isolated Shadow DOM badge so it does not interfere with the target page's CSS or DOM.
4. Browse the target application like a real user:
   - Open navigation menus, dashboards, settings pages, search forms, and modals.
   - Submit forms, trigger client-side API calls, edit records, and visit error states.
5. Watch the captured request counter in the popup. Requests flush in batches to your Ars0n Framework instance automatically.
6. When you finish exploring, click **Stop recording** in the popup. When it is stopped, the extension closes its capture hooks and holds zero idle keepalive ports.
7. In Ars0n Framework, click **Results** on the **Manual crawling** card, choose **Hosts**, and allow the hosts under **Found, not in scope yet** that your program covers.

### What a recording puts in scope

- The whole domain of the target is recorded, but tools request only the hosts in scope.
- **A page that you open** puts its host in scope, when the host belongs to the domain of the target. So open only pages that your program covers.
- **A host that your target sends you to for signing in** is recorded, but never scanned. The popup asks **What about** this host: keep **Only record the sign-in**, or choose **Test it too** if your program covers it.
- **A host that only the scripts of a page call** waits until you allow it. That is often the API, so look at **Hosts** before you start the tools.
- **Hosts of other sites**, such as a payment page or a font service, are not recorded. They are listed, and you can allow one if your program names it. Record again after that to get its requests.

[What a URL target covers](./set-scope-rules.md#what-a-url-target-covers) shows this with an example.

## Check that it worked

1. Open your URL target in Ars0n Framework and go to the **Starting point** step (**Manual crawling** card) or **HTTP request flows**.
2. Confirm the endpoints, methods, query parameters, JSON bodies, and headers you triggered appear in the captured requests table.
3. If you enabled **Deep Capture**, open a captured request and verify its response body is stored.

## If something goes wrong

- **Zero requests captured:** Check that the page you are browsing belongs to the domain of the target you selected in the popup, and that no scope rule shuts it out. Requests to other sites are dropped before anything leaves Chrome.
- **The API is recorded, but no tool scans it:** Its host waits for you. Open **Hosts** in the results and click **Allow**.
- **Missing response bodies:** Standard capture uses `webRequest` metadata only. Enable **Deep Capture** in the popup to capture full response bodies.
- **Requests fail to flush:** Confirm your framework instance is reachable and your `ars0n_ext_...` token has not been revoked under **Account security**.

## Related pages

- [Starting point](../workflows/url/starting-point.md)
- [HTTP request flows](../workflows/url/request-flows.md)
- [Record a login](./record-a-login.md)
- [What the extension can see](../security/what-the-extension-can-see.md)
