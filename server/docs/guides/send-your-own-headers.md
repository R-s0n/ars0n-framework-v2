---
title: Send your own headers
type: how-to
summary: User agent, program headers and proxies.
---

## Before you start

- Check whether your bug bounty program or penetration test requires a custom header (for example `X-Bug-Bounty: northwind-researcher`) or a specific `User-Agent` string so the defender team can identify authorized traffic.
- Settings apply to all targets. A single URL target, tool or request can have its own values.

## Steps

### 1. Set global custom User-Agent and headers

1. Click **Settings** in the top bar and open the **Custom HTTP** tab.
2. Enter your **Custom User-Agent** (if required by the program) and **Custom Header** (name and value, such as `X-Bug-Bounty: your-handle`).
3. Click **Save**.

Every tool that sends requests to a target now sends both. A few tools cannot, and [Custom HTTP](../reference/custom-http.md) lists them. Tools that ask an outside service, such as Subfinder, never get them. Inside `session-keeper`, custom attribution headers are attached **only** to in-scope target hosts and are never leaked to third-party identity providers during login redirects.

### 2. Set them for one target

1. Open the URL target and go to **HTTP request flows**.
2. Click **Configure** and open **Engagement rules**.
3. Enter the header, the User-Agent and the **Rate limit** the program allows, and save.

These values win over **Settings** for this target. The rate limit is the upper limit for each tool.

### 3. Send custom headers on a single tool or request

- **FFUF:** Open **FFUF Settings** on a URL target to set target-wide headers (such as an `Authorization` header or custom API key header) that apply across all FFUF runs for that target.
- **Request Repeater:** Open **HTTP request flows > Replay** to edit any header line directly in raw HTTP before re-sending. See [Replay and change a request](./replay-and-change-a-request.md).
- **Burp Suite proxy:** To inspect or route URLs through a local Burp Suite proxy, configure your proxy host and port under **Settings > Integrations** (and use the **Tools** page). Note that local Burp bridging is disabled in public VPS mode (`ARS0N_ENABLE_LOCAL_BURP=false`). See [Send URLs or an API file to Burp](./send-urls-or-an-api-file-to-burp.md).

## Check that it worked

1. Reopen **Settings > Custom HTTP** and verify your saved User-Agent and header values persist.
2. Run a quick **httpx** or **Routing and WAF probe** check (or replay a request against a test receiver) and inspect the outgoing request details to verify the header is present.

## If something goes wrong

- **Header rejected on save:** Write a name, a colon and a value on one line, such as `X-Bug-Bounty: your-handle`. The name can have letters, digits and hyphens, but no spaces.
- **Third-party SSO login rejects your custom header:** Only hosts in scope get the header. Choose **Sign-in only** for the login host instead of allowing it: click **Results** on **Manual crawling** and open **Hosts**. See [Set scope rules](./set-scope-rules.md).

## Related pages

- [Custom HTTP](../reference/custom-http.md)
- [Set scope rules](./set-scope-rules.md)
- [Send URLs or an API file to Burp](./send-urls-or-an-api-file-to-burp.md)
- [Slow down or speed up](./slow-down-or-speed-up.md)
