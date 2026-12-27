---
title: Set scope rules
type: how-to
summary: Keep every tool away from what is out of scope.
---

## Before you start

- Select an active **URL** scope target (for example `https://app.northwind.example`).
- Have your program's exact in-scope hosts, out-of-scope subdomains, and forbidden paths (such as logout, account deletion, or billing endpoints) in front of you.
- You need edit permission on the target (`owner`, `editor`, or `admin`).

## Steps

1. Open the **Starting point** step on your URL target and click **Results** on the **Manual crawling** card.
2. Open the **Scope rules** tab in that window.
3. Add **Include** rules for every host or path prefix you are authorized to capture (for example `app.northwind.example` and `api.northwind.example`).
4. Add **Exclude** rules for:
   - Out-of-scope subdomains or third-party integrations
   - Logout endpoints (such as `/logout` or `/auth/signout`) so crawlers do not kill your active test session
   - Destructive state-changing paths (such as `/account/delete`)
5. Use the **Preview** box (`/api/scope-rules/preview`) to paste sample URLs (both in-scope and out-of-scope) and confirm each URL matches or is excluded before saving.
6. Save your rules.

### Where scope rules are enforced

- **Chrome Manual Crawling Extension:** Fetches your target's scope rules and filters requests client-side before sending anything to Ars0n Framework.
- **Durable Session Keeper (`session-keeper`):** Its local CONNECT egress proxy allows only `in-scope hosts` plus `classified auth hosts` and aborts every other host. Custom bug bounty attribution headers are attached only to in-scope app hosts, never to third-party identity providers.
- **Crawlers and endpoint tools:** Honor the target's scope boundaries so out-of-scope links found in HTML or JavaScript do not pollute your endpoint inventory.

## Check that it worked

- Test an out-of-scope URL (for example `https://cdn.thirdparty.example/app.js`) and an excluded path (for example `https://app.northwind.example/logout`) in the **Preview** box and confirm both show as excluded.
- Open the Chrome extension popup and confirm the updated scope rules appear for the active target.

## If something goes wrong

- **Extension still captures zero requests:** Verify that the exact hostname in Chrome's address bar matches at least one Include rule and is not matched by a broader Exclude rule.
- **Login redirects blocked in Session Keeper:** Record the login with **Record Auth Flow** in the extension so the identity provider host is classified as an allowed auth host.

## Related pages

- [Test only what you may](../start/test-only-what-you-may.md)
- [Record a manual crawl](./record-a-manual-crawl.md)
- [Keep a session alive](./keep-a-session-alive.md)
- [Import a scope from HackerOne or a CSV file](./import-a-scope-from-hackerone-or-a-csv-file.md)
