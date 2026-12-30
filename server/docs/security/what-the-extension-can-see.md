---
title: What the extension can see
type: reference
summary: Every browser permission and why it is there.
---

## The list

The Ars0n Framework Manual Crawling Extension (`extension/`, Manifest V3) requests only the permissions needed to record your target and its login sequences while you explicitly run a crawl or auth recording. A manual crawl records the domain of the target and the hosts you allowed. Of other hosts it only counts the requests. A login recording keeps every request in order, also those to other sites, because a login often goes through one.

| Permission | Required or optional | What it can see and why it is needed |
| --- | --- | --- |
| `tabs` | Required | Reads active tab URLs so the extension can check them against your active target's scope rules and show or hide the recording badge only on tabs it records. |
| `storage` | Required | Saves your framework URL, scoped extension token (`ars0n_ext_...`), cached scope rules, and capture toggles across Manifest V3 service-worker restarts. |
| `alarms` | Required | Triggers periodic batch flushes and heartbeat checks during an active crawl without keeping a background process running while idle. |
| `webRequest` | Required | Observes HTTP request and response metadata (URLs, methods, status codes, headers) for the domain of the target and the hosts you allowed while a Manual Crawl is active, and of every request while an Auth Recording is active. |
| `debugger` | Required | Used only by **Deep Capture**, which is off until you switch it on in the popup. It then attaches Chrome DevTools Protocol (`Network.getResponseBody`) to tabs on hosts it records, to capture full HTML, JSON, and script response bodies. When such a tab goes to another site, for example to sign in, it stays attached so that the page it comes back to is complete. Nothing of the other site is kept, and on a host that you excluded it is detached. Chrome shows a banner while it is attached. |
| `<all_urls>` (`host_permissions`) | Required | Bug bounty and pentest targets can live on any domain you authorize in Ars0n Framework. Traffic is filtered client-side by your active target's scope rules before anything is sent. |

## Notes

- **Where data goes:** Captured requests and auth sequences are sent **only** to the Ars0n Framework v2 URL you explicitly paired (`http://localhost` or your own `https://` server). Zero telemetry, analytics, or captured data is ever sent to Ars0n Security or any third party.
- **Scoped authentication:** When you are signed in, the framework page asks for a one-time code for the extension. Pairing issues a dedicated, revocable Bearer token (`ars0n_ext_...`) limited to `targets:read`, `scope_rules:read`, `crawl:write`, and `auth_recording:write`. The extension never sees your Ars0n password or browser login cookie.
- **HTTPS enforcement:** Plain `http://` is permitted only for `localhost` and `127.0.0.1`. Any remote host requires `https://`.
- **Zero idle keepalive ports:** When you are not actively running a Manual Crawl or Auth Recording, content scripts hold zero open background ports.
- **Shadow DOM badge:** The on-page recording indicator renders inside an isolated Shadow DOM container so it cannot clash with target CSS or leak into target DOM queries.
- **Message isolation:** Page-to-extension IPC uses a private `MessageChannel` and verifies `!sender.tab` on privileged internal commands.

## Related pages

- [Install and pair the browser extension](../guides/install-and-pair-the-browser-extension.md)
- [Record a manual crawl](../guides/record-a-manual-crawl.md)
- [Record a login](../guides/record-a-login.md)
- [What leaves your computer](./what-leaves-your-computer.md)
