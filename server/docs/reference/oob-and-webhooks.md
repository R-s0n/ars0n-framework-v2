---
title: OOB and webhooks
type: reference
summary: Collectors for blind bugs.
---

## The list

<!-- generated:oob-webhooks -->
| Endpoint | Method | Access | Purpose |
| --- | --- | --- | --- |
| `/api/oob-webhook` | `GET` | Signed-in user (api:read) | Manage global OOB webhook receiver and callback polling. |
| `/api/oob-webhook` | `POST` | Admin only | Manage global OOB webhook receiver and callback polling. |
| `/api/oob-webhook/rs0n/create` | `POST` | Admin only | Manage global OOB webhook receiver and callback polling. |
| `/api/oob-webhook/rs0n/sync` | `POST` | Admin only | Manage global OOB webhook receiver and callback polling. |
| `/api/oob-webhook/test` | `POST` | Admin only | Manage global OOB webhook receiver and callback polling. |
<!-- /generated -->

## Notes

The global OOB webhook setting in **Settings, OOB and webhooks** is inherited by blind SSRF and out-of-band scanners (such as REcollapse and Nuclei DAST) across targets.

## Related pages

- [Catch out-of-band callbacks](../guides/catch-out-of-band-callbacks.md)
- [Server-side request forgery](../workflows/url/redirect-ssrf.md)
