---
title: Custom HTTP
type: reference
summary: User agent and headers sent with every scan.
---

## The list

<!-- generated:custom-http -->
| Setting | Key | Default | What it does |
| --- | --- | --- | --- |
| Custom User-Agent | `custom_user_agent` | `Empty (tool default)` | Overrides the HTTP User-Agent header sent by HTTP-capable scanners (httpx, GoSpider, Nuclei, CeWL). |
| Custom HTTP header | `custom_header` | `Empty` | Adds a program-mandated identification header (for example `X-Bug-Bounty: handle`) to outbound HTTP scans. |
<!-- /generated -->

## Notes

Leave both blank to use each scanner default. Many bug bounty programs require a custom User-Agent or research header for attribution.

## Related pages

- [Send your own headers](../guides/send-your-own-headers.md)
- [Test only what you may](../start/test-only-what-you-may.md)
