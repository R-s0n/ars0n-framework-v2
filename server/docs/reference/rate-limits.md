---
title: Rate limits
type: reference
summary: Every tool, its range and its default.
---

## The list

<!-- generated:rate-limits -->
| Tool | Setting key | Default | Min | Max | Step | What it controls |
| --- | --- | --- | --- | --- | --- | --- |
| Amass | `amass_rate_limit` | `10` | `1` | `50` | `1` | DNS queries per second to each resolver. |
| Subfinder | `subfinder_rate_limit` | `0` | `0` | `100` | `1` | Requests per second to each source. 0 leaves this to Subfinder. |
| ShuffleDNS | `shuffledns_rate_limit` | `10000` | `1000` | `20000` | `1000` | DNS names looked up at the same time. |
| httpx | `httpx_rate_limit` | `150` | `1` | `500` | `1` | Requests per second. |
| Katana | `katana_rate_limit` | `150` | `1` | `500` | `1` | Requests per second. On a company target it is 10 until you move this slider. |
| Nuclei | `nuclei_rate_limit` | `150` | `1` | `500` | `1` | Requests per second. |
| Nuclei screenshot | `nuclei_screenshot_rate_limit` | `5` | `1` | `20` | `1` | Pages open at the same time. |
| FFUF | `ffuf_rate_limit` | `0` | `0` | `500` | `1` | Requests per second. 0 means no limit. |
<!-- /generated -->

## Notes

These values count for every new scan. A rate you type in the tool's own **Configure** window wins, then the **Rate limit** of the target under **Engagement rules**, then the slider. Amass, Subfinder and ShuffleDNS do not use the rate of the target, because they ask name servers and other services. GAU, CTL, CeWL, GoSpider, Subdomainizer and the passive sources have no option for a rate.

## Related pages

- [Slow down or speed up](../guides/slow-down-or-speed-up.md)
- [Find your error message](../fix/find-your-error-message.md)
