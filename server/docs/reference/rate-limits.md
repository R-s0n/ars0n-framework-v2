---
title: Rate limits
type: reference
summary: Every tool, its range and its default.
---

## The list

<!-- generated:rate-limits -->
| Tool | Setting key | Default | Min | Max | Step | What it controls |
| --- | --- | --- | --- | --- | --- | --- |
| Amass | `amass_rate_limit` | `10` | `1` | `50` | `1` | Requests per second for DNS queries. |
| httpx | `httpx_rate_limit` | `150` | `50` | `500` | `10` | Concurrent HTTP probing requests. |
| Subfinder | `subfinder_rate_limit` | `20` | `1` | `100` | `1` | API request rate for passive sources. |
| GAU | `gau_rate_limit` | `10` | `1` | `50` | `1` | Requests to web archive sources. |
| Passive OSINT | `sublist3r_rate_limit` | `10` | `1` | `50` | `1` | Request rate for public passive sources. |
| CTL | `ctl_rate_limit` | `10` | `1` | `50` | `1` | CT log queries (above 10 may trigger temporary IP blocks). |
| ShuffleDNS | `shuffledns_rate_limit` | `10000` | `1000` | `20000` | `1000` | Concurrent massdns resolves. |
| CeWL | `cewl_rate_limit` | `10` | `1` | `50` | `1` | Requests when crawling pages for wordlists. |
| GoSpider | `gospider_rate_limit` | `5` | `1` | `20` | `1` | Concurrent crawling threads. |
| Subdomainizer | `subdomainizer_rate_limit` | `5` | `1` | `20` | `1` | JavaScript analysis request rate. |
| Nuclei screenshot | `nuclei_screenshot_rate_limit` | `20` | `1` | `100` | `1` | Concurrent screenshot captures. |
<!-- /generated -->

## Notes

Changes in **Settings, Rate limits** apply globally to future scans for these tools unless overridden per target in a tool **Configure** modal. Setting CTL above 10 can trigger temporary crt.sh blocks.

## Related pages

- [Slow down or speed up](../guides/slow-down-or-speed-up.md)
- [Find your error message](../fix/find-your-error-message.md)
