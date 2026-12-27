---
title: Custom HTTP
type: reference
summary: User agent and headers sent with every scan.
---

## The list

<!-- generated:custom-http -->
| Setting | Key | Default | What it does |
| --- | --- | --- | --- |
| Custom User-Agent | `custom_user_agent` | `Empty (tool default)` | The User-Agent of every request to your targets. |
| Custom HTTP header | `custom_header` | `Empty` | A header added to every request to your targets, for example `X-Bug-Bounty: your-handle`. |
<!-- /generated -->

## Notes

Many bug bounty programs ask for a header or User-Agent that names you. Leave both empty to let each tool send its own default.

Every request to a target carries them: the crawlers, the scanners, the attack tools, the endpoint checks, the flow replays, the repeater and the token checks.

- **One target:** A URL target can have its own values under **HTTP request flows > Configure > Engagement rules**. They win over this page. A target without values of its own takes those of the target it belongs to.
- **One tool:** A header or User-Agent in the tool's own settings wins for that tool.
- **Recorded requests:** The replay, the repeater and the fuzzer keep the header and User-Agent a request already has. They add only what is missing.
- **Tools with a browser:** Nuclei with a browser, Katana in hybrid mode, domdig and pphack send the header to every server a page loads something from, also when it is not your target.

## Tools that cannot send them

The notes of a run say so when a value was not sent.

| Tool | What is not sent |
| --- | --- |
| CacheBoom, http2smugl, LFIHunt, SubDomainizer | The header and the User-Agent. |
| Mantra, snallygaster | The header. snallygaster also sends two requests without the User-Agent. |
| CeWL | A header with a colon in its value, such as a web address. |
| Commix, Ghauri, sqlmap, SSTImap | A value with `*` in it. |
| TInjA, xssFuzz | A value with a comma in it. |
| Commix | The header, on its first request. |
| nomore403 | The header, on a few malformed requests. |
| smugglex | The header and the User-Agent, on a few first requests. |

Tools that ask an outside service instead of your target never get your header or User-Agent. These include Subfinder, Assetfinder, Sublist3r, GAU, waybackurls, crt.sh, Metabigor, Shodan, Censys, SecurityTrails, cloud_enum and the GitHub tools. Amass, dnsx and ShuffleDNS work with DNS and outside sources. Pages you open yourself in your browser do not carry them either.

## The rate limit of a target

**Rate limit** under **Engagement rules** is the speed of each tool on that target once you set it. It replaces the value from **Settings > Rate limits**. A rate you type in a tool's own settings wins over both, also when it is higher, so leave that field empty when a program has a limit. The limit counts for each tool, so two tools that run at the same time can each use it. The requests Ars0n Framework sends itself share one limit.

- **No option for a rate:** CacheBoom, clairvoyance, CeWL, domdig, Forbidden, git-dumper, GitTools, GoSpider, graphql-cop, graphw00f, http2smugl, LFIHunt, LinkFinder, Mantra, snallygaster, SQLiDetector, SSRFmap, SubDomainizer, TruffleHog and xssFuzz can go faster than your limit. Leave them out when a program has a strict limit.
- **Pages opened in a browser:** Screenshots, and Nuclei templates that use a browser, open several pages at once and load everything on them. To slow screenshots down, lower **Nuclei screenshot** in **Settings > Rate limits**.
- **Not under one request per second:** Dalfox and pphack send one per second when your limit is lower.
- **Routing and WAF probe:** With a rate limit it skips its burst and concurrency tests. With a User-Agent it skips the test that compares different clients.

## Related pages

- [Send your own headers](../guides/send-your-own-headers.md)
- [Test only what you may](../start/test-only-what-you-may.md)
