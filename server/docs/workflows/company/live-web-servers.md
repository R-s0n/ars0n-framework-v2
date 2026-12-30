---
title: Live web servers (on-prem)
type: step
summary: Scan the ranges for live IPs and web servers.
---

## What this step is for

Scan the consolidated network ranges for live IPs and find the web servers on them. Live web servers come from the newest finished port scan plus any later stopped or errored scans, while servers no longer answering move into history (see [New and gone](../new-and-gone.md)).

## What it needs

Consolidated network ranges from [ASN and network ranges](./network-ranges.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Live web servers (on-prem)**.
2. Start the tools (**IP/Port scan**, **Metadata reconnaissance**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- [IP/Port scan](../../tools/ip-and-port-scan.md): Live hosts and open web ports in the network ranges.
- [Metadata reconnaissance](../../tools/screenshots.md): Screenshots, TLS, technology and crawl data for live web servers.

## What comes next

- [URL workflow](./url-workflow.md): Work each on-prem live web server in its own URL workflow.
- [Full attack surface](./attack-surface.md): `northwind.example`'s consolidated attack surface: explore it, manage it and map it.

## Questions

### Where are we in the bug bounty methodology and what's our objective?

We're in the Network Infrastructure Discovery phase, specifically focused on converting discovered network ranges into live, accessible web servers that could be bug bounty targets.

Our goal is to find active web services running on IP addresses within the organization's network ranges. We're looking for web servers, APIs, admin panels, and other HTTP/HTTPS services that weren't discovered through domain-based reconnaissance.

This phase bridges the gap between having network ranges (IP blocks) and having specific targets (URLs) that can be tested for vulnerabilities. We're essentially scanning the organization's on-premises infrastructure for live web services.

[Go deeper](../../lessons/liveWebServersMethodology.md)

### How does the IP/Port scanning workflow discover live web servers from network ranges?

The process starts by taking consolidated network ranges (CIDR blocks) and systematically probing each IP address within those ranges to identify live hosts using TCP connect probes on common ports like 80, 443, 22, and others.

Once live IP addresses are identified, the system performs targeted port scanning on web-specific ports (80, 443, 8080, 8443, 3000, etc.) to discover which hosts are running web services.

For each discovered web service, the system makes HTTP/HTTPS requests to gather metadata including status codes, page titles, server headers, technologies, and response characteristics to build a comprehensive inventory of live web servers.

[Go deeper](../../lessons/ipPortScanningProcess.md)

### What tools and techniques are used in this discovery process?

The workflow uses custom IP/Port scanning tools that perform TCP connect scans across network ranges, testing both host discovery ports and web service ports to identify active services.

After discovering live web servers, the Gather Metadata function uses tools like Katana for web crawling and content analysis to extract additional information about the discovered services, including page content, links, and potential entry points.

The entire process is designed to be efficient and respectful, using rate limiting, timeouts, and concurrent connection limits to avoid overwhelming target infrastructure while still providing comprehensive coverage.

[Go deeper](../../lessons/liveWebServerTools.md)
