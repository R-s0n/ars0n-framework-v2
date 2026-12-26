---
title: Subdomain scraping
type: step
summary: Collect subdomains from public sources without touching the target.
---

## What this step is for

Collect subdomains from public datasets, archives and certificate logs, without sending traffic to the target. Everything found here feeds [Consolidate and probe, round 1](./consolidate-round-1.md).

## What it needs

A Wildcard scope target (for example `*.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Subdomain scraping**.
2. Start the tools (**Passive OSINT**, **Assetfinder**, **GAU**, **CTL**, and the remaining cards) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Passive OSINT](../../tools/passive-osint.md): Subdomains from search engines and public datasets.
- [Assetfinder](../../tools/assetfinder.md): Subdomains from certificate and passive DNS sources.
- [GAU](../../tools/gau.md): URLs and subdomains from four public web archives.
- [CTL](../../tools/ctl.md): Domains and subdomains from certificate transparency logs (crt.sh).
- [Subfinder](../../tools/subfinder.md): Passive subdomain enumeration from 40+ sources.

## What comes next

- [Consolidate and probe, round 1](./consolidate-round-1.md): Merge every subdomain found so far and probe them for live web servers.

## Questions

### What stage of the methodology are we at and what complementary discovery do subdomain scraping tools provide?

We're in the Passive Subdomain Discovery phase, which complements Amass enumeration by leveraging additional data sources and discovery techniques that might reveal subdomains missed by traditional DNS enumeration methods.

Subdomain scraping tools use diverse discovery vectors including web crawling, JavaScript analysis, search engine queries, public dataset mining, and certificate transparency analysis to find subdomains through non-DNS methods.

This phase ensures comprehensive subdomain coverage by accessing different data sources and using varied discovery techniques, often revealing subdomains that are referenced in web content, documentation, or public databases but not directly discoverable through DNS queries.

[Go deeper](../../lessons/subdomainScrapingMethodology.md)

### How do the different subdomain scraping tools provide unique discovery capabilities?

Gau (GetAllUrls) discovers URLs and endpoints from web archives, providing historical subdomain information and revealing URL patterns that might indicate additional subdomains or services not currently active but historically significant.

Passive OSINT aggregates multiple free, key-less public sources (RapidDNS, URLScan.io, HackerTarget) to discover subdomains that other observers have already recorded, without scraping search engines or sending any traffic to the target.

Assetfinder specializes in fast DNS-based subdomain enumeration using multiple resolvers and data sources, providing rapid discovery of DNS-resolvable subdomains with minimal infrastructure impact.

Certificate Transparency Log (CTL) searches reveal subdomains that have been issued SSL certificates, including internal or non-public subdomains that organizations secure with certificates but don't publicly advertise.

[Go deeper](../../lessons/subdomainScrapingTools.md)

### How do I systematically utilize subdomain scraping tools and prepare for consolidation?

Start with parallel execution of multiple tools to maximize discovery coverage: run Gau for historical URL discovery, Passive OSINT for multi-source passive aggregation, Assetfinder for DNS enumeration, and CTL for certificate analysis simultaneously.

After completing tool execution, analyze results in their respective modals to understand what each tool discovered and identify patterns or unique findings that might warrant additional investigation or reveal organizational infrastructure characteristics.

Document discovery sources and context for each subdomain to help with validation and prioritization decisions during subsequent consolidation and live web server discovery phases.

This systematic discovery workflow prepares comprehensive subdomain lists from multiple passive sources that will be consolidated and validated for live web services in the next phase of the methodology.

[Go deeper](../../lessons/subdomainScrapingWorkflow.md)
