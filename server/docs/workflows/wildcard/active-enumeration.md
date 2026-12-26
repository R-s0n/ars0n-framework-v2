---
title: Active enumeration
type: step
summary: Subdomains and DNS records with active enumeration.
---

## What this step is for

Map the wildcard's subdomains, DNS records and cloud domains with active enumeration.

## What it needs

A Wildcard scope target (for example `*.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Active enumeration**.
2. Start the tools (**Amass Enum**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Amass Enum](../../tools/amass-enum.md): Subdomains, DNS records and cloud domains from DNS enumeration.

## What comes next

- [Consolidate and probe, round 1](./consolidate-round-1.md): Merge every subdomain found so far and probe them for live web servers.

## Questions

### What stage of the methodology are we at and what are we trying to accomplish?

We're in the Subdomain Enumeration phase of the Bug Bounty Hunting methodology, specifically focused on discovering all subdomains associated with a single target domain to map the complete attack surface for that domain.

Our goal is to find a comprehensive list of subdomains for the target root domain that point to live web servers, APIs, applications, and services. Each discovered subdomain represents a potential target for vulnerability assessment and bug bounty testing.

This phase transforms a single root domain into a detailed map of all discoverable digital assets associated with that domain, providing the foundation for systematic security testing and vulnerability discovery across the target's subdomain infrastructure.

[Go deeper](../../lessons/amassEnumMethodology.md)

### What is Amass and how does it systematically discover subdomains?

Amass is a comprehensive subdomain enumeration framework that combines passive reconnaissance, active DNS queries, and data source integration to systematically discover subdomains associated with target domains through multiple discovery vectors and techniques.

The tool employs both passive techniques (querying external databases, certificate transparency logs, search engines) and active techniques (DNS brute-forcing, zone transfers, DNS record analysis) to ensure comprehensive subdomain discovery coverage.

Amass integrates dozens of data sources including certificate transparency logs, DNS databases, search engines, threat intelligence feeds, and public datasets to maximize subdomain discovery while maintaining stealth and avoiding detection by target infrastructure.

The framework provides intelligent result correlation, confidence scoring, and infrastructure mapping that helps distinguish between legitimate organizational subdomains and false positives, enabling effective analysis of large result sets.

[Go deeper](../../lessons/amassEnumCapabilities.md)

### How do I analyze and utilize Amass enumeration results effectively?

Scan History provides chronological tracking of enumeration activities, enabling comparison of results across different time periods and helping identify new subdomains or changes in the target's infrastructure over time.

Raw Results contain the complete enumeration output with detailed metadata including IP addresses, DNS record types, data sources, and confidence scores that provide comprehensive intelligence for subsequent analysis and testing activities.

DNS Records offer detailed technical information about discovered subdomains including A records, CNAME records, MX records, and other DNS configurations that reveal infrastructure patterns, hosting relationships, and potential security boundaries.

Infrastructure View provides organizational analysis of discovered assets including technology identification, hosting provider analysis, and network relationship mapping that helps understand the target's architecture and identify high-value testing targets.

[Go deeper](../../lessons/amassEnumAnalysis.md)
