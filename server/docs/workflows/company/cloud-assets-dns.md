---
title: Cloud assets (DNS)
type: step
summary: Find cloud-hosted assets through DNS.
---

## What this step is for

Enumerate DNS for the root domains to find cloud-hosted assets.

## What it needs

Consolidated company root domains from [Consolidate root domains](./consolidate-root-domains.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Cloud assets (DNS)**.
2. Start the tools (**Amass Enum**, **dnsx**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Amass Enum](../../tools/amass-enum.md): Subdomains, DNS records and cloud domains from DNS enumeration.
- [dnsx](../../tools/dnsx.md): DNS records for every root domain, to spot cloud hosting.

## What comes next

- [Full attack surface](./attack-surface.md): `northwind.example`'s consolidated attack surface: explore it, manage it and map it.

## Questions

### What stage of the methodology are we at and what are we trying to accomplish?

We're in the Company-Wide Subdomain Enumeration phase, which systematically discovers all subdomains across the organization's entire validated domain portfolio rather than focusing on individual domains.

Our goal is to create a comprehensive map of all web applications, services, and digital assets that exist as subdomains across every root domain owned by the target organization, providing complete attack surface visibility.

This phase bridges the gap between having a list of organizational root domains and having specific testable targets (URLs) by discovering the actual web services and applications running on those domains' subdomains.

[Go deeper](../../lessons/companyDNSEnumerationMethodology.md)

### How do company-wide DNS enumeration tools systematically discover organizational subdomains?

Amass Enum Company performs comprehensive subdomain enumeration across multiple organizational domains simultaneously, using passive reconnaissance, active DNS queries, and external data sources to discover subdomains at scale while maintaining efficiency through intelligent resource management.

DNSx Company provides DNS resolution and validation services that verify discovered subdomains, resolve their IP addresses, and gather metadata about hosting infrastructure, response times, and service availability across the entire organizational domain portfolio.

Katana Company performs intelligent web crawling and content analysis across organizational domains to discover additional subdomains through JavaScript analysis, link extraction, and application mapping that reveals assets not found through traditional DNS enumeration.

[Go deeper](../../lessons/companyDNSEnumerationTools.md)

### How do I analyze and prioritize results from company-wide subdomain enumeration?

Start by categorizing discovered subdomains by patterns and functions: development environments (dev-, staging-, test-), administrative interfaces (admin-, portal-, mgmt-), geographical regions, and business units to understand the organizational structure and identify high-value targets.

Use technology detection and response analysis to identify subdomains running interesting technologies, unusual configurations, or services that might indicate development environments, legacy systems, or specialized business applications with potentially weaker security controls.

Prioritize subdomains that suggest elevated access or sensitive functionality, such as administrative panels, API endpoints, internal tools, monitoring dashboards, or services with unusual authentication requirements that could provide significant impact if compromised.

Cross-reference subdomain discovery results with business intelligence about the organization to understand which subdomains might serve critical business functions, contain sensitive data, or represent integration points with internal corporate systems.

[Go deeper](../../lessons/companyDNSEnumerationAnalysis.md)
