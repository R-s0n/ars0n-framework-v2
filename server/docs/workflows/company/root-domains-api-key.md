---
title: Root domains (API key)
type: step
summary: Paid and keyed data sources.
---

## What this step is for

Find root domains the company owns using paid and keyed data sources.

These tools need an API key or a paid plan. Each finds root domains the company owns that no-key sources miss. An admin saves the keys in Settings, API keys; a card without its key says so.

## What it needs

A Company scope target (for example `Northwind Group`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Root domains (API key)**.
2. Start the tools (**SecurityTrails**, **GitHub Recon Tools**, **Shodan CLI / API**, **Censys**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

Every page of results costs a query or a credit of your plan, so **SecurityTrails**, **Shodan CLI / API** and **Censys** read up to 5 pages for each search. If there is more, the card shows **Partial data** with the number of results that were read. To read more, raise the number of pages under **Configure**. Shodan runs four searches, so a scan can use up to 20 credits.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- [SecurityTrails](../../tools/securitytrails.md): Historical domains and DNS for the company's names.
- [GitHub Recon Tools](../../tools/github-recon-tools.md): Domains mentioned in the organization's public repositories.
- [Shodan CLI / API](../../tools/shodan-cli-api.md): Domains from Shodan host and certificate data.
- [Censys](../../tools/censys.md): Domains and hosts from Censys search.

## What comes next

- [Consolidate root domains](./consolidate-root-domains.md): Merge every root domain from [Root domains (no API key)](./root-domains-no-key.md) and [Root domains (API key)](./root-domains-api-key.md), investigate them and create wildcard targets.

## Questions

### What stage of the methodology are we at and what are we trying to accomplish?

We're in the Advanced Root Domain Discovery phase of the reconnaissance methodology, using premium API-based tools to discover organizational domains that aren't findable through free public sources.

Our goal is to leverage specialized databases and intelligence services to find additional root domains, subsidiary domains, and infrastructure information that requires paid access to comprehensive data sources.

This phase complements the free tools by accessing premium databases, proprietary intelligence feeds, and specialized search capabilities that often reveal domains missed by public sources, providing a more complete view of the organization's digital footprint.

[Go deeper](../../lessons/apiKeyMethodologyPosition.md)

### What are the API-based tools and why do they provide better intelligence than free sources?

SecurityTrails provides comprehensive DNS intelligence, historical DNS records, and domain relationships from their massive database of internet infrastructure changes over time. Their API access reveals patterns and connections not visible through standard DNS queries.

GitHub Recon searches millions of public repositories for organizational mentions, domain references, and infrastructure details that developers might have inadvertently exposed in code, configuration files, or documentation.

Shodan offers internet-wide scanning data and device discovery, revealing internet-connected infrastructure, services, and devices associated with the organization's IP ranges and domains.

Censys provides certificate transparency data, internet-wide scanning results, and device fingerprinting that can reveal domains, subdomains, and infrastructure not discoverable through traditional reconnaissance methods.

[Go deeper](../../lessons/apiKeyToolsCapabilities.md)

### How do I prioritize and analyze results from premium API sources?

Focus on domains and infrastructure that appear in multiple API sources, as cross-validation from different premium databases increases confidence in the findings and suggests active or important organizational assets.

Prioritize domains with recent activity, certificate issuance, or infrastructure changes, as these often indicate active development projects, new business initiatives, or recently acquired assets that might have integration vulnerabilities.

Look for patterns that suggest forgotten or legacy infrastructure, development environments, or subsidiary assets that might have weaker security controls due to different management or oversight levels.

Pay special attention to domains and services that appear in code repositories or have associated infrastructure details, as these often represent internal tools, APIs, or services that weren't intended for public discovery.

[Go deeper](../../lessons/apiKeyResultsPrioritization.md)
