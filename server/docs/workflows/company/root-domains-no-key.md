---
title: Root domains (no API key)
type: step
summary: Sources that need no key.
---

## What this step is for

Find root domains with sources that need no API key.

## What it needs

A Company scope target (for example `Northwind Group`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Root domains (no API key)**.
2. Start the tools (**Google dorking**, **CTL**, **Reverse Whois**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- [Google dorking](../../tools/google-dorking.md): Company domains found with search operators, by hand.
- [CTL](../../tools/ctl.md): Domains and subdomains from certificate transparency logs (crt.sh).
- [Reverse Whois](../../tools/reverse-whois.md): Domains registered by the same owner, looked up by hand.

## What comes next

- [Consolidate root domains](./consolidate-root-domains.md): Merge every root domain from [Root domains (no API key)](./root-domains-no-key.md) and [Root domains (API key)](./root-domains-api-key.md), investigate them and create wildcard targets.

## Questions

### Where are we in the bug bounty methodology and what are we trying to discover?

We're in the Root Domain Discovery phase of the reconnaissance methodology, specifically focused on identifying all primary domains owned or controlled by the target organization without requiring premium API access.

Our goal is to discover the complete domain portfolio of the organization, including primary business domains, subsidiary domains, acquisition-related domains, and alternative domains used for different business units or purposes.

This phase expands our attack surface beyond any single domain provided in the scope, helping us discover forgotten domains, development environments, or subsidiary assets that might have weaker security controls.

[Go deeper](../../lessons/rootDomainMethodology.md)

### How do Google Dorking, CTL, and Reverse WHOIS discover organizational domains?

Google Dorking uses sophisticated search operators to query search engines for domains, subdomains, and organizational mentions in public documents, job postings, news articles, and other indexed content that might reveal additional domains owned by the organization.

Certificate Transparency (CTL) searches public certificate logs that record all SSL/TLS certificates issued for domains. This reveals domains that have obtained certificates, including internal or non-public domains that organizations might not advertise but still secure with SSL.

Reverse WHOIS performs lookups using organizational information like company names, email addresses, or phone numbers from domain registration records to find other domains registered by the same entity or using the same contact information.

[Go deeper](../../lessons/noApiKeyTools.md)

### What types of domains should we prioritize and investigate further?

Focus on domains that might represent forgotten or legacy infrastructure, subsidiary companies, development environments, or alternative business units that could have different security postures than the main corporate domains.

Prioritize domains with unusual naming conventions, geographical indicators, or technology-specific patterns that might indicate internal tools, admin interfaces, or specialized business functions.

Look for domains that might be less monitored or maintained, such as acquisition-related domains, legacy brand domains, or domains used for specific business initiatives that might have been deprioritized over time.

[Go deeper](../../lessons/rootDomainPrioritization.md)
