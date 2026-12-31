---
title: Consolidate root domains
type: step
summary: Merge every domain and keep the ones that belong to the company.
---

## What this step is for

Merge every root domain from [Root domains (no API key)](./root-domains-no-key.md) and [Root domains (API key)](./root-domains-api-key.md), investigate them and create wildcard targets. The consolidated list holds what the newest finished run of each source found; items that leave stay in the target's history (see [New and gone](../new-and-gone.md)).

## What it needs

Root domains collected in [Root domains (no API key)](./root-domains-no-key.md) or [Root domains (API key)](./root-domains-api-key.md).

## Do this

1. Run **Consolidate** to build today's deduplicated root domain list from the newest finished run of each discovery tool.
2. On the **Investigate** card, confirm one root domain that is surely the company's (or pick the top suggestion from the certificate search) and start the run. Phase 1 reads public registration records over RDAP, DNS name servers, and unique-IP providers without contacting the sites; Phase 2 visits each in-scope domain once (up to 10 at once) to read its page, certificate, redirect target, tracking IDs, and icon. Some registrars answer only a few questions a minute. The run asks them again at their own pace during the visits and waits up to 6 minutes in total.
3. Open **Choose wildcard targets** when the run finishes. Domains are grouped by ownership proof (company's, maybe, no link found, someone else's) and ordered by points (known names below it, test/admin names, forgotten signs like expired or self-signed certificates, easy-to-miss names, and sign-in pages). Expand any row to inspect the proof and add whichever domains you choose.

## What good looks like

The step classifies your consolidated domains using registration records, own network ranges, certificates newer than the registration date, and non-shared infrastructure hints rather than plain words on a page. Every domain stays visible so you stay in control of what becomes a Wildcard target.

- **Proof:** the registered owner, an address in the company's own network, the site's own certificate, or a certificate from the last three years that is newer than the registration date.
- **Hints:** an older certificate, a redirect to a proven domain, the same set of name servers, the same tracking ID, or the same icon. Two hints make a domain likely, one makes it a maybe.
- **Support:** the same IP address or the same corporate registrar. Strangers can share both, so they only count next to a hint.

Run CTL before you decide. Its certificates show which other names the company uses, such as subsidiaries. Without them, an owner with a similar name stays a maybe.

## The tools

- [Investigate root domains](../../workflows/company/consolidate-root-domains.md): Confirms which root domains belong to the company with public-record and visit proof, then ranks which ones to start with.

## What comes next

- [Wildcard workflow](./wildcard-workflow.md): Work each root domain in its own Wildcard workflow. Every one is a wildcard target linked to `northwind.example`.
- [Cloud assets (DNS)](./cloud-assets-dns.md): Enumerate DNS for the root domains to find cloud-hosted assets.
- [Cloud assets (brute force and crawl)](./cloud-assets-brute-force.md): Guess cloud storage names and crawl for more cloud assets.
- [Full attack surface](./attack-surface.md): `northwind.example`'s consolidated attack surface: explore it, manage it and map it.

## Questions

### What stage of the methodology are we at and what are we trying to accomplish?

We're in the Root Domain Consolidation phase, which sits between domain discovery and systematic subdomain enumeration. This is a critical quality control step that ensures we have a clean, validated list of organizational domains.

Our goal is to process all discovered root domains from various sources (Google Dorking, CTL, Reverse WHOIS, API tools) into a single, deduplicated, and validated list that represents the organization's actual digital footprint.

This phase prevents wasted effort on invalid domains, reduces false positives in later scanning phases, and ensures that subsequent subdomain enumeration and vulnerability assessment activities are focused on legitimate organizational assets.

[Go deeper](../../lessons/consolidationMethodologyPosition.md)

### How does the consolidation workflow systematically process discovered domains?

The workflow starts with Trim Root Domains to remove obviously invalid entries, duplicates, and domains that don't belong to the target organization. This includes filtering out unrelated domains, parked domains, and domains with suspicious registration patterns.

Next, the Consolidate function combines all remaining domains from different discovery sources into a single deduplicated list, removing exact duplicates and normalizing domain formats to ensure consistency across the dataset.

The Investigate step involves validating domain ownership through WHOIS analysis, website content verification, SSL certificate examination, and business relationship analysis to confirm each domain legitimately belongs to the target organization.

Finally, Add Wildcard Target converts verified domains into scope targets for systematic subdomain enumeration, ensuring that only validated organizational domains proceed to the next phase of reconnaissance.

[Go deeper](../../lessons/consolidationWorkflowSteps.md)

### What criteria should guide domain validation and prioritization decisions?

Verify organizational ownership through multiple indicators: WHOIS registration data matching known organizational information, website content referencing the target organization, SSL certificates issued to the organization, and DNS infrastructure patterns consistent with organizational assets.

Prioritize domains that represent different business functions, geographic regions, or subsidiary relationships, as these often provide unique attack surface areas that might not be covered by primary corporate domains.

Focus on domains that show signs of active use but potentially less security attention, such as development environments, legacy brand domains, acquisition-related domains, or specialized business function domains that might have weaker security controls.

Consider the potential scope and impact of each domain when deciding inclusion priority - domains that might provide access to sensitive data, internal systems, or critical business functions should be prioritized for subdomain enumeration and testing.

[Go deeper](../../lessons/consolidationDomainValidation.md)
