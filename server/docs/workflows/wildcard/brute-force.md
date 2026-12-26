---
title: Brute force
type: step
summary: Guess more subdomains with wordlists.
---

## What this step is for

Guess more subdomains by brute force, with a general wordlist and one built from the live sites.

## What it needs

A Wildcard scope target (for example `*.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Brute force**.
2. Start the tools (**ShuffleDNS**, **CeWL**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- [ShuffleDNS](../../tools/shuffledns.md): Brute-force subdomains with a wordlist and fast resolvers.
- [CeWL](../../tools/cewl.md): Subdomains guessed from words on the target's own pages.

## What comes next

- [Consolidate and probe, round 2](./consolidate-round-2.md): Merge again with the results of [Brute force](./brute-force.md) and probe the new subdomains.

## Questions

### What stage of the methodology are we at and why is brute-force subdomain discovery essential?

We're in the Active Subdomain Discovery phase, which systematically tests potential subdomain names against the target domain to discover subdomains that weren't found through passive reconnaissance or public data sources.

Brute-force discovery is essential because it can find hidden, internal, or forgotten subdomains that organizations don't publicly advertise but still maintain for development, testing, administration, or legacy purposes.

This aggressive discovery technique complements passive methods by systematically testing common subdomain patterns, organizational naming conventions, and wordlist-based combinations to ensure comprehensive coverage of the target's subdomain space.

Brute-force discovery often reveals high-value targets including development environments, staging servers, administrative interfaces, and internal tools that may have weaker security controls due to their intended non-public nature.

[Go deeper](../../lessons/bruteForceMethodology.md)

### How do brute-force subdomain discovery tools systematically find hidden subdomains?

Subfinder combines multiple data sources with DNS brute-forcing capabilities, using both passive reconnaissance and active enumeration to discover subdomains through comprehensive coverage of available intelligence sources and systematic testing.

ShuffleDNS specializes in high-performance DNS brute-forcing using optimized resolver management, concurrent query handling, and intelligent wordlist processing to efficiently test thousands of potential subdomain combinations against target domains.

CeWL (Custom Word List) generates targeted wordlists by crawling target websites and extracting words that might be used in subdomain naming conventions, creating organization-specific wordlists that improve brute-force effectiveness.

GoSpider performs intelligent web crawling to discover subdomains referenced in JavaScript files, HTML content, and web application resources, finding subdomains through application analysis rather than traditional DNS techniques.

[Go deeper](../../lessons/bruteForceTools.md)

### How do I optimize brute-force discovery and manage the systematic workflow?

Execute tools in strategic sequence: start with Subfinder for baseline discovery, use ShuffleDNS for systematic brute-forcing, generate custom wordlists with CeWL based on target content, and employ GoSpider for application-level subdomain discovery.

Monitor tool execution and adjust parameters based on target responsiveness and DNS infrastructure characteristics to optimize discovery speed while avoiding overwhelming target systems or triggering security monitoring.

After completing brute-force discovery, systematically review results in tool-specific modals to understand discovery patterns, identify interesting findings, and validate that discovered subdomains represent legitimate organizational assets.

Use the Consolidate function to combine brute-force discoveries with previous passive discoveries, then perform Httpx validation to create a comprehensive, verified list of live web servers across all discovered subdomains.

[Go deeper](../../lessons/bruteForceWorkflow.md)
