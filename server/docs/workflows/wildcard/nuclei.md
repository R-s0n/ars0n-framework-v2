---
title: Nuclei scanning
type: step
summary: Scan the live web servers with templates.
---

## What this step is for

Scan the live web servers for known vulnerabilities with templates.

## What it needs

Live web servers probed by httpx in [Consolidate and probe, round 1](./consolidate-round-1.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Nuclei scanning**.
2. Start the tools (**Nuclei**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Nuclei](../../tools/nuclei.md): Template-based vulnerability scanning on live web servers.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### What stage of the methodology are we at and what are we trying to accomplish with wildcard vulnerability scanning?

We're in the Automated Vulnerability Assessment phase for wildcard domains, where we systematically test all discovered live web servers for known vulnerabilities, misconfigurations, and security issues using Nuclei's comprehensive scanning templates.

After completing subdomain enumeration, consolidation, and httpx probing across multiple rounds, we now have a curated list of live web servers. This phase transforms that recon into actionable security findings by scanning each live server for exploitable weaknesses.

By focusing exclusively on confirmed live web servers, we maximize scan efficiency and minimize noise. Every target has already been validated as responsive, ensuring our vulnerability scanning efforts are directed at real, accessible attack surface.

[Go deeper](../../lessons/wildcardNucleiScanningMethodology.md)

### How should I configure Nuclei scanning for wildcard domain targets?

Start with broad template categories like CVEs, vulnerabilities, and exposures to get comprehensive coverage across all live web servers. As you identify interesting technologies and patterns, refine your approach with individual template selection.

Use the Individual Templates browser tab to search for and select specific templates targeting technologies you've discovered during metadata gathering. This precision approach lets you focus on the most relevant checks for each target's technology stack.

Configure advanced settings like rate limiting and concurrency based on target sensitivity. For bug bounty programs, respect scope boundaries and rate limits. Use exclusion tags like 'dos' and 'intrusive' to avoid disruptive tests unless explicitly permitted.

Leverage the Exclusions tab to skip templates that generate excessive noise for your targets, and use the Advanced Filtering options like protocol types and template conditions to fine-tune which templates run against your specific target set.

[Go deeper](../../lessons/wildcardNucleiScanningStrategy.md)
