---
title: Consolidate and probe, round 2
type: step
summary: Merge again and probe only what is new.
---

## What this step is for

Merge again with the results of [Brute force](./brute-force.md) and probe the live list. The consolidated list always reflects the newest finished run of each tool, with removed names kept in history (see [New and gone](../new-and-gone.md)).

## What it needs

Subdomains discovered by ShuffleDNS or CeWL in [Brute force](./brute-force.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Consolidate and probe, round 2**.
2. Start the tools (**Consolidate**, **httpx**) and watch progress on the cards or in **Activity**.
3. Open **Live web servers** when httpx finishes to filter and check the servers that answered. Every round probes the whole list, not only the new subdomains.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- **Consolidate** (built-in step action): Deduplicates and merges every subdomain discovered through Round 2 (including Brute force).
- [httpx](../../tools/httpx.md): Finds live web servers, with status and title.

## What comes next

- [JavaScript and link discovery](./javascript-discovery.md): Crawl the live web servers for subdomains in links and JavaScript.
- [Consolidate and probe, round 3](./consolidate-round-3.md): The final merge and probe before you choose targets.
- [Decision point](./decision-point.md): Capture metadata on every live web server and pick the targets worth your time.
- [URL workflow](./url-workflow.md): Work each live web server in its own URL workflow. Every one is a URL target linked to `northwind.example`.
- [Nuclei scanning](./nuclei.md): Scan the live web servers for known vulnerabilities with templates.

## Questions

### What stage of the methodology are we at and how does the second consolidation build upon previous discoveries?

We're at the Second Consolidation and Live Web Server Discovery phase, which combines the results from passive discovery methods with newly discovered subdomains from active brute-force enumeration to create an expanded and comprehensive target list.

This round consolidates previous discoveries from Round 1 with new subdomains found through brute-force techniques (Subfinder, ShuffleDNS, CeWL, GoSpider), ensuring that both passive and active discovery results are systematically integrated.

The second Httpx validation identifies live web services among newly discovered subdomains while updating the comprehensive inventory of all accessible targets, providing expanded attack surface coverage for security assessment.

This phase builds strategic value by revealing hidden and internal subdomains that weren't discoverable through passive methods, often including development environments and administrative interfaces with potentially weaker security controls.

[Go deeper](../../lessons/consolidationRound2Methodology.md)

### How does the second consolidation integrate active discovery results with existing intelligence?

The integration process merges brute-force discoveries with the existing consolidated subdomain list while maintaining discovery source attribution and confidence scoring to understand the effectiveness of different enumeration strategies.

Cross-validation between passive and active discoveries helps identify subdomains found through multiple methods, which typically indicates higher confidence and greater potential significance for security testing priorities.

The systematic approach ensures that newly discovered subdomains from brute-force testing are properly validated and categorized alongside existing discoveries, maintaining comprehensive coverage while avoiding duplication of effort.

Enhanced metadata correlation combines intelligence from both passive and active sources to build comprehensive profiles of discovered assets including discovery confidence, source diversity, and potential organizational significance.

[Go deeper](../../lessons/consolidationRound2Integration.md)

### What strategic value does the second round of live web server discovery provide?

The second Httpx validation often reveals hidden and internal subdomains discovered through brute-force testing that represent high-value targets including development environments, staging servers, and administrative interfaces not found through passive discovery.

Expanded live service inventory provides broader attack surface coverage and reveals organizational infrastructure patterns that help understand technology deployment strategies and potential security boundaries within the target organization.

The cumulative intelligence from two rounds of discovery and validation enables more sophisticated target prioritization based on discovery patterns, service characteristics, and potential security significance for vulnerability assessment activities.

This phase often provides the critical mass of verified targets needed for comprehensive security assessment while revealing organizational assets that might have been missed through passive discovery alone.

[Go deeper](../../lessons/consolidationRound2Value.md)
