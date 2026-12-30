---
title: Consolidate and probe, round 3
type: step
summary: The last merge before you choose targets.
---

## What this step is for

The final merge and probe before you choose targets. Consolidate builds the list from the newest finished run of each tool and records a snapshot so new, returned and gone subdomains stay tracked in history (see [New and gone](../new-and-gone.md)).

## What it needs

Subdomains discovered by GoSpider or Subdomainizer in [JavaScript and link discovery](./javascript-discovery.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Consolidate and probe, round 3**.
2. Start the tools (**Consolidate**, **httpx**) and watch progress on the cards or in **Activity**.
3. Open **Live web servers** when httpx finishes to filter and check the servers that answered. Every round probes the whole list, not only the new subdomains.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- **Consolidate** (built-in step action): Final merge of all subdomains from earlier rounds and JavaScript crawling before probing.
- [httpx](../../tools/httpx.md): Finds live web servers, with status and title.

## What comes next

- [JavaScript and link discovery](./javascript-discovery.md): Crawl the live web servers for subdomains in links and JavaScript.
- [Decision point](./decision-point.md): Capture metadata on every live web server and pick the targets worth your time.
- [URL workflow](./url-workflow.md): Work each live web server in its own URL workflow. Every one is a URL target linked to `northwind.example`.
- [Nuclei scanning](./nuclei.md): Scan the live web servers for known vulnerabilities with templates.

## Questions

### What stage of the methodology are we at and why is the final consolidation round strategically important?

We're at the Final Consolidation and Live Web Server Discovery phase, which represents the culmination of comprehensive subdomain discovery by integrating application-level findings with all previous passive and active enumeration results.

This round consolidates discoveries from JavaScript analysis and web content extraction with the complete inventory from previous rounds, ensuring that application-embedded references and dynamically loaded subdomains are included in the final target list.

The final Httpx validation provides the most comprehensive verification of all discovered subdomains, creating the definitive inventory of live web services that will guide strategic decision-making at the Wildcard Decision Point.

This phase is strategically important because it ensures complete attack surface coverage by incorporating subdomains that are only discoverable through application analysis, often revealing internal APIs and development resources not found through other methods.

[Go deeper](../../lessons/consolidationRound3Methodology.md)

### How does the final consolidation achieve comprehensive attack surface coverage?

The final consolidation integrates subdomains discovered through three distinct methodologies: passive reconnaissance (Amass, scraping tools), active enumeration (brute-force techniques), and application analysis (JavaScript content extraction).

Application-level discoveries often reveal unique assets including internal APIs, development environments, and infrastructure references embedded in client-side code that represent high-value targets not discoverable through traditional DNS-based techniques.

The comprehensive approach ensures that no significant subdomain discovery vector is overlooked, providing complete visibility into the target's discoverable attack surface across all available reconnaissance methodologies and data sources.

Cross-correlation analysis across all three discovery phases helps identify the most reliable and significant targets while providing confidence assessment based on discovery frequency and source diversity.

[Go deeper](../../lessons/consolidationRound3Completeness.md)

### How does the final live web server discovery prepare for strategic decision-making?

The final Httpx validation creates the definitive inventory of live web services with comprehensive metadata that serves as the foundation for strategic target selection and vulnerability assessment planning at the Decision Point.

Enhanced metadata collection during the final validation includes detailed technology identification, security posture analysis, and functionality assessment that enables sophisticated target prioritization based on potential security impact and testing value.

The systematic organization of all discovered live services by functionality, technology stack, and discovery confidence provides the intelligence framework needed for informed decision-making about scope target selection and resource allocation.

This comprehensive live service inventory enables strategic assessment of the complete discoverable attack surface, ensuring that subsequent testing decisions are based on complete organizational visibility rather than partial intelligence.

[Go deeper](../../lessons/consolidationRound3Preparation.md)
