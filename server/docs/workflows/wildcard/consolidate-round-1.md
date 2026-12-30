---
title: Consolidate and probe, round 1
type: step
summary: Merge every subdomain and find the live web servers.
---

## What this step is for

Merge every subdomain found so far and probe them for live web servers. The consolidated list holds what the newest finished run of each tool found; older subdomains that no longer appear move to history (see [New and gone](../new-and-gone.md)).

## What it needs

A Wildcard scope target (for example `*.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Consolidate and probe, round 1**.
2. Start the tools (**Consolidate**, **httpx**) and watch progress on the cards or in **Activity**.
3. Open **Live web servers** when httpx finishes to filter and check the servers that answered. Every round probes the whole list, not only the new subdomains.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- **Consolidate** (built-in step action): Deduplicates and merges every subdomain discovered in earlier steps into one clean list.
- [httpx](../../tools/httpx.md): Finds live web servers, with status and title.

## What comes next

- [Brute force](./brute-force.md): Guess more subdomains by brute force, with a general wordlist and one built from the live sites.
- [Consolidate and probe, round 2](./consolidate-round-2.md): Merge again with the results of [Brute force](./brute-force.md) and probe the new subdomains.
- [JavaScript and link discovery](./javascript-discovery.md): Crawl the live web servers for subdomains in links and JavaScript.
- [Decision point](./decision-point.md): Capture metadata on every live web server and pick the targets worth your time.
- [URL workflow](./url-workflow.md): Work each live web server in its own URL workflow. Every one is a URL target linked to `northwind.example`.
- [Nuclei scanning](./nuclei.md): Scan the live web servers for known vulnerabilities with templates.

## Questions

### What stage of the methodology are we at and why is the first consolidation round critical?

We're at the First Consolidation and Live Web Server Discovery phase, which represents the critical transition from raw subdomain discovery to verified, accessible targets after completing passive subdomain scraping with multiple tools.

This round consolidates all subdomains discovered through Amass enumeration and passive scraping tools (Gau, Passive OSINT, Assetfinder, CTL) into a single deduplicated list, eliminating redundancy while preserving valuable discovery metadata.

The live web server discovery component uses Httpx to systematically probe all consolidated subdomains to identify which ones actually host active web services, transforming raw subdomain lists into actionable testing targets.

This phase is critical because it establishes the baseline of confirmed live web servers before proceeding to more aggressive discovery techniques, ensuring that subsequent brute-force testing builds upon a solid foundation of verified assets.

[Go deeper](../../lessons/consolidationRound1Methodology.md)

### How does the consolidation process systematically organize and deduplicate discoveries?

The consolidation process combines subdomain discoveries from all passive sources (Amass, Gau, Passive OSINT, Assetfinder, CTL) into a unified dataset while maintaining source attribution to understand which discovery methods were most effective for the target organization.

Intelligent deduplication removes exact duplicates and normalizes subdomain formats while preserving discovery context and confidence indicators that help prioritize targets based on the reliability and frequency of discovery across multiple sources.

Source correlation analysis identifies subdomains discovered by multiple tools, which typically indicates higher confidence in organizational ownership and legitimacy, helping focus subsequent analysis on the most reliable discovered assets.

The systematic approach ensures that no discovered subdomains are lost during consolidation while organizing the results in a format that enables effective analysis and prioritization for live web server discovery.

[Go deeper](../../lessons/consolidationRound1Process.md)

### How does Httpx efficiently discover and analyze live web services?

Httpx performs high-speed HTTP probing across all consolidated subdomains to identify which ones host active web services, using intelligent request handling and concurrent processing to efficiently validate large subdomain lists.

The tool gathers comprehensive metadata during probing including HTTP status codes, response headers, page titles, technology indicators, and security configurations that provide valuable intelligence for subsequent target prioritization and analysis.

Httpx includes advanced filtering and analysis capabilities that help categorize discovered live services by functionality, technology stack, and security posture, enabling effective identification of high-value targets for security assessment.

The systematic validation process transforms raw subdomain intelligence into a verified inventory of live web servers with detailed metadata that serves as the foundation for strategic target selection and vulnerability assessment planning.

[Go deeper](../../lessons/consolidationRound1Httpx.md)
