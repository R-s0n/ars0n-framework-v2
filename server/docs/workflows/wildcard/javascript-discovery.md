---
title: JavaScript and link discovery
type: step
summary: Crawl live servers for names in links and scripts.
---

## What this step is for

Crawl the live web servers for subdomains in links and JavaScript.

## What it needs

Live web servers probed by httpx in [Consolidate and probe, round 1](./consolidate-round-1.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **JavaScript and link discovery**.
2. Start the tools (**GoSpider**, **Subdomainizer**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- [GoSpider](../../tools/gospider.md): URLs and subdomains crawled from pages and JavaScript.
- [Subdomainizer](../../tools/subdomainizer.md): Subdomains and secrets found in JavaScript files.

## What comes next

- [Consolidate and probe, round 3](./consolidate-round-3.md): The final merge and probe before you choose targets.

## Questions

### What stage of the methodology are we at and what unique discovery capabilities does JavaScript analysis provide?

We're in the Application-Level Asset Discovery phase, which analyzes web applications, JavaScript files, and client-side code to discover subdomains, endpoints, and infrastructure references that aren't discoverable through traditional DNS or network-based reconnaissance.

JavaScript analysis provides unique discovery capabilities because modern web applications often contain references to internal APIs, development environments, staging servers, and infrastructure components embedded in client-side code that developers might not realize are exposed.

This discovery method complements DNS-based techniques by finding subdomains and services that are dynamically loaded, referenced through application logic, or embedded in configuration files and scripts that aren't linked through traditional web navigation or DNS records.

Application-level discovery often reveals high-value targets including API endpoints, internal tools, development environments, and administrative interfaces that may have relaxed security controls or contain sensitive functionality.

[Go deeper](../../lessons/javascriptDiscoveryMethodology.md)

### How do JavaScript discovery tools systematically analyze applications for hidden assets?

GoSpider performs intelligent web application crawling that analyzes JavaScript files, HTML content, and embedded resources to discover subdomain references, API endpoints, and infrastructure components through comprehensive application mapping and content analysis.

Subdomainizer specializes in extracting subdomains from JavaScript files, web content, and application resources using pattern matching and content analysis to identify domain references that might not be discoverable through traditional enumeration techniques.

Nuclei Screenshot provides visual documentation of discovered assets by capturing screenshots of web applications and services, enabling rapid visual assessment of discovered subdomains and helping identify interesting applications for deeper investigation.

These tools work synergistically to provide both discovery capabilities (finding hidden assets) and analysis capabilities (understanding application functionality and prioritizing targets for security assessment).

[Go deeper](../../lessons/javascriptDiscoveryTools.md)

### How do I systematically execute JavaScript discovery and analyze application-level findings?

Begin with GoSpider crawling of discovered live web servers to systematically analyze JavaScript files, HTML content, and application resources across all identified subdomains and web applications.

Execute Subdomainizer analysis on crawled content to extract additional subdomain references, API endpoints, and infrastructure components that might be embedded in application code or configuration files.

Use Nuclei Screenshot to capture visual evidence of discovered applications and services, providing rapid visual assessment capabilities and documentation for subsequent manual analysis and testing activities.

After completing JavaScript discovery, consolidate all discovered subdomains and endpoints with previous findings, perform final Httpx validation to identify live services, and analyze results to prioritize targets based on functionality, technology stack, and potential security impact.

[Go deeper](../../lessons/javascriptDiscoveryWorkflow.md)
