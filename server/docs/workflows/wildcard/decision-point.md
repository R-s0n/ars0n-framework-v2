---
title: Decision point
type: step
summary: Capture metadata and pick the targets worth your time.
---

## What this step is for

Capture metadata on every live web server and pick the targets worth your time.

## What it needs

Live web servers probed by httpx in [Consolidate and probe, round 1](./consolidate-round-1.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Decision point**.
2. Start the tools (**Metadata reconnaissance**) and watch progress on the cards or in **Activity**.
3. Open **Results** when the run finishes. **ROI report**, in the **More actions** menu of the card, ranks the servers.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Metadata reconnaissance](../../tools/screenshots.md): Screenshots, TLS, technology and crawl data for live web servers.

## What comes next

- [URL workflow](./url-workflow.md): Work each live web server in its own URL workflow. Every one is a URL target linked to `northwind.example`.

## Questions

### What stage of the methodology are we at and what strategic decisions must be made at the Decision Point?

We're at the Wildcard Decision Point, which represents the culmination of comprehensive subdomain discovery where all reconnaissance results are evaluated to make strategic decisions about target selection and vulnerability assessment priorities for the discovered attack surface.

At this critical juncture, we must transform raw subdomain discovery data into actionable testing strategy by evaluating discovered assets based on their potential security impact, business importance, and likelihood of containing vulnerabilities.

The Decision Point requires balancing comprehensive coverage with focused testing by selecting targets that maximize the potential for finding significant vulnerabilities while considering factors like application functionality, technology stack, and organizational importance.

This phase transforms reconnaissance intelligence into strategic testing decisions that will guide all subsequent vulnerability assessment activities and determine the success of the security testing engagement.

[Go deeper](../../lessons/wildcardDecisionMethodology.md)

### How do I systematically evaluate and prioritize discovered subdomains for security testing?

Start by analyzing the consolidated list of live web servers to understand the complete attack surface: categorize discoveries by functionality (administrative interfaces, APIs, customer applications), technology stack (frameworks, platforms, services), and organizational context (development, production, legacy).

Use the ROI (Return on Investment) Report to systematically evaluate targets based on security indicators including missing security headers, interesting technologies, unusual configurations, and response characteristics that suggest potential vulnerabilities or security weaknesses.

Prioritize assets that demonstrate high-value characteristics including administrative functionality, development environment indicators, interesting technology stacks, weak security configurations, or unusual response patterns that suggest potential security issues.

Cross-reference technical findings with business intelligence about the target organization to understand which discovered assets might handle sensitive data, provide critical functionality, or represent important business operations that would have significant impact if compromised.

[Go deeper](../../lessons/wildcardDecisionEvaluation.md)

### What criteria should guide target selection and scope management decisions?

Focus on assets that provide the greatest potential for significant security findings: administrative interfaces with elevated access, development environments with relaxed security controls, legacy applications with outdated technologies, and services with interesting or unusual configurations.

Consider the business context and potential impact of discovered assets: customer-facing applications that could affect user data, internal tools that might provide access to sensitive information, and integration points that could enable lateral movement or privilege escalation.

Balance comprehensive testing coverage with resource limitations by selecting a diverse mix of high-confidence targets likely to yield findings and exploratory targets that might reveal unexpected vulnerabilities or provide insights into organizational security practices.

Use the 'Add URL Scope Target' functionality strategically to create a manageable set of testing targets that represent the most promising opportunities for vulnerability discovery while ensuring systematic coverage of different attack surface categories.

[Go deeper](../../lessons/wildcardDecisionCriteria.md)
