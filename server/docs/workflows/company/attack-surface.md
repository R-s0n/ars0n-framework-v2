---
title: Full attack surface
type: step
summary: Everything found for the company in one place.
---

## What this step is for

`northwind.example`'s consolidated attack surface: explore it, manage it and map it.

## What it needs

A Company scope target (for example `Northwind Group`). No prior step is required to open this step.

## Do this

1. Open **Full attack surface** for your active target.
2. Review the consolidated data and verify scope coverage before continuing.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

This step uses built-in workspace controls rather than standalone scanner cards.

## What comes next

- [Nuclei scanning](./nuclei.md): Scan the attack surface for known vulnerabilities with templates.

## Questions

### What stage of the methodology are we at and what is the strategic importance of the Full Attack Surface Decision Point?

We're at the Full Attack Surface Decision Point, which represents the culmination of comprehensive reconnaissance where we evaluate all discovered organizational assets to make strategic decisions about scope target selection and vulnerability assessment priorities.

This decision point differs from earlier phases because we now have complete visibility into the organization's digital footprint: network ranges, root domains, subdomains, cloud assets, and live web servers across all business units, subsidiaries, and infrastructure types.

The strategic importance lies in transforming raw reconnaissance data into actionable testing strategy by selecting targets that maximize the potential for finding significant vulnerabilities while considering factors like business impact, technical feasibility, and responsible disclosure requirements.

[Go deeper](../../lessons/attackSurfaceDecisionMethodology.md)

### How do I evaluate and consolidate the complete organizational attack surface?

Start by consolidating all discovered assets into categories: on-premises infrastructure (network ranges, live web servers), cloud resources (storage, APIs, services), domain-based assets (subdomains, web applications), and specialized systems (admin panels, development environments, monitoring tools).

Use the attack surface visualization and analysis tools to identify patterns, relationships, and potential high-value targets across the entire organizational infrastructure, looking for assets that might provide pivot opportunities or access to critical business systems.

Cross-reference technical findings with business intelligence about the organization to understand which assets serve critical functions, contain sensitive data, or represent key business processes that would have significant impact if compromised.

Apply risk-based prioritization that considers both technical factors (technology stack, security posture, configuration) and business factors (data sensitivity, operational criticality, regulatory compliance) to focus testing efforts on the most promising targets.

[Go deeper](../../lessons/attackSurfaceConsolidation.md)

### What criteria should guide my selection of scope targets for comprehensive organizational testing?

Prioritize assets that represent unique attack vectors not covered by typical security assessments: subsidiary domains, development environments, cloud storage systems, admin interfaces, and legacy infrastructure that might have weaker security controls or less monitoring coverage.

Focus on assets that could provide significant business impact if compromised: systems handling sensitive data, critical business applications, customer-facing services, and infrastructure components that could affect multiple business units or services.

Consider assets that demonstrate organizational technology patterns or security practices: if you find vulnerabilities in one business unit's applications, similar issues might exist across other organizational assets with similar technology stacks or management practices.

Balance breadth and depth in target selection by including a mix of high-confidence targets likely to yield findings and exploratory targets that might reveal unexpected vulnerabilities or provide insights into organizational security practices and architecture.

[Go deeper](../../lessons/attackSurfaceTargetSelection.md)
