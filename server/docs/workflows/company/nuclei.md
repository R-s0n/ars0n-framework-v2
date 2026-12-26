---
title: Nuclei scanning
type: step
summary: Scan the attack surface for known vulnerabilities.
---

## What this step is for

Scan the attack surface for known vulnerabilities with templates.

## What it needs

Consolidated attack surface assets from [Full attack surface](./attack-surface.md).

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

### What stage of the methodology are we at and what are we trying to accomplish with company-wide vulnerability scanning?

We're in the Automated Vulnerability Assessment phase, where we systematically test all discovered organizational assets for known vulnerabilities, misconfigurations, and security issues using comprehensive scanning templates and techniques.

Our goal is to identify security vulnerabilities across the organization's complete attack surface using automated tools that can efficiently test thousands of targets for thousands of potential issues, providing broad coverage that would be impossible through manual testing alone.

This phase transforms our reconnaissance findings into actionable security intelligence by systematically probing discovered assets for exploitable vulnerabilities, misconfigurations, and security weaknesses that could lead to successful bug bounty submissions.

[Go deeper](../../lessons/nucleiScanningMethodology.md)

### How does Nuclei provide comprehensive vulnerability assessment across organizational infrastructure?

Nuclei uses a template-based scanning approach with thousands of community-maintained YAML templates that test for specific vulnerabilities, misconfigurations, and security issues across web applications, APIs, cloud services, and infrastructure components.

The tool's template system covers the complete spectrum of security issues: OWASP Top 10 vulnerabilities, CVE-based exploits, technology-specific misconfigurations, cloud security issues, and proprietary application vulnerabilities discovered by the security research community.

Nuclei's scanning engine is designed for scale and efficiency, using concurrent request handling, intelligent rate limiting, and optimized request patterns to scan large organizational attack surfaces without overwhelming target infrastructure or triggering security monitoring systems.

The platform provides detailed result analysis with severity ratings, impact assessments, and remediation guidance that helps prioritize findings based on business risk and technical impact, enabling effective triage of vulnerabilities across large-scale organizational assessments.

[Go deeper](../../lessons/nucleiScanningCapabilities.md)

### How do I configure Nuclei for effective company-wide scanning and analyze results strategically?

Configure target selection based on your reconnaissance findings and business intelligence: prioritize high-value assets like admin interfaces and development environments, include representative samples from each organizational domain and technology stack, and ensure coverage across different business units and geographical regions.

Select vulnerability templates strategically based on discovered technologies, organizational patterns, and target characteristics: use web application templates for customer-facing sites, cloud security templates for discovered cloud assets, and infrastructure templates for admin interfaces and internal systems.

Implement responsible scanning practices with appropriate rate limiting, timeouts, and concurrent request controls to avoid overwhelming target infrastructure while still achieving comprehensive coverage of the organizational attack surface.

Analyze results systematically by categorizing findings by severity and impact, correlating vulnerabilities across similar organizational assets, identifying patterns that might indicate systematic security issues, and prioritizing findings that provide the greatest potential for significant security impact and successful bug bounty submissions.

[Go deeper](../../lessons/nucleiScanningStrategy.md)
