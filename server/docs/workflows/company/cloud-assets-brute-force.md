---
title: Cloud assets (brute force and crawl)
type: step
summary: Guess storage names and crawl for cloud assets.
---

## What this step is for

Guess cloud storage names and crawl for more cloud assets.

## What it needs

A Company scope target (for example `Northwind Group`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Cloud assets (brute force and crawl)**.
2. Start the tools (**Cloud Enum**, **Katana**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Cloud Enum](../../tools/cloud-enum.md): Public buckets and apps on AWS, Azure and Google Cloud.
- [Katana](../../tools/katana.md): URLs, endpoints and linked assets crawled from the target's sites.

## What comes next

- [Full attack surface](./attack-surface.md): `northwind.example`'s consolidated attack surface: explore it, manage it and map it.

## Questions

### What stage of the methodology are we at and what are we trying to accomplish?

We're in the Cloud Asset Discovery phase, which focuses on identifying cloud-based infrastructure, services, and resources belonging to the target organization across major cloud platforms including AWS, Azure, and Google Cloud Platform.

Our goal is to discover cloud storage buckets, API endpoints, serverless functions, databases, and other cloud services that might be misconfigured, publicly accessible, or contain sensitive organizational data that wasn't found through traditional domain-based reconnaissance.

This phase complements on-premises infrastructure discovery by targeting the organization's cloud footprint, which often contains development environments, backup systems, data stores, and business applications that may have different security postures than traditional infrastructure.

[Go deeper](../../lessons/cloudEnumerationMethodology.md)

### How do Cloud Enum and Katana work together to discover organizational cloud assets?

Cloud Enum performs systematic brute-force enumeration across AWS, Azure, and Google Cloud platforms using organizational names, domain patterns, and common service naming conventions to discover cloud storage buckets, databases, and services that might be publicly accessible or misconfigured.

The tool tests thousands of potential cloud resource names based on organizational patterns, geographic indicators, business unit names, and common cloud service configurations to identify resources that the organization might not realize are publicly discoverable.

Katana Company provides intelligent web crawling that analyzes organizational web applications, JavaScript files, and configuration data to discover cloud service endpoints, API URLs, and cloud resource references that developers might have embedded in client-side code or documentation.

Together, these tools provide both systematic infrastructure-level discovery (Cloud Enum) and application-context discovery (Katana) to ensure comprehensive coverage of the organization's cloud attack surface across multiple discovery vectors.

[Go deeper](../../lessons/cloudEnumerationTools.md)

### What types of cloud assets should I prioritize for security assessment?

Focus on misconfigured cloud storage services (S3 buckets, Azure Blob storage, Google Cloud Storage) that might be publicly readable or writable, as these often contain sensitive data, backups, or configuration files that provide valuable intelligence or direct access to organizational information.

Prioritize cloud APIs, serverless functions, and microservices that might have weak authentication, authorization bypasses, or business logic flaws, particularly those that appear to be development or testing endpoints with potentially relaxed security controls.

Target cloud databases, data warehouses, and analytics services that might be exposed or have weak access controls, as these often contain aggregated business data, customer information, or operational intelligence that represents high-impact findings.

Look for cloud management interfaces, monitoring dashboards, and administrative tools that might provide elevated access to cloud infrastructure or reveal information about organizational architecture, security controls, and operational procedures.

[Go deeper](../../lessons/cloudAssetPrioritization.md)
