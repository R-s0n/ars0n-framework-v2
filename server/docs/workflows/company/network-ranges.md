---
title: ASN and network ranges
type: step
summary: Find the ASNs and network ranges the company owns.
---

## What this step is for

Find the ASNs and network ranges the company owns, then consolidate them. Consolidate reads only the newest finished run of each tool so retired ranges leave the active list and move into history (see [New and gone](../new-and-gone.md)).

## What it needs

A Company scope target (for example `Northwind Group`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **ASN and network ranges**.
2. Start the tools (**Amass Intel**, **Metabigor**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope. Ranges with the source **RIPEstat** are announced by the same networks today, but were missing in the tool's own list.

## What good looks like

The step records non-empty results and unlocks downstream steps that depend on it. Empty results mean either nothing matched or a prerequisite or API key needs attention.

## The tools

- [Amass Intel](../../tools/amass-intel.md): ASNs and network ranges the company owns.
- [Metabigor](../../tools/metabigor.md): ASN and IP range intelligence from open sources.

## What comes next

- [Live web servers (on-prem)](./live-web-servers.md): Scan the consolidated network ranges for live IPs and find the web servers on them.
- [Full attack surface](./attack-surface.md): `northwind.example`'s consolidated attack surface: explore it, manage it and map it.

## Questions

### What stage of the methodology are we at and what are we trying to accomplish?

This workflow is part of the Reconnaissance (Recon) phase of the Bug Bounty Hunting methodology, specifically focused on discovering on-premises infrastructure and network assets.

We have identified a target company and now our goal is to find bug bounty targets (web servers or other services) that are running on on-premises assets. We're going from a company name to a list of network ranges that we can use to find live IP addresses later.

This approach helps us discover the organization's complete on-premises attack surface, including data centers, internal networks, and infrastructure components that might contain vulnerable services or applications not visible through public domain reconnaissance.

[Go deeper](../../lessons/reconnaissancePhase.md)

### How do ASNs and network ranges help us understand an organization's complete attack surface?

Autonomous System Numbers (ASNs) are unique identifiers assigned to networks that operate under a single administrative domain. They represent routing domains on the internet and help identify which organization controls specific IP address ranges.

Network ranges are blocks of IP addresses that belong to an organization, typically defined by CIDR notation (e.g., 192.168.1.0/24). These ranges represent the organization's on-premises infrastructure, data centers, and network boundaries.

In bug bounty hunting, understanding ASNs and network ranges is crucial because they reveal the complete attack surface beyond just public-facing domains. This includes internal services, development environments, admin interfaces, and infrastructure components that might be vulnerable but not publicly advertised.

[Go deeper](../../lessons/asnNetworkRanges.md)

### What are Amass Intel and Metabigor, and how do they discover network infrastructure?

Amass Intel is a specialized module of the Amass framework that focuses on gathering intelligence about organizations' network infrastructure. It queries various data sources including WHOIS records, DNS databases, and routing registries to discover ASN information, IP address ranges, and associated domains that belong to the target organization.

Metabigor is an OSINT tool that specializes in discovering network ranges and infrastructure information through multiple techniques. It searches through public databases, routing registries, and internet registries to find IP ranges, subnets, and network blocks associated with target organizations, often uncovering infrastructure that isn't publicly advertised.

Both tools work by querying authoritative sources like Regional Internet Registries (RIRs), routing databases, and public records to map out an organization's complete network footprint. They complement each other by using different data sources and discovery methods to ensure comprehensive coverage of the target's infrastructure.

[Go deeper](../../lessons/amassIntelMetabigor.md)
