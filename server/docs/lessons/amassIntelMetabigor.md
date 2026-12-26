---
title: Amass Intel and Metabigor - OSINT Tools for Infrastructure Discovery
type: lesson
summary: Amass Intel and Metabigor are specialized Open Source Intelligence (OSINT) tools designed to discover and map organizational network infrastructure through automated querying of pu
---

Amass Intel and Metabigor are specialized Open Source Intelligence (OSINT) tools designed to discover and map organizational network infrastructure through automated querying of public databases and registries.

## Amass Intel: Intelligence Gathering Framework

Amass Intel is part of the OWASP Amass project, specifically designed for gathering intelligence about organizations and their network infrastructure. Unlike Amass Enum which focuses on subdomain enumeration, Amass Intel concentrates on organizational intelligence.

The tool queries multiple data sources including WHOIS databases, Regional Internet Registries (RIRs), routing databases, and certificate transparency logs to build a comprehensive picture of an organization's network footprint.

Amass Intel can discover ASNs associated with an organization, IP address ranges allocated to those ASNs, and related domains and subdomains that might not be discoverable through traditional DNS enumeration.

### Key points

- Part of the OWASP Amass project focusing on organizational intelligence
- Queries authoritative sources like RIRs and routing databases
- Discovers ASNs, IP ranges, and associated domains
- Provides more reliable data than passive DNS sources alone

### Examples

Basic intelligence gathering for example.com

```text
amass intel -d example.com
```

Intelligence gathering using organization name

```text
amass intel -org 'Example Corporation'
```

Gathering information about a specific ASN

```text
amass intel -asn 12345
```

## Metabigor: Multi-Source OSINT Intelligence

Metabigor is a specialized OSINT tool that focuses on discovering network ranges and infrastructure information through multiple intelligence gathering techniques. The name combines 'Meta' (beyond) and 'Bigor' (a play on 'bigger'), reflecting its goal of finding comprehensive intelligence.

The tool searches through various public databases, routing registries, and internet registries to find IP ranges, subnets, and network blocks associated with target organizations.

Metabigor is particularly effective at discovering infrastructure that organizations might not publicly advertise, including legacy network ranges, acquired infrastructure, and subsidiary networks.

### Key points

- Specialized tool for network range and infrastructure discovery
- Queries multiple public databases and registries
- Effective at finding non-obvious or legacy infrastructure
- Can discover subsidiary and acquisition-related networks

### Examples

Network range discovery for Example Corp

```text
metabigor net -q 'Example Corp'
```

Network ranges associated with a specific ASN

```text
metabigor net -q 'AS12345'
```

## Data Sources and Methodologies

Both tools leverage multiple authoritative data sources to ensure comprehensive coverage. These include Regional Internet Registries (ARIN, RIPE, APNIC, etc.), which maintain official records of IP address allocations and ASN assignments.

They also query routing databases that contain information about how networks are connected and advertised through BGP (Border Gateway Protocol). This routing information often reveals network relationships that aren't obvious from registry data alone.

Additional sources include WHOIS databases, certificate transparency logs, DNS records, and various threat intelligence feeds that provide context about network usage and organizational relationships.

### Key points

- Regional Internet Registries provide authoritative allocation data
- BGP routing databases reveal network relationships and advertisements
- WHOIS databases provide contact and organizational information
- Certificate transparency logs reveal domain and subdomain usage

## Complementary Capabilities and Use Cases

Amass Intel and Metabigor complement each other by using different approaches and data sources. Amass Intel tends to be more comprehensive and methodical, while Metabigor is often faster and more focused on specific types of intelligence.

Using both tools together provides better coverage because they may discover different aspects of an organization's infrastructure. Some networks might be found by one tool but not the other due to differences in data sources or query methodologies.

The combination is particularly powerful for large organizations with complex infrastructure, acquisitions, or subsidiary relationships that might not be immediately obvious from a single data source.

### Key points

- Different tools use different data sources and methodologies
- Combined use provides more comprehensive coverage
- Particularly effective for complex organizational structures
- Cross-validation helps confirm findings and reduce false positives

## Practical tips

- Run both tools against the same target to maximize discovery
- Start with organization names, then drill down into specific ASNs or domains
- Pay attention to timing - some data sources update more frequently than others
- Cross-reference findings with manual WHOIS lookups for validation
- Look for patterns in discovered ranges that might indicate subnet organization
- Don't forget to check for IPv6 ranges in addition to IPv4
- Consider running tools from different geographic locations for different perspectives

## Further reading

- [OWASP Amass Project](https://owasp.org/www-project-amass/): Official documentation for the Amass project
- [Metabigor GitHub Repository](https://github.com/j3ssie/metabigor): Source code and documentation for Metabigor
- [OSINT Framework](https://osintframework.com/): Comprehensive collection of OSINT tools and resources
- [BGP Routing and Internet Infrastructure](https://www.cloudflare.com/learning/security/glossary/what-is-bgp/): Understanding how BGP routing works and why it matters for infrastructure discovery
