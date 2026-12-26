---
title: ASNs and Network Ranges in Bug Bounty Hunting
type: lesson
summary: Autonomous System Numbers (ASNs) and network ranges are fundamental concepts in internet infrastructure that provide crucial intelligence for bug bounty hunters seeking to understa
---

Autonomous System Numbers (ASNs) and network ranges are fundamental concepts in internet infrastructure that provide crucial intelligence for bug bounty hunters seeking to understand an organization's complete attack surface.

## Understanding Autonomous System Numbers (ASNs)

An Autonomous System Number (ASN) is a unique identifier assigned to networks that operate under a single administrative domain. Think of it as a 'license plate' for networks on the internet.

ASNs are assigned by Regional Internet Registries (RIRs) and are used in Border Gateway Protocol (BGP) routing to determine how traffic flows between different networks on the internet.

For bug bounty hunters, ASNs are valuable because they provide authoritative information about which IP address ranges belong to which organizations. This is often more reliable than WHOIS data for individual IP addresses.

### Key points

- ASNs are globally unique identifiers for networks
- They are assigned by Regional Internet Registries (ARIN, RIPE, APNIC, etc.)
- ASNs are used in BGP routing to connect networks
- Organizations can own multiple ASNs for different purposes or regions

### Examples

Google's primary ASN

```text
AS15169 - Google LLC
```

Meta's (formerly Facebook) primary ASN

```text
AS32934 - Facebook, Inc.
```

Microsoft's primary ASN

```text
AS8075 - Microsoft Corporation
```

## Network Ranges and CIDR Notation

Network ranges define blocks of IP addresses that belong to an organization. These ranges are typically expressed in CIDR (Classless Inter-Domain Routing) notation, which specifies both the network address and the number of bits used for the network portion.

For example, 192.168.1.0/24 represents a network with 256 IP addresses (192.168.1.0 through 192.168.1.255), where the first 24 bits identify the network and the last 8 bits identify individual hosts.

Organizations may own multiple network ranges of different sizes, depending on their infrastructure needs. Large organizations often have Class A or Class B networks, while smaller organizations might have smaller ranges.

### Key points

- CIDR notation expresses both network address and subnet mask
- The /X notation indicates how many bits are used for the network portion
- Larger organizations typically have larger network ranges
- Network ranges can be subdivided into smaller subnets

### Examples

Google's public DNS network range (256 addresses)

```text
8.8.8.0/24
```

Facebook network range (65,536 addresses)

```text
157.240.0.0/16
```

Microsoft Azure cloud network (16,777,216 addresses)

```text
20.0.0.0/8
```

## Why ASNs and Network Ranges Matter for Bug Bounty Hunting

Understanding ASNs and network ranges is crucial for bug bounty hunters because it reveals the complete attack surface of an organization, not just their public-facing domains.

Many organizations have internal services, development environments, admin panels, and legacy systems running on their network ranges that aren't linked from public websites or indexed by search engines.

These 'hidden' assets often have weaker security controls because they were intended for internal use only, making them prime targets for security researchers.

By mapping an organization's complete network footprint, bug bounty hunters can discover assets that competitors might miss, leading to unique findings and higher bounty payouts.

### Key points

- Network ranges reveal assets beyond public-facing domains
- Internal services often have weaker security controls
- Comprehensive network mapping leads to unique target discovery
- ASN data provides authoritative ownership information

## Regional Internet Registries and Data Sources

Regional Internet Registries (RIRs) are organizations responsible for allocating IP addresses and ASNs within specific geographic regions. Understanding these organizations helps bug bounty hunters know where to find authoritative information.

The five RIRs are: ARIN (North America), RIPE NCC (Europe and Middle East), APNIC (Asia-Pacific), LACNIC (Latin America and Caribbean), and AFRINIC (Africa).

Each RIR maintains databases of IP address allocations and ASN assignments that can be queried to find information about network ownership.

### Key points

- ARIN covers North America
- RIPE NCC covers Europe, Middle East, and parts of Central Asia
- APNIC covers Asia-Pacific region
- LACNIC covers Latin America and Caribbean
- AFRINIC covers Africa

## Practical tips

- Use multiple ASN lookup tools to cross-reference your findings
- Look for patterns in ASN assignments that might reveal subsidiary relationships
- Pay attention to the age of ASN assignments - older ASNs often have more interesting legacy infrastructure
- Consider geographical distribution - multinational companies often have ASNs in multiple regions
- Don't ignore small network ranges - they sometimes contain the most interesting assets
- Remember that organizations can lease IP space from other providers, so ownership isn't always straightforward

## Further reading

- [ARIN WHOIS Database](https://whois.arin.net/): North American registry for IP addresses and ASNs
- [RIPE Database](https://apps.db.ripe.net/db-web-ui/): European registry for IP addresses and ASNs
- [BGP Toolkit](https://bgp.tools/): Tools for analyzing BGP routing and ASN information
