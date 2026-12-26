---
title: Premium API Tools - SecurityTrails, GitHub Recon, Shodan, and Censys
type: lesson
summary: Understanding the unique capabilities, data sources, and intelligence value of each premium API service enables strategic selection and effective utilization of these powerful reco
---

Understanding the unique capabilities, data sources, and intelligence value of each premium API service enables strategic selection and effective utilization of these powerful reconnaissance tools for comprehensive domain and infrastructure discovery.

## SecurityTrails: DNS and Domain Intelligence Platform

SecurityTrails maintains one of the world's largest databases of DNS records and domain intelligence, providing historical and current information about domain configurations, DNS changes, and organizational relationships that extends far beyond standard DNS queries.

The platform tracks DNS record changes over time, providing historical views of how domains have been configured, which hosting providers they've used, and how their infrastructure has evolved. This historical perspective is invaluable for understanding organizational changes and discovering legacy infrastructure.

SecurityTrails API provides comprehensive domain discovery capabilities including associated domains, subdomains, DNS records, WHOIS history, and SSL certificate information, along with confidence scores and data source attribution that helps validate findings.

The service excels at discovering domain relationships, including domains that share DNS infrastructure, hosting providers, or administrative contacts, often revealing subsidiary relationships or shared management that indicates organizational connections.

### Key points

- Massive historical DNS database spanning multiple years
- Domain relationship mapping and infrastructure correlation
- SSL certificate tracking and subdomain discovery
- WHOIS history and contact information analysis

### Examples

Find domains associated with the target through shared infrastructure

```text
GET /v1/domain/{domain}/associated
```

Historical DNS records showing infrastructure changes over time

```text
GET /v1/history/{domain}/dns/{record_type}
```

Comprehensive subdomain discovery with confidence scoring

```text
GET /v1/domain/{domain}/subdomains
```

## GitHub Recon: Code Repository Intelligence Mining

GitHub Recon leverages the vast amount of organizational information inadvertently exposed in public code repositories, configuration files, documentation, and development artifacts that developers upload to public repositories.

The technique searches through millions of repositories for organizational mentions, domain references, API endpoints, internal service names, and infrastructure details that might not be discoverable through traditional domain enumeration techniques.

GitHub repositories often contain configuration files, deployment scripts, API documentation, and development artifacts that reference internal domains, staging environments, development servers, and API endpoints that aren't linked from public websites.

This intelligence source is particularly valuable because it provides context about how domains and infrastructure are used, what technologies are deployed, and what internal architecture looks like, often revealing development and testing environments with relaxed security controls.

### Key points

- Searches millions of public repositories for organizational references
- Discovers internal domains and infrastructure mentioned in code
- Finds API endpoints, service names, and configuration details
- Provides context about technology stack and internal architecture

### Examples

Find configuration files mentioning organizational domains

```text
filename:config "example.com"
```

Search for internal or staging environment references

```text
"Example Corp" AND "internal" OR "staging"
```

Find API documentation or configuration files

```text
path:api "example" filetype:json
```

## Shodan: Internet-Connected Device and Service Discovery

Shodan continuously scans the internet for connected devices and services, maintaining a searchable database of everything from web servers and IoT devices to industrial control systems and network infrastructure, providing comprehensive visibility into an organization's internet-facing assets.

The platform provides detailed information about discovered services including software versions, configuration details, security certificates, and banner information that can reveal vulnerabilities, misconfigurations, or interesting services that might not be discoverable through domain-based reconnaissance.

Shodan's search capabilities allow for sophisticated queries based on organization names, IP ranges, SSL certificate details, and service characteristics, often revealing infrastructure that organizations didn't intend to expose publicly.

The service is particularly valuable for discovering IoT devices, industrial systems, development servers, administrative interfaces, and other services that might be forgotten or inadequately secured but still accessible from the internet.

### Key points

- Internet-wide scanning of all connected devices and services
- Detailed service information including versions and configurations
- IoT device and industrial system discovery
- Administrative interface and development server identification

### Examples

Find all devices and services associated with the organization

```text
org:"Example Corporation"
```

Find services using SSL certificates for organizational domains

```text
ssl:"example.com"
```

Find administrative interfaces belonging to the organization

```text
http.title:"admin" org:"Example Corp"
```

## Censys: Certificate and Infrastructure Intelligence

Censys performs regular internet-wide scans and maintains comprehensive databases of SSL certificates, network services, and device fingerprints, providing detailed intelligence about organizational infrastructure and security posture.

The platform's certificate transparency data goes beyond basic CT log searches, providing enhanced search capabilities, historical tracking, and correlation features that can reveal organizational domain patterns and infrastructure relationships.

Censys provides detailed host information including open ports, running services, software versions, and security configurations, often revealing vulnerabilities, misconfigurations, or interesting services associated with organizational IP ranges.

The service excels at infrastructure analysis and security posture assessment, providing insights into how organizations configure their internet-facing services, what technologies they use, and what potential security issues might exist in their exposed infrastructure.

### Key points

- Enhanced certificate transparency search and analysis
- Comprehensive host and service fingerprinting
- Internet-wide scanning with detailed service information
- Security posture analysis and vulnerability identification

### Examples

Find trusted certificates issued for organizational domains

```text
names: example.com and tags: trusted
```

Find web services mentioning the organization

```text
services.http.response.body: "Example Corp"
```

Find infrastructure within organizational ASNs

```text
autonomous_system.organization: "Example Corporation"
```

## Practical tips

- Use SecurityTrails for comprehensive domain relationship mapping and historical DNS analysis - particularly valuable for understanding organizational infrastructure evolution
- Leverage GitHub Recon to find internal domain references, API endpoints, and development environment details that developers have inadvertently exposed in public repositories
- Use Shodan for discovering internet-facing devices, administrative interfaces, and services that might not be linked from organizational websites
- Employ Censys for detailed certificate analysis and infrastructure security assessment to understand organizational security posture and technology usage
- Cross-reference findings between services to validate organizational ownership and identify the most reliable intelligence
- Pay attention to confidence scores and data source information provided by each service to prioritize follow-up investigation
- Use organizational identifiers consistently across services (exact company names, domain formats) to ensure comprehensive coverage

## Further reading

- [SecurityTrails API Reference](https://docs.securitytrails.com/reference): Complete API documentation and examples for SecurityTrails domain intelligence
- [GitHub Advanced Search Syntax](https://docs.github.com/en/search-github/getting-started-with-searching-on-github/understanding-the-search-syntax): Comprehensive guide to GitHub's search operators and syntax for code discovery
- [Shodan Search Guide](https://help.shodan.io/the-basics/search-query-fundamentals): Complete guide to Shodan search operators and techniques for infrastructure discovery
- [Censys Search Tutorial](https://support.censys.io/hc/en-us/articles/360038761891-Censys-Search-Language): Documentation for Censys search language and advanced query techniques
- [API Integration Best Practices](https://owasp.org/www-project-api-security/): OWASP guidelines for secure API integration and data handling
