---
title: Google Dorking, Certificate Transparency, and Reverse WHOIS - OSINT Domain Discovery
type: lesson
summary: These three complementary OSINT techniques provide comprehensive root domain discovery without requiring premium API access, leveraging publicly available data sources to identify 
---

These three complementary OSINT techniques provide comprehensive root domain discovery without requiring premium API access, leveraging publicly available data sources to identify organizational domains through different discovery vectors.

## Google Dorking: Search Engine Intelligence

Google Dorking (also called Google Hacking) uses advanced search operators to query search engines for specific information about target organizations. For domain discovery, it leverages the vast amount of indexed content that mentions organizational domains in various contexts.

The technique works by using search operators like 'site:', 'inurl:', 'intitle:', and 'intext:' combined with organizational names, known domains, and related keywords to find mentions of domains in public documents, job postings, news articles, and other indexed content.

Google Dorking is particularly effective at finding domains mentioned in corporate communications, press releases, job descriptions, conference presentations, and other business documents that might reference internal or subsidiary domains not found through other methods.

The approach can discover domains used for specific business functions, geographic regions, or temporary campaigns that might not be obvious from automated scanning but are referenced in public content.

### Key points

- Uses search engine operators to find domain mentions in indexed content
- Effective for finding domains mentioned in corporate documents and communications
- Can discover context about domain purposes and business functions
- Completely free and doesn't require any API keys or premium access

### Examples

Find subdomains of example.com excluding the main www domain

```text
site:*.example.com -site:www.example.com
```

Find LinkedIn profiles mentioning the organization

```text
"Example Corporation" site:linkedin.com
```

Find pages mentioning the domain but not hosted on it

```text
inurl:example OR intext:"example.com" -site:example.com
```

## Certificate Transparency (CTL): SSL Certificate Intelligence

Certificate Transparency is a public logging system that records all SSL/TLS certificates issued by Certificate Authorities. This creates a searchable database of all domains that have obtained SSL certificates, including internal and non-public domains.

The system was created to detect fraudulent certificates, but it provides invaluable intelligence for security researchers. Organizations often obtain certificates for internal domains, development environments, and subsidiary domains that aren't publicly advertised but are discoverable through CT logs.

CT logs are particularly valuable because they capture domains at the time certificates are issued, providing historical data about an organization's infrastructure evolution. They often reveal domains that may no longer be active but still contain interesting infrastructure.

The technique is highly reliable because certificate issuance is an authoritative action - if a domain appears in CT logs, someone with control over that domain requested a certificate for it, indicating organizational ownership or control.

### Key points

- Searches public logs of all SSL/TLS certificates issued for domains
- Reveals internal and non-public domains that organizations secure with SSL
- Provides historical data about organizational domain usage over time
- Highly reliable data source due to the authoritative nature of certificate issuance

### Examples

Find all certificates issued for subdomains of example.com

```text
crt.sh query: %.example.com
```

Search for certificates issued to the organization by name

```text
CT search: organization name
```

Review certificate history to find discontinued or changed domains

```text
Historical CT data: 2020-2024
```

## Reverse WHOIS: Registration Intelligence

Reverse WHOIS queries domain registration databases using organizational information like company names, email addresses, phone numbers, or physical addresses to find all domains registered with that information. This reveals domains that share common registration details.

The technique is particularly effective for finding subsidiary domains, acquisition-related domains, and legacy domains that were registered using the same contact information or organizational details, even if they're not obviously related to the main business.

Reverse WHOIS can reveal historical relationships between domains, showing how an organization's domain portfolio has evolved through acquisitions, business changes, or administrative updates. It often finds domains that other techniques miss.

The approach is especially valuable for large organizations with complex corporate structures, as it can reveal domains owned by subsidiaries, holding companies, or business units that might not be obvious from company research alone.

### Key points

- Searches domain registration records using organizational contact information
- Effective for finding subsidiary, acquisition, and legacy domains
- Reveals historical relationships and organizational evolution
- Can discover domains owned by related business entities

### Examples

Find domains registered to the organization by name

```text
Reverse WHOIS: 'Example Corporation'
```

Find domains registered using organizational email addresses

```text
Email search: admin@example.com
```

Find domains registered using organizational phone numbers

```text
Phone search: +1-555-0100
```

## Complementary Capabilities and Data Coverage

These three techniques provide complementary coverage because they access different data sources and discovery vectors. Google Dorking finds domains mentioned in public content, CTL finds domains with SSL certificates, and Reverse WHOIS finds domains with shared registration information.

Each technique has different strengths and may discover domains that others miss. Google Dorking excels at finding contextual information about domain purposes, CTL is excellent for comprehensive subdomain discovery, and Reverse WHOIS is unmatched for finding related organizational domains.

The combination provides temporal coverage spanning current active domains (Google Dorking), recent certificate activity (CTL), and historical registration relationships (Reverse WHOIS), ensuring comprehensive discovery across different time periods.

Using all three techniques together provides validation and cross-referencing opportunities - domains found by multiple methods are more likely to be legitimate organizational assets, while unique findings from each method expand the total discovery scope.

### Key points

- Each technique accesses different data sources and provides unique discovery capabilities
- Combined use provides comprehensive temporal and methodological coverage
- Cross-referencing results helps validate organizational ownership
- Complementary strengths ensure no single discovery vector is missed

## Practical tips

- Start with Google Dorking using known organizational information and domain patterns to understand naming conventions and business structure
- Use specific search operators like 'site:' and 'inurl:' to find domain mentions in job postings, press releases, and corporate communications
- Search Certificate Transparency logs using both exact domain matches and wildcard searches to find all certificate-protected domains
- Try multiple variations of organization names in Reverse WHOIS searches, including abbreviations, legal entity names, and historical company names
- Cross-reference findings between techniques - domains found by multiple methods are more likely to be legitimate organizational assets
- Pay attention to domain registration dates and certificate issuance dates to understand organizational changes and acquisitions
- Use domain validation techniques like WHOIS lookups and website content analysis to confirm organizational ownership of discovered domains

## Further reading

- [Google Search Operators Guide](https://support.google.com/websearch/answer/2466433): Official Google documentation for advanced search operators and techniques
- [Certificate Transparency - crt.sh](https://crt.sh/): Popular certificate transparency log search interface for domain discovery
- [WHOIS Database Search](https://whois.net/): Domain registration information lookup and reverse WHOIS search capabilities
- [DomainTools Reverse WHOIS](https://reversewhois.domaintools.com/): Professional reverse WHOIS search tool for finding related domains
- [Google Hacking Database (GHDB)](https://www.exploit-db.com/google-hacking-database): Collection of Google search operators for security research and information gathering
- [OSINT Framework - Domain Research](https://osintframework.com/): Comprehensive collection of domain research and OSINT tools
