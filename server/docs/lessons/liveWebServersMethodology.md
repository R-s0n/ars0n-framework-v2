---
title: Network Infrastructure Discovery - From IP Ranges to Live Web Servers
type: lesson
summary: This phase of the bug bounty methodology focuses on converting discovered network ranges into actionable targets by identifying live web services running on the organization's infr
---

This phase of the bug bounty methodology focuses on converting discovered network ranges into actionable targets by identifying live web services running on the organization's infrastructure. This bridges the gap between network reconnaissance and target identification.

## Understanding Network Infrastructure Discovery

Network Infrastructure Discovery is a critical phase in the bug bounty methodology that comes after ASN and network range discovery. While the previous phase identified which IP ranges belong to the organization, this phase determines what's actually running on those IP addresses.

This phase is essential because organizations often have web services, APIs, admin panels, and applications running on their internal infrastructure that aren't discoverable through domain-based reconnaissance. These services might include development environments, staging servers, admin interfaces, monitoring dashboards, or legacy applications.

The goal is to systematically scan the discovered network ranges to identify live hosts and then determine which of those hosts are running web services that could be potential bug bounty targets. This process transforms abstract IP ranges into concrete, testable targets.

## Methodology Position and Objectives

We're in the 'Network Infrastructure Discovery' phase, which sits between 'ASN/Network Range Discovery' and 'Target Selection/Vulnerability Assessment'. At this point, we have IP ranges but need to find actual services running on those ranges.

Our primary objective is to discover live web servers, APIs, and other HTTP/HTTPS services running on IP addresses within the organization's network ranges. These services represent potential bug bounty targets that might not be discoverable through traditional domain enumeration.

Secondary objectives include gathering initial metadata about discovered services (technologies, server headers, response characteristics) and identifying potentially high-value targets such as admin interfaces, development environments, or services with unusual configurations.

The output of this phase should be a comprehensive list of live web servers with URLs, IP addresses, ports, and basic metadata that can be used for further vulnerability assessment and testing.

## What We're Looking For

**Administrative Interfaces**: Admin panels, configuration interfaces, and management consoles that might have weak authentication or expose sensitive functionality.

**Development and Staging Environments**: Test servers, development environments, and staging applications that often have relaxed security controls and might contain debugging information or test data.

**Legacy Applications**: Older web applications that might be running outdated software versions with known vulnerabilities or security misconfigurations.

**Internal APIs and Services**: REST APIs, GraphQL endpoints, microservices, and other programmatic interfaces that might lack proper authentication or authorization controls.

**Monitoring and Infrastructure Tools**: Dashboards, monitoring interfaces, CI/CD pipelines, and infrastructure management tools that might expose sensitive information about the organization's setup.

## Strategic Value in Bug Bounty Hunting

This phase often uncovers the highest-value targets in bug bounty programs because internal infrastructure services frequently have different security models than public-facing applications. Many organizations focus their security efforts on public websites while internal services may have weaker controls.

Services discovered through this method are often not included in traditional security testing or penetration tests, making them more likely to contain undiscovered vulnerabilities. They may also have been forgotten or poorly maintained, leading to security issues.

The systematic nature of this approach ensures comprehensive coverage of the organization's attack surface, reducing the likelihood of missing important targets that could lead to significant vulnerabilities.

This methodology can reveal the organization's technology stack, internal architecture, and security practices, providing valuable context for further testing and helping prioritize the most promising targets.

## Practical tips

- Always ensure you have proper authorization before scanning any IP ranges, especially those that might belong to third parties - review your program scope carefully
- Use rate limiting (start with 10-50 requests/second) and respectful scanning practices to avoid overwhelming target infrastructure or triggering WAFs
- Pay special attention to non-standard ports like 8080, 8443, 3000, 4000, 5000, 9000 - these often host internal services, admin panels, or development environments
- Document the context and location of discovered services - internal services might have different security expectations and disclosure processes
- Look for services that return unusual status codes (403, 401, 500) or interesting headers (X-Powered-By, Server) that might indicate custom applications or misconfigurations
- Use tools like Shodan (shodan.io) and Censys (censys.io) to cross-reference your findings with known internet-wide scan data
- Consider using VPN services or scanning from different geographic locations if certain services appear to be geo-blocked

## Further reading

- [OWASP Testing Guide - Infrastructure Security Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/): Comprehensive guide on testing network infrastructure and deployment configurations
- [Shodan Search Engine](https://www.shodan.io/): Search engine for internet-connected devices - useful for cross-referencing discovered services
- [Censys Internet Search](https://censys.io/): Internet-wide scanning platform for discovering and analyzing internet infrastructure
- [Bug Bounty Methodology v4 by @jhaddix](https://github.com/jhaddix/tbhm): Comprehensive bug bounty methodology including network reconnaissance techniques
- [Internal Network Penetration Testing](https://book.hacktricks.xyz/generic-methodologies-and-resources/pentesting-network): HackTricks guide on network penetration testing methodologies and techniques
