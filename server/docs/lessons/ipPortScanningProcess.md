---
title: IP/Port Scanning - Technical Deep Dive into Live Service Discovery
type: lesson
summary: Understanding the technical process of how IP/Port scanning systematically converts network ranges into live web servers, including the two-phase approach of host discovery followe
---

Understanding the technical process of how IP/Port scanning systematically converts network ranges into live web servers, including the two-phase approach of host discovery followed by service enumeration.

## Two-Phase Scanning Methodology

The IP/Port scanning process uses a two-phase approach to efficiently discover live web servers. Phase 1 focuses on host discovery - identifying which IP addresses in the network ranges are actually alive and responding. Phase 2 focuses on service enumeration - determining which live hosts are running web services.

This two-phase approach is much more efficient than trying to scan all possible web ports on all possible IP addresses. By first identifying live hosts, we can focus our more intensive service scanning on targets that are actually responsive.

Phase 1 uses TCP connect probes on common service ports (80, 443, 22, 21, 25, 53, etc.) to quickly determine host liveness. If any port responds, the host is marked as live. Phase 2 then performs detailed scanning of web-specific ports only on the live hosts.

The process is designed to be respectful and efficient, using concurrency controls, timeouts, and rate limiting to avoid overwhelming target infrastructure while still providing comprehensive coverage.

## Phase 1: Host Discovery Process

Host discovery begins by parsing the consolidated network ranges (CIDR blocks) and generating all possible IP addresses within those ranges. For large networks, the system limits scanning to prevent memory issues and ensure reasonable scan times.

Each IP address is probed using TCP connect attempts on a carefully selected list of common service ports: 80 (HTTP), 443 (HTTPS), 22 (SSH), 21 (FTP), 25 (SMTP), 53 (DNS), 110 (POP3), 995 (POP3S), 993 (IMAPS), and 143 (IMAP).

The system uses concurrent goroutines with semaphore-based rate limiting to control the number of simultaneous connection attempts. Each probe has a 1-second timeout to quickly identify responsive hosts without waiting too long for unresponsive ones.

When any port on a host responds, the IP address is marked as live and stored in the database along with the network range it belongs to. This creates an inventory of responsive hosts for the next phase.

## Phase 2: Web Service Discovery

Once live hosts are identified, the system performs targeted port scanning specifically for web services. It scans a comprehensive list of web-related ports: 80, 443, 8080, 8443, 8000, 8001, 3000, 3001, 4000, 4001, 5000, 5001, 7000, 7001, 9000, 9001, and many others.

For each open port discovered, the system attempts both HTTP and HTTPS connections to determine if a web service is running. It uses a custom HTTP client with TLS verification disabled to handle self-signed certificates and development environments.

When a web service responds, the system extracts comprehensive metadata including HTTP status code, response time, server headers, page title, content length, and attempts to identify technologies based on headers and response characteristics.

All discovered web servers are stored with their complete metadata, creating a comprehensive inventory of live web services across the organization's network infrastructure.

## Technical Implementation Details

**Concurrency Control**: The system uses semaphores to limit concurrent operations - typically 50 concurrent IP probes and 20 concurrent port scans per IP to balance speed with resource usage and target respect.

**Rate Limiting**: Built-in delays and connection limits ensure the scanning doesn't overwhelm target infrastructure or trigger security monitoring systems.

**Timeout Management**: Each phase uses appropriate timeouts - 1 second for host discovery probes, 1 second for port scans, and 5 seconds for HTTP requests to gather metadata.

**Error Handling**: The system gracefully handles network errors, timeouts, and connection refused responses, ensuring that scanning continues even when individual probes fail.

**Database Integration**: All results are stored in real-time, allowing for progress monitoring and ensuring that partial results are preserved even if scanning is interrupted.

## Output and Results Processing

The scanning process produces several types of valuable output: discovered live IP addresses with their associated network ranges, live web servers with complete URLs and metadata, and scan statistics including total hosts scanned, live hosts found, and web services discovered.

Each discovered web server includes the full URL, IP address, port, protocol (HTTP/HTTPS), HTTP status code, page title, server header information, detected technologies, response time, and content length.

The results are automatically integrated into the framework's attack surface consolidation process, making discovered services available for further analysis, vulnerability assessment, and potential addition to scope targets.

Scan progress is tracked in real-time, providing visibility into the number of network ranges processed, IP addresses scanned, live hosts discovered, and web services found.

## Practical tips

- Monitor scan progress through the results interface to understand the scope and effectiveness of the scan - large networks can take hours to complete
- Pay attention to non-standard ports (8080, 8443, 3000, 4000, 5000, 9000, 10000) - services on unusual ports often represent internal or development systems
- Look for patterns in discovered services that might indicate specific technologies (multiple Tomcat servers, Jenkins instances, etc.) or similar architectures
- Use the metadata to prioritize targets - look for interesting server headers (X-Powered-By: PHP/7.2.34), unusual status codes (403, 401), or revealing titles ('Admin Panel', 'Jenkins', 'Grafana')
- Consider the response times and service characteristics when identifying potentially high-value targets - slow responses might indicate complex applications
- Use tools like masscan or RustScan for initial port discovery if you need faster scanning, then use the framework for web service identification
- Cross-reference discovered services with CVE databases and exploit-db.com to identify known vulnerabilities in specific versions

## Further reading

- [Nmap Port Scanning Techniques](https://nmap.org/book/man-port-scanning-techniques.html): Comprehensive guide to port scanning techniques and methodologies
- [masscan - Fast Port Scanner](https://github.com/robertdavidgraham/masscan): High-speed port scanner capable of scanning the entire internet quickly
- [RustScan - Modern Port Scanner](https://github.com/RustScan/RustScan): Fast, modern port scanner with scripting capabilities
- [Common Ports List - SpeedGuide](https://www.speedguide.net/ports.php): Comprehensive database of TCP and UDP port assignments
- [Web Application Firewalls (WAF) Bypass Techniques](https://github.com/0xInfection/Awesome-WAF): Collection of WAF bypass techniques and tools for when scanning triggers security measures
- [TCP Connect Scan Deep Dive](https://nmap.org/book/scan-methods-connect-scan.html): Technical details about TCP connect scanning methodology and advantages
