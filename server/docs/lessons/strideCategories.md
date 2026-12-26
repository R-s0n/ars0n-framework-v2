---
title: STRIDE Categories - Systematic Threat Identification
type: lesson
summary: Each STRIDE category represents a distinct class of security threats targeting different security properties.
---

Each STRIDE category represents a distinct class of security threats targeting different security properties. Understanding how to apply each category systematically reveals vulnerabilities across the complete attack surface.

## Spoofing: Attacking Authentication and Identity

Spoofing threats target authentication mechanisms by attempting to impersonate legitimate users, services, or systems. Attackers aim to present false credentials or identity claims to gain unauthorized access to systems or data.

When analyzing spoofing threats, examine all authentication mechanisms: user login flows, API authentication, service-to-service authentication, SSO integrations, and cryptographic verification. Ask: Can an attacker create or obtain credentials for another identity?

Common spoofing vulnerabilities include: weak password policies enabling credential guessing, session token prediction or brute-forcing, JWT token manipulation, cookie theft through XSS, credential stuffing against accounts without MFA, and authentication bypass through logic flaws.

Cloud-specific spoofing threats: stolen IAM access keys, compromised service account credentials, metadata service abuse (SSRF to obtain cloud credentials), assumed role exploitation, and federated authentication vulnerabilities.

### Key points

- Spoofing targets authentication and identity verification mechanisms
- Examine all credential types: passwords, tokens, cookies, API keys, certificates
- Look for weak authentication, predictable identifiers, and credential theft opportunities
- Cloud spoofing often involves IAM credentials and service account compromise

### Examples

Threat: Attacker modifies JWT claims to escalate privileges without signature verification failing

```text
Mechanism: JWT token validation, Object: User session
```

Threat: API keys exposed in GitHub repositories enable attacker to impersonate legitimate services

```text
Mechanism: API key authentication, Object: Service account
```

## Tampering: Attacking Data Integrity

Tampering threats target data integrity by attempting to modify data in unauthorized ways. Attackers aim to change data in transit, data at rest, application state, or system configurations to achieve their objectives.

When analyzing tampering threats, examine all data processing mechanisms: input validation, API parameter handling, database operations, file modifications, and configuration management. Ask: Can an attacker modify data they shouldn't be able to change?

Common tampering vulnerabilities include: insufficient input validation allowing injection attacks, client-side controls that can be bypassed, API parameter tampering to modify other users' data, insecure deserialization, and IDOR vulnerabilities enabling unauthorized data modification.

Cloud-specific tampering threats: S3 bucket policy modification, IAM policy tampering, CloudFormation template injection, Lambda function code modification, security group rule changes, and container image tampering.

### Key points

- Tampering targets data integrity in transit, at rest, and in processing
- Examine input validation, parameter handling, and data modification operations
- Look for client-side controls, injection points, and insecure deserialization
- Cloud tampering often involves policy modifications and configuration changes

### Examples

Threat: Attacker modifies price parameter in checkout API to reduce payment amount

```text
Mechanism: API parameter processing, Object: Order total
```

Threat: Misconfigured bucket policy allows attacker to overwrite legitimate files with malicious content

```text
Mechanism: S3 bucket access, Object: Static website content
```

## Repudiation: Attacking Accountability and Non-Repudiation

Repudiation threats target logging and accountability mechanisms. Attackers aim to perform actions without leaving evidence or to deny their involvement in malicious activities by manipulating or avoiding audit systems.

When analyzing repudiation threats, examine all logging and audit mechanisms: authentication logs, transaction records, audit trails, access logs, and cryptographic signatures. Ask: Can an attacker perform actions without being logged or manipulate logs after the fact?

Common repudiation vulnerabilities include: missing audit logs for critical operations, insufficient log detail preventing incident investigation, log injection vulnerabilities allowing attackers to forge entries, lack of log integrity protection, and missing timestamps or user attribution.

Cloud-specific repudiation threats: disabled CloudTrail logging, CloudWatch log deletion, lack of log aggregation allowing evidence destruction, missing S3 access logging, and insufficient IAM activity auditing.

### Key points

- Repudiation targets logging, audit trails, and accountability mechanisms
- Examine what gets logged, log integrity protections, and evidence preservation
- Look for missing logs on critical operations and log manipulation opportunities
- Cloud repudiation often involves disabling platform logging services

### Examples

Threat: Administrative interface lacks logging for privilege changes, enabling untraceable privilege escalation

```text
Mechanism: Admin action logging, Object: Audit trail
```

Threat: Attacker disables CloudTrail logging before performing malicious actions, preventing incident detection

```text
Mechanism: CloudTrail configuration, Object: AWS activity logs
```

## Information Disclosure: Attacking Confidentiality

Information Disclosure threats target data confidentiality by attempting to access information without authorization. This category is particularly valuable for bug bounty hunting as it includes both technical vulnerabilities and OSINT findings.

When analyzing information disclosure, examine all data access mechanisms: API responses, error messages, directory structures, public repositories, verbose responses, and OSINT sources. Ask: Can an attacker access information they shouldn't have access to?

Common information disclosure vulnerabilities include: excessive API data exposure, verbose error messages revealing system details, directory traversal, IDOR allowing access to other users' data, missing access controls, exposed admin interfaces, leaked credentials in GitHub, and sensitive data in public S3 buckets.

Cloud-specific information disclosure: publicly accessible S3 buckets, overly permissive IAM policies, exposed AWS credentials, metadata service information leakage, CloudFormation outputs revealing infrastructure details, and unsecured snapshots or backups.

### Key points

- Information disclosure targets data confidentiality and unauthorized access
- Examine API responses, error messages, file access, and OSINT sources
- Look for excessive data exposure, missing access controls, and public leaks
- Cloud information disclosure often involves misconfigured storage and permissions

### Examples

Threat: API returns all user data without filtering based on requester permissions, exposing other users' PII

```text
Mechanism: User profile API, Object: User personal data
```

Threat: Development credentials committed to public repository enable full AWS account access

```text
Mechanism: GitHub repository scanning, Object: AWS credentials
```

## Denial of Service: Attacking Availability

Denial of Service threats target system availability by attempting to make resources unavailable to legitimate users. While traditional DoS is often out of scope, application-level DoS and resource exhaustion are valid bug bounty findings.

When analyzing DoS threats, examine resource management mechanisms: rate limiting, resource quotas, algorithmic complexity, connection limits, and processing efficiency. Ask: Can an attacker consume resources to deny service to others?

Common DoS vulnerabilities include: missing rate limiting on expensive operations, algorithmic complexity attacks (ReDoS, billion laughs), resource exhaustion through large uploads, connection exhaustion, cache poisoning, and account lockout abuse.

Cloud-specific DoS threats: Lambda function timeout abuse, API Gateway throttle limit bypass, cost amplification attacks (forcing expensive cloud operations), serverless cold start exploitation, and storage quota exhaustion.

### Key points

- DoS targets availability through resource exhaustion or system disruption
- Examine rate limiting, resource quotas, and algorithmic efficiency
- Look for expensive operations without limits and complexity attacks
- Cloud DoS can involve cost amplification and serverless abuse

### Examples

Threat: Regex-based search without timeout allows ReDoS attack causing database CPU exhaustion

```text
Mechanism: Search functionality, Object: Database resources
```

Threat: Attacker triggers processing of huge images repeatedly, causing massive Lambda costs

```text
Mechanism: Image processing Lambda, Object: AWS bill
```

## Elevation of Privilege: Attacking Authorization

Elevation of Privilege threats target authorization mechanisms by attempting to gain access or permissions beyond what's intended. This category often yields the highest-impact bug bounty findings as it enables attackers to access administrative functions or sensitive operations.

When analyzing privilege escalation, examine all authorization checks: role-based access control, permission validation, API authorization, administrative interface access, and trust boundaries. Ask: Can an attacker perform operations intended only for higher-privileged users?

Common privilege escalation vulnerabilities include: missing authorization checks on admin endpoints, IDOR allowing access to other users' resources, horizontal and vertical privilege escalation, insecure direct object references, mass assignment vulnerabilities, and authorization bypass through parameter manipulation.

Cloud-specific privilege escalation: IAM role assumption vulnerabilities, privilege escalation through service-linked roles, Lambda function permission abuse, overly permissive resource policies, and container escape to host access.

### Key points

- Elevation of privilege targets authorization and access control mechanisms
- Examine role checks, permission validation, and administrative access
- Look for missing authorization checks and parameter-based privilege escalation
- Cloud privilege escalation often involves IAM roles and resource policies

### Examples

Threat: Admin endpoints verify authentication but not authorization, allowing regular users to perform admin actions

```text
Mechanism: Admin API endpoints, Object: Admin functions
```

Threat: Lambda function can assume any role in account, enabling privilege escalation to admin access

```text
Mechanism: IAM role assumption, Object: Privileged AWS role
```

## Practical tips

- Work through one STRIDE category at a time against each critical mechanism to ensure systematic coverage
- Start with Information Disclosure and Elevation of Privilege as these often yield the highest-impact findings
- Combine categories in attack chains: spoofing credentials might enable information disclosure which reveals data for tampering attacks
- Document even mitigated threats to demonstrate understanding and identify partial protections that might be bypassable
- For each threat, be specific about the mechanism being exploited and the object being targeted
- Pay special attention to authorization checks (EoP) and data access controls (Information Disclosure) as these are commonly flawed
- Use OSINT findings to feed multiple STRIDE categories: exposed credentials enable spoofing, infrastructure details aid DoS, leaked data shows information disclosure
- For cloud applications, each STRIDE category has cloud-specific manifestations - don't forget IAM, storage, and managed service threats

## Further reading

- [STRIDE Threat Examples](https://docs.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats): Microsoft's comprehensive list of example threats for each STRIDE category
- [OWASP Top 10](https://owasp.org/www-project-top-ten/): Map STRIDE categories to OWASP Top 10 vulnerabilities for practical testing guidance
