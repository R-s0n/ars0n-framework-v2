---
title: Preparing for STRIDE - Documenting Application Intelligence
type: lesson
summary: Effective STRIDE threat modeling requires comprehensive application understanding.
---

Effective STRIDE threat modeling requires comprehensive application understanding. By systematically documenting questions, mechanisms, objects, and security controls, you create the foundation needed to identify meaningful threats and exploitation paths.

## Application Questions: Understanding Business Context

Application questions establish foundational understanding of the target's business purpose, user base, data sensitivity, and architectural patterns. Start by identifying what the application does, who uses it, what data it processes, and why it matters to the organization.

Critical questions to answer include: What is the primary business function? Who are the different user roles and what privileges do they have? What sensitive data does the application handle? What are the authentication and authorization models? What external systems or APIs does it integrate with?

For bug bounty purposes, focus particularly on questions that reveal high-impact attack surfaces: financial transactions, personal identifiable information (PII), administrative functions, inter-system communications, and privileged operations.

Cloud infrastructure and OSINT considerations should be integrated into your questions: What cloud services are used? What information is publicly available about the infrastructure? What credentials or keys might be exposed? What employee information is available that might enable social engineering?

### Key points

- Application questions establish business context and identify high-value targets
- Focus on data sensitivity, user privileges, and critical business functions
- Include cloud services, third-party integrations, and OSINT considerations
- Questions guide where to focus detailed mechanism and object documentation

## Mechanisms: Identifying Application Behaviors

Mechanisms are specific application behaviors or operations that process data, enforce security policies, or perform business functions. Examples include user login flows, password reset processes, API request handling, data validation routines, and session management.

Each mechanism represents a potential attack surface. Document the mechanism's purpose, what inputs it accepts, what outputs it produces, what data it accesses, and what security decisions it makes. This detail enables precise threat identification.

Prioritize mechanisms that cross security boundaries: authentication and authorization checks, data serialization and deserialization, inter-service communication, privilege changes, and external data processing. These boundary-crossing mechanisms often contain the most significant vulnerabilities.

For modern applications, include cloud-specific mechanisms: serverless function invocations, container orchestration operations, S3 bucket access patterns, IAM credential handling, API gateway routing, and managed service interactions. Cloud mechanisms have unique threat characteristics.

### Key points

- Mechanisms are specific application behaviors that represent attack surfaces
- Document inputs, outputs, data access, and security decisions for each mechanism
- Prioritize mechanisms that cross security boundaries or handle sensitive operations
- Include cloud-specific mechanisms with their unique threat characteristics

### Examples

Validates JWT tokens, checks expiration, verifies signature, extracts user claims

```text
Authentication Mechanism: OAuth2 token validation
```

Adds tenant_id filter to database queries to enforce data isolation

```text
Data Access Mechanism: Multi-tenant query filtering
```

Generates temporary URLs with limited permissions for direct S3 access

```text
Cloud Mechanism: S3 pre-signed URL generation
```

## Notable Objects: Cataloging Attack Targets

Notable objects are data structures, resources, or entities that attackers might want to access, modify, or control. Examples include user accounts, API tokens, session identifiers, database records, configuration files, and cloud resources.

For each object, document its structure, what sensitive information it contains, who should have access to it, and what operations can be performed on it. Understanding object details helps you craft precise threat scenarios about what attackers might target.

Objects become the 'target' in threat modeling scenarios. When documenting a threat, you'll often identify which object is being compromised. This specificity helps evaluate impact and prioritize findings based on object sensitivity.

Cloud environments introduce important object types: IAM roles and policies, security groups, encryption keys, container images, secrets in secret managers, CloudFormation templates, and API gateway configurations. These objects control access and security posture.

### Key points

- Notable objects are the targets that attackers want to access or manipulate
- Document structure, sensitive data, access controls, and available operations
- Objects link threat scenarios to specific impact (what gets compromised)
- Cloud objects like IAM roles and security groups are critical attack targets

### Examples

Primary user entity with authentication credentials and authorization data

```text
User Object: { id, email, role, permissions[], password_hash }
```

Bearer token for API authentication with defined permission scopes

```text
API Token Object: { token_id, user_id, scopes[], expiration }
```

AWS IAM role defining service permissions and trust relationships

```text
IAM Role Object: { role_name, trust_policy, permission_policies[] }
```

## Security Controls: Mapping Defensive Measures

Security controls are the defensive mechanisms that protect against threats: authentication systems, authorization checks, input validation, encryption, rate limiting, logging, monitoring, and security headers. Cataloging controls reveals what protections exist and where gaps might occur.

For each control, document what it protects against, how it's implemented, what assumptions it makes, and what its limitations are. Understanding control boundaries and assumptions often reveals bypass opportunities.

When documenting threats, you'll map which security controls affect each threat and how. This mapping identifies whether threats are fully mitigated, partially protected, or completely unprotected, enabling risk-based prioritization.

Cloud security controls include both application-level protections and platform-provided security: WAF rules, CloudTrail logging, VPC security groups, encryption at rest, IAM permission boundaries, and resource policies. Understanding the shared responsibility model is critical.

### Key points

- Security controls are defensive measures that mitigate threats
- Document what each control protects, its implementation, and limitations
- Map controls to threats to identify gaps and bypass opportunities
- Include both application controls and cloud platform security features

### Examples

Protects against token tampering by cryptographically verifying token integrity

```text
Control: JWT signature validation
```

Database-level enforcement of multi-tenant data isolation

```text
Control: Row-level security policies
```

Resource-based access control defining who can access bucket contents

```text
Control: S3 bucket policies
```

## Practical tips

- Use the application questions modal to systematically work through business context before diving into technical details
- Start with critical user journeys (login, checkout, admin actions) and document all mechanisms in those flows
- For each mechanism you identify, immediately document related objects and security controls to build connected understanding
- Create custom mechanisms and objects for application-specific behaviors - the default lists are starting points, not complete inventories
- Use JSON structures for notable objects to capture actual data formats you observe in API responses and requests
- Document not just what security controls exist, but specifically HOW they work and what assumptions they make - this reveals bypass opportunities
- Include OSINT findings as 'Information Disclosure' issues that affect multiple mechanisms (exposed credentials enable authentication bypass)
- For cloud applications, map which services are used and document cloud-specific objects like IAM roles, security groups, and managed service configurations

## Further reading

- [OWASP Testing Guide - Information Gathering](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/01-Information_Gathering/): Comprehensive techniques for gathering application intelligence
- [Data Flow Diagrams for Security](https://docs.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats): Microsoft guidance on creating data flow diagrams to understand application architecture
