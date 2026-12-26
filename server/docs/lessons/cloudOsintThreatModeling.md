---
title: Cloud Infrastructure and OSINT in STRIDE Threat Modeling
type: lesson
summary: Modern applications leverage cloud services and expose information through public sources.
---

Modern applications leverage cloud services and expose information through public sources. Integrating cloud-specific threats and OSINT findings into STRIDE threat modeling reveals vulnerabilities that traditional web application testing misses.

## Cloud-Specific STRIDE Threats

Cloud services fundamentally change the threat landscape. Traditional on-premises threats manifest differently in cloud environments, and entirely new threat categories emerge from cloud-specific services, shared responsibility models, and elastic infrastructure.

Spoofing in cloud environments often involves IAM credentials: stolen access keys, compromised service account tokens, metadata service abuse (SSRF to obtain credentials), or IAM role assumption vulnerabilities. Cloud authentication is often API-key-based rather than password-based, changing attack dynamics.

Tampering threats expand to include infrastructure-as-code manipulation, cloud policy modifications, security group changes, and managed service configuration tampering. Attackers might not tamper with application data directly but instead modify cloud policies controlling access.

Information Disclosure is perhaps the most common cloud vulnerability: publicly accessible S3 buckets, overly permissive IAM policies, exposed snapshots, leaked credentials in repositories, CloudFormation outputs revealing infrastructure, and metadata service information leakage.

Elevation of Privilege in cloud contexts involves IAM permission escalation, service-linked role abuse, resource policy exploitation, and cross-account access vulnerabilities. Cloud authorization models are often more complex than application authorization, creating bypass opportunities.

### Key points

- Cloud threats span all STRIDE categories with cloud-specific manifestations
- IAM credentials and cloud policies become primary attack targets
- Shared responsibility model creates gaps where neither party provides adequate security
- Cloud misconfigurations often enable information disclosure and privilege escalation

## Cloud Service Categories and Their Threats

Compute services (EC2, Lambda, Container services): Instance metadata service abuse, excessive IAM role permissions on compute resources, container escape to host access, serverless cold start exploitation, and shared tenancy information leakage.

Storage services (S3, EBS, EFS): Public bucket access, bucket policy manipulation, signed URL abuse, snapshot sharing vulnerabilities, encryption key exposure, and inadequate object-level permissions.

Networking (VPC, API Gateway, CloudFront): Security group misconfigurations, API Gateway authorization bypass, WAF rule gaps, DNS manipulation, and CDN cache poisoning.

Identity and Access Management: Overly permissive policies, privilege escalation paths, AssumeRole vulnerabilities, cross-account trust exploitation, and resource-based policy confusion.

Managed Databases and Data Services: Publicly accessible databases, weak authentication, snapshot exposure, insufficient encryption, backup security gaps, and data exfiltration through logging.

DevOps and Management (CloudFormation, Systems Manager, Secrets Manager): Infrastructure-as-code secret exposure, template injection, parameter tampering, secrets with excessive permissions, and insufficient rotation.

### Key points

- Each cloud service category has distinct security boundaries and threat vectors
- Document cloud services in use as mechanisms with service-specific threats
- Cloud objects include IAM roles, policies, security groups, and resource configurations
- Cloud security controls span both application-level and platform-provided protections

### Examples

Bucket configured with public read access exposes sensitive customer documents

```text
Service: S3 Bucket | Threat: Information Disclosure
```

Lambda role can assume any role in account due to overly permissive trust policy

```text
Service: Lambda Function | Threat: Elevation of Privilege
```

Database snapshot shared publicly reveals production customer data

```text
Service: RDS Database | Threat: Information Disclosure
```

## OSINT as Information Disclosure Threats

Open Source Intelligence (OSINT) findings should be documented as Information Disclosure threats in your STRIDE model. Publicly available information often enables other attack categories by revealing credentials, infrastructure details, or security weaknesses.

GitHub and code repository scanning frequently reveals: hardcoded credentials (API keys, database passwords), configuration files with internal infrastructure details, commented-out code with security implications, and development/staging URLs not intended for public access.

Employee information from LinkedIn and social media reveals: organizational structure for social engineering, technology stack details from job descriptions, project information from employee posts, and email format for credential stuffing or phishing.

Public cloud resources include: exposed S3 buckets containing backups or logs, publicly accessible CloudFront distributions, subdomain information from certificate transparency logs, and IP ranges from BGP routing data.

Web archive and cached content can reveal: historical vulnerabilities that might still exist in forgotten instances, previous configurations showing security evolution, exposed documentation or admin panels, and leaked data that was later removed.

### Key points

- OSINT findings are Information Disclosure threats showing data leakage
- Leaked credentials enable Spoofing and Elevation of Privilege attacks
- Infrastructure details revealed through OSINT aid in attack planning
- Document OSINT sources: GitHub, job postings, social media, web archives, DNS records

### Examples

Information Disclosure enabling Spoofing - credentials allow impersonation of legitimate service

```text
Source: GitHub Repository | Finding: AWS credentials in .env file
```

Information Disclosure providing attack surface intelligence for targeted vulnerability research

```text
Source: LinkedIn Job Posting | Finding: Technology stack (GraphQL, React, PostgreSQL)
```

Information Disclosure revealing non-public development environment for targeted testing

```text
Source: Certificate Transparency | Finding: dev.internal.company.com subdomain
```

## Integrating Cloud and OSINT into Threat Modeling Workflow

When documenting Application Questions, include cloud architecture questions: Which cloud provider(s)? What services are used? How is authentication to cloud services handled? What is the deployment architecture? Are there separate accounts for dev/staging/production?

In your Mechanisms documentation, include cloud-specific mechanisms: S3 bucket access patterns, Lambda invocation flows, API Gateway routing, IAM role assumption, Secrets Manager retrieval, and CloudFormation deployments. Each represents an attack surface.

Notable Objects should include cloud resources: IAM roles and policies, S3 bucket policies, security group configurations, encryption keys, container images, and cloud resource identifiers. These are targets in cloud-focused threats.

Security Controls must encompass both application and cloud platform protections: IAM permission boundaries, resource policies, VPC security groups, CloudTrail logging, encryption at rest/transit, WAF rules, and service-specific security features.

Regularly perform OSINT reconnaissance and document findings as Information Disclosure threats. Map how OSINT discoveries connect to other STRIDE categories: credentials enable spoofing, infrastructure details aid DoS planning, leaked data shows confidentiality failures.

### Key points

- Integrate cloud services into all four preparation areas: questions, mechanisms, objects, controls
- Document cloud services as mechanisms with cloud-specific threat applications
- Include cloud resources as notable objects that become threat targets
- OSINT findings feed multiple STRIDE categories through threat chains
- Update threat model continuously as OSINT research reveals new information

## Practical tips

- Use cloud service documentation to understand security boundaries and identify potential misconfigurations in your targets
- For each cloud service discovered in reconnaissance, document the service as a mechanism and research STRIDE threats specific to that service
- Maintain an OSINT findings log and regularly update your threat model with new information disclosure threats as you discover them
- Cloud privilege escalation paths can be complex - use tools like AWS IAM Policy Simulator to understand permission relationships
- Document cloud security as defense-in-depth with multiple control layers: application controls, IAM policies, resource policies, network security
- GitHub dorking for organization-related repositories is one of the highest-value OSINT activities for finding credentials and infrastructure details
- Certificate transparency logs (crt.sh) reveal non-public subdomains that are often development or internal environments with weaker security
- When you find cloud credentials through OSINT, document as both Information Disclosure (the leak) and Spoofing (the enabled impersonation)
- Use OSINT to identify employee roles and responsibilities, then map to application areas they likely work on for targeted testing focus
- Cloud security misconfigurations often cross STRIDE categories: a misconfigured S3 bucket policy is Information Disclosure but also enables Tampering if write access is granted

## Further reading

- [AWS Security Best Practices](https://docs.aws.amazon.com/security/): AWS security documentation covering IAM, encryption, logging, and service-specific security
- [OWASP Cloud Security Project](https://owasp.org/www-project-cloud-security/): OWASP guidance on cloud-specific security vulnerabilities and testing
- [OSINT Framework](https://osintframework.com/): Comprehensive collection of OSINT tools and techniques
- [Cloud Security Alliance - Cloud Controls Matrix](https://cloudsecurityalliance.org/research/cloud-controls-matrix/): Framework for cloud security controls across multiple providers
