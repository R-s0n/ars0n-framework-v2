---
title: Creating Effective Threat Scenarios for Bug Bounty Hunting
type: lesson
summary: Well-documented threat scenarios transform abstract security analysis into actionable testing plans and compelling bug reports.
---

Well-documented threat scenarios transform abstract security analysis into actionable testing plans and compelling bug reports. Each scenario should clearly define the attack, steps to reproduce, impact assessment, and affected security controls.

## Threat Scenario Components

Every threat scenario should identify a specific URL or endpoint where the vulnerability exists. This grounds your threat model in concrete testable targets discovered during reconnaissance, enabling immediate validation and testing.

Select the mechanism being exploited from your documented mechanisms. This could be an authentication flow, API operation, data validation process, or any application behavior. The mechanism defines the attack surface being exploited.

Optionally identify the target object from your notable objects list. This defines what is being compromised: a user account, API token, sensitive data structure, or cloud resource. The object helps assess impact and demonstrates clear understanding of what's at risk.

Document the STRIDE category the threat belongs to. This categorization helps organize threats, ensures comprehensive coverage across all security properties, and provides context for the type of security violation occurring.

### Key points

- Identify specific URL/endpoint for concrete testability
- Select the mechanism being exploited to define attack surface
- Optionally specify target object to clarify what's compromised
- Categorize by STRIDE type for organization and coverage

## Step-by-Step Exploitation Instructions

Exploitation steps should be detailed enough that another security researcher could reproduce the attack without prior knowledge. Include specific API requests with example payloads, parameter values, headers, and expected responses.

Break complex attacks into discrete steps. Each step should represent a single action: sending a request, observing a response, modifying a value, or performing a specific operation. This granularity makes the attack clear and reproducible.

Include technical details that demonstrate feasibility: actual API endpoints, parameter names, example values, timing requirements, and observable outcomes. These details prove you've thought through the attack mechanics.

For complex attacks involving multiple systems or sequences, number your steps and show the progression clearly. Include what you expect to see at each step to help validators understand success criteria.

### Key points

- Provide reproduction steps detailed enough for independent verification
- Break attacks into discrete, numbered steps with specific actions
- Include technical details: endpoints, parameters, payloads, expected responses
- Show attack progression clearly with observable outcomes at each step

### Examples

Step 1 establishes baseline access level

```text
1. Authenticate as low-privilege user and capture JWT token
```

Step 2 performs the tampering action

```text
2. Modify JWT 'role' claim from 'user' to 'admin' without resigning
```

Step 3 attempts to access admin functionality

```text
3. Send request to /api/admin/users with modified token
```

Step 4 demonstrates successful privilege escalation

```text
4. Observe successful response with admin data, bypassing authorization
```

## Impact Assessment Across Three Dimensions

Customer Data impact describes risks to user privacy and data confidentiality. Explain what customer information could be accessed, modified, or deleted. Quantify the scope: can the attacker access one user's data, all users' data, or specific subsets? Mention regulatory implications like GDPR, PII exposure, or financial data compromise.

Attacker Scope describes how the vulnerability enables further attacks or lateral movement. Can the attacker escalate privileges? Access additional systems? Modify security controls? Persist access? Understanding scope expansion helps prioritize threats that could lead to deeper compromise.

Company Reputation impact considers business and brand consequences. Would this vulnerability damage customer trust if disclosed? Are there regulatory fines at risk? Could it affect stock price? Would it generate negative press? Does it expose critical business operations? High-profile organizations particularly value reputation impact assessment.

Be specific and realistic in impact assessment. Avoid generic statements like 'high impact' - instead explain the precise consequences. Use concrete examples: '10,000 customer credit cards exposed' rather than 'customer data at risk'.

### Key points

- Customer Data: Privacy, PII, regulatory violations, data breach scope
- Attacker Scope: Privilege escalation, lateral movement, persistence, control expansion
- Company Reputation: Trust damage, regulatory fines, press coverage, business impact
- Be specific with real consequences rather than generic severity ratings

### Examples

Specific data types, scope quantification, regulatory implications

```text
Customer Data: Attacker accesses complete user profiles including names, emails, addresses, and order history for all 50,000 registered users. GDPR violation with potential €20M fine.
```

Shows attack progression and scope expansion

```text
Attacker Scope: Initial API key exposure enables authentication. From there, attacker escalates to admin role, modifies security policies, and creates persistent backdoor admin account.
```

Concrete business consequences beyond technical impact

```text
Company Reputation: Public disclosure of this vulnerability would reveal that customer payment data was inadequately protected, likely causing significant customer churn and negative press coverage in financial media.
```

## Mapping Affected Security Controls

For each threat, identify which security controls from your catalog are relevant and explain their relationship to the threat. This demonstrates deep security understanding and shows you've considered the defensive posture.

Explain how each control affects the threat: Does it completely prevent the attack? Partially mitigate it? Fail to protect against it? Is there a bypass? Understanding control effectiveness reveals security gaps and helps prioritize remediation.

When controls fail to prevent threats, explain why. Is the control missing? Incorrectly implemented? Based on flawed assumptions? Bypassable through another mechanism? This analysis is valuable for defenders and strengthens your submission.

Multiple controls might affect a single threat. Document all relevant controls to show comprehensive understanding of the security architecture. A threat might bypass authentication controls but be logged by audit controls, affecting detectability.

### Key points

- Identify all security controls relevant to each threat
- Explain how each control affects the threat: prevents, mitigates, or fails
- Analyze why controls fail: missing, flawed, bypassable, misimplemented
- Multiple controls can affect one threat - document all relationships

### Examples

Control exists but is incorrectly implemented

```text
Control: JWT signature validation | Effect: This control should prevent token tampering, but the implementation only checks signature presence, not validity, allowing modified claims to pass.
```

Control is missing where it should exist

```text
Control: API rate limiting | Effect: Rate limiting would make brute-force impractical, but this endpoint has no rate limit configured, enabling unlimited authentication attempts.
```

Control doesn't prevent but enables detection

```text
Control: CloudTrail logging | Effect: While the attack is successful, CloudTrail logs all API calls, making the attack detectable during security review if logs are monitored.
```

## Practical tips

- Start with high-confidence threats you believe are exploitable, then expand to theoretical vulnerabilities for comprehensive coverage
- Use your threat scenarios as actual test cases - if the exploitation steps are clear, you can directly test them
- When you discover an actual vulnerability, update the threat scenario with real data: actual requests, real responses, confirmed impact
- Save your threat model even for unsuccessful attacks - they represent security understanding and might be valuable for future testing
- For complex attack chains, create multiple linked threats showing progression: initial access → information disclosure → privilege escalation
- Include proof-of-concept payloads and request/response examples when documenting real findings
- Reference your threat model documentation in bug reports to demonstrate systematic analysis and security expertise
- As you learn about new mechanisms or objects during testing, update your threat model to include new attack scenarios

## Further reading

- [Writing High-Quality Bug Reports](https://blog.bugcrowd.com/how-to-write-a-great-bug-bounty-report): Bugcrowd guide to effective vulnerability reporting
- [CVSS Impact Assessment](https://www.first.org/cvss/specification-document): Understanding how to assess and communicate security impact
