---
title: Glossary
type: reference
summary: ASN, scope, vector, sink and other words we use.
---

## The list

Common security and Ars0n Framework terms used across the app and documentation:

| Term | Plain-language meaning |
| --- | --- |
| **ASN (Autonomous System Number)** | A unique number assigned to an organization's network on the internet, used in the Company workflow to locate all IP blocks owned by a company. |
| **Attack surface** | Every exposed asset belonging to a target: IP ranges, domains, subdomains, live web servers, cloud buckets, endpoints, and parameters. |
| **Attack vector / Insertion point** | A specific place where user input enters an application (query parameter, JSON body field, form field, URL path segment, HTTP header, or cookie). |
| **Auto scan** | Automated execution of the Wildcard workflow stages on one target, respecting your configured limits and custom workflow steps. |
| **Canary (`oracle`)** | The deliberately vulnerable internal container (`http://oracle:8000`) tested alongside active vector scanners so the framework knows a scanner works before trusting a clean verdict. |
| **CIDR (Network range)** | A block of IP addresses written with a prefix length (for example `198.51.100.0/24`). |
| **Consolidation** | Merging outputs from multiple tools in a stage, removing duplicates, and saving one clean table that downstream steps depend on. |
| **Deep Capture** | Opt-in mode in the Chrome extension that uses Chrome's `debugger` API to save full HTTP response bodies in addition to request/response headers. |
| **Docker Execution Broker (`docker-broker`)** | The sole container holding `/var/run/docker.sock`, validating allowlisted scanner containers and flags and auto-starting stopped scanners on demand. |
| **GOAL_GATE** | MCP server guardrail that holds active hunting tools until a clear, proof-of-concept-backed goal is recorded for the target. |
| **IDOR (Insecure Direct Object Reference)** | An access control flaw where changing an object identifier (such as an invoice or user ID) lets Account B read or change Account A's data. |
| **IMDS (Instance Metadata Service)** | A cloud link-local endpoint (`169.254.169.254`) that cloud VMs use for instance metadata and credentials; blocked by default in Ars0n Framework. |
| **Master KEK** | The 32-byte AES-256-GCM Master Key Encryption Key (`ARS0N_MASTER_KEY` or `api_secrets` volume) that encrypts saved API keys, TOTP secrets and session keeper passwords in PostgreSQL. It does not encrypt the session tokens or recorded logins of your targets. |
| **MCP (Model Context Protocol)** | The open protocol Ars0n Framework uses to expose 163 tools and 20 agent roles to AI assistants like Claude Code, Antigravity, Cursor, and Claude Desktop. |
| **OOB / OAST (Out-of-Band Application Security Testing)** | Testing blind bugs by injecting a unique callback URL or DNS hostname you control and watching for incoming requests from the target server. |
| **Pointer** | A ranked investigative lead in the URL workflow combining an attack vector with evidence strength (`delta_checked`, `tool_reported`, `probe_observed`, `prior_finding`, `passive_echo`). |
| **ROI score** | Return-on-Investment score computed at **Decision point** in the Wildcard workflow to rank live web servers worth manual testing first. |
| **Scope target** | A top-level or nested engagement target in Ars0n Framework: **Company**, **Wildcard**, or **URL**. |
| **Scope of a URL target** | The hosts that tools may request: the target itself, the hosts of its domain where you opened a page while recording, the hosts you allowed, and the whole domain if you include it. See [What a URL target covers](../guides/set-scope-rules.md#what-a-url-target-covers). |
| **Session Keeper (`session-keeper`)** | The isolated headless Chromium container that keeps short-lived target OAuth/JWT tokens refreshed while scans run. |
| **Sink** | A dangerous function or operation in target code (such as `innerHTML`, a SQL query, a shell call, or a server-side HTTP fetch) where untrusted input can cause a vulnerability. |
| **Slowburn** | Continuous Global scans mode that pulls authorized HackerOne wildcard programs and runs Auto scan on them one by one until cancelled. |
| **STRIDE** | Threat modeling framework used in the URL workflow: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, and Elevation of privilege. |
| **WAF (Web Application Firewall)** | A security proxy sitting in front of a web app that blocks or rate-limits suspicious requests; profiled by **Routing and WAF probe**. |
| **Wildfire** | Global scans mode that runs Auto scan sequentially across a selected batch of your Wildcard targets, skipping any over your size limits. |

## Notes

- Terms related to bug bounty methodology and vulnerability classes have deeper articles in the built-in **Knowledge base** tab.

## Related pages

- [What Ars0n Framework does](../start/what-ars0n-framework-does.md)
- [How workflows work](../workflows/how-workflows-work.md)
- [Sort findings](../guides/sort-findings.md)
- [How it is built](../run/how-it-is-built.md)
