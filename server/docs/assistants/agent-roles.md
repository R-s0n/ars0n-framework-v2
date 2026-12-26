---
title: Agent roles
type: reference
summary: The 20 roles, their limits and their hand-offs.
---

## The list

<!-- generated:agent-roles -->
Total agent roles registered in `docker/mcp-server/src/roles`: **20**.

| Role ID | Title | Pillar | Primary step | Targets | Mandate | Hand-offs |
| --- | --- | --- | --- | --- | --- | --- |
| `access-control-bypasser` | Access control bypasser: test bypass techniques broadly | bypass | `Any step` | URL | Test access-control bypass techniques across the discovered surface, covering forced browsing, verb tampering, path confusion and redirect-based escapes. | triage-validator, business-logic-analyst |
| `archive-miner` | Archive miner: recover endpoints the crawl missed | mapping | `3/8 Archive Discovery` | Wildcard, URL | Mine archives and wayback sources for endpoints the live crawl never reached, so retired and hidden routes still enter the testable surface. | js-secrets-analyst, vector-consolidator |
| `auth-session-refresher` | Auth session refresher: keep sessions alive for tests | analysis | `Any step` | URL | Keep authenticated sessions alive so auth-dependent tests do not silently collapse into logged-out runs that report false clean verdicts. | idor-bola-hunter, vector-scanner |
| `authz-model-auditor` | Authorization model auditor: find gaps and drift | analysis | `Any step` | URL | Audit the authorization model (roles, policies, identities) for gaps and drift, so a missing policy is found as a model hole rather than one request at a time. | idor-bola-hunter, triage-validator |
| `business-logic-analyst` | Business logic analyst: probe workflow abuse | analysis | `Any step` | URL | Probe business-logic and workflow abuse that no scanner signature catches, by replaying and reordering the steps of a multi-step flow. | triage-validator, report-writer |
| `company-asset-mapper` | Company asset mapper: pick the next application to test | recon | `Target selection, before any workflow` | Company | Map what the organisation owns and choose which application becomes the next active target, so no scanner runs before scope is decided. | subdomain-enumerator, hunt-lead-orchestrator |
| `content-discovery-fuzzer` | Content discovery fuzzer: find hidden paths | mapping | `2/8 Content Discovery` | URL | Fuzz for hidden paths at the web root so bypass and vector work has real targets instead of only the endpoints the crawl happened to reach. | parameter-enumerator, vector-consolidator |
| `hunt-lead-orchestrator` | Hunt lead orchestrator: assign roles and track handoffs | support | `Any step` | * | Assign roles, track handoffs, and keep the hunt converging on the active goal, so work does not scatter across phases while one goal stays open. | triage-validator, company-asset-mapper |
| `idor-bola-hunter` | IDOR and BOLA hunter: test object-level access control | bypass | `7/8 Access Bypass` | URL | Hunt object-level and function-level access-control flaws on authenticated flows, replaying one identity against another identity resources. | triage-validator, authz-model-auditor |
| `js-secrets-analyst` | JavaScript secrets analyst: pull endpoints and secrets | mapping | `2/8 Content Discovery through 4/8 Parameter Discovery` | URL | Pull endpoints, parameters and secrets out of JavaScript bundles so API routes and leaked credentials become testable surface rather than dead client code. | parameter-enumerator, triage-validator |
| `live-host-triager` | Live host triager: separate live from parked and dead | recon | `Any step` | Wildcard, URL | Separate live and interesting hosts from parked, redirecting and dead ones across recon output, so later phases spend budget only on real surface. | manual-crawler, hunt-lead-orchestrator |
| `manual-crawler` | Manual crawler: build the authenticated corpus | recon | `1/8 Manual Crawl` | URL | Drive the manual crawl so later scanners act on a real authenticated corpus of requests instead of an unauthenticated guess at the application. | content-discovery-fuzzer, js-secrets-analyst |
| `parameter-enumerator` | Parameter enumerator: find hidden input parameters | mapping | `4/8 Parameter Discovery` | URL | Enumerate hidden parameters on known endpoints before vector selection, so the scanners test inputs the application accepts but never advertised. | vector-consolidator, vector-scanner |
| `report-writer` | Report writer: turn a verified finding into a report | support | `Any step` | * | Turn a verified finding into a report with a reproducible PoC, so an operator can hand the write-up to a program without re-deriving the steps. | hunt-lead-orchestrator, triage-validator |
| `stride-threat-modeler` | STRIDE threat modeler: map flows onto threats | analysis | `8/8 Threat Model` | * | Build the STRIDE threat model and map the discovered flows onto threats, so testing effort is aimed at the flows that carry the most spoofing, tampering and disclosure risk. | business-logic-analyst, hunt-lead-orchestrator |
| `subdomain-enumerator` | Subdomain enumerator: build the wildcard estate | recon | `Recon (before 1/8 Manual Crawl)` | Wildcard | Enumerate and consolidate the subdomain estate for a wildcard target into one deduplicated list with live-server status resolved. | live-host-triager, waf-behaviour-prober |
| `triage-validator` | Triage validator: check a finding against the goal lifecycle | support | `Any step` | * | Validate a finding against the goal lifecycle before it is treated as done, moving it from candidate to verified only when a reproduction holds. | report-writer, hunt-lead-orchestrator |
| `vector-consolidator` | Vector consolidator: assemble the attack-vector table | mapping | `5/8 Consolidate Vectors` | Wildcard, URL | Consolidate discovered surface into the attack-vector table the scanners read, so each vector carries its endpoint, method and parameters in one place. | vector-scanner, stride-threat-modeler |
| `vector-scanner` | Vector scanner: run one scanner section to a clean verdict | scanning | `6/8 Vector Scanning` | URL | Run the vector scanners for one scanner_section and separate tested-clean vectors from untested ones, so a clean verdict means a vector was reached rather than skipped. | idor-bola-hunter, triage-validator |
| `waf-behaviour-prober` | WAF behaviour prober: fingerprint before any load | recon | `0/8 Target Behaviour Probe, before 1/8 Manual Crawl` | Wildcard, URL | Fingerprint the target behaviour and any WAF before a scanner sends load, so later clean verdicts are not blocked responses in disguise. | manual-crawler, vector-scanner |
<!-- /generated -->

## Notes

Agent roles are advisory hunt mandates stored in version control so every install shares the same role definitions. Use `manage_agent_roles` to list, claim, hand off, or release a role during multi-agent hunts.

## Related pages

- [Assistant tool reference](./assistant-tool-reference.md)
- [Goals and the goal gate](./goals-and-the-goal-gate.md)
- [What an assistant can do](./what-an-assistant-can-do.md)
