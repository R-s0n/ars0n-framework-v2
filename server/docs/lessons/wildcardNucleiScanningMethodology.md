---
title: Wildcard Nuclei Scanning Methodology
type: lesson
summary: Automated vulnerability scanning across confirmed live web servers turns subdomain enumeration and probing into actionable security findings while keeping request volume targeted.
---

Automated vulnerability scanning across confirmed live web servers turns subdomain enumeration and probing into actionable security findings while keeping request volume targeted.

## Why Scan After Consolidation and Probing

Running vulnerability templates against raw subdomain lists wastes bandwidth on dead hosts and parked DNS records. Consolidating rounds and running httpx first narrows the target list to live HTTP and HTTPS services with verified status codes and titles.

Each finding in Nuclei carries a matched URL, template ID, severity, and request/response evidence you can inspect in the results view or replay in the URL workflow.

### Key points

- Only probe confirmed live web servers discovered by httpx
- Start with CVEs, misconfigurations, and exposures before broad fuzzing templates
- Move high-value hosts into their own URL workflow for manual testing

## Practical tips

- Exclude dos and intrusive tags unless the program explicitly allows disruptive tests
- Review technology fingerprints from Decision point to pick targeted Nuclei template categories
