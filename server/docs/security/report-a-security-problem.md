---
title: Report a security problem
type: how-to
summary: A private way to reach us.
---

## Before you start

- Do **not** open a public GitHub issue or forum post for a suspected security vulnerability.
- Check whether your finding affects **Ars0n Framework v2 itself** (the current `2.0.x` / `2.0.0-rc.*` release line). Older `beta-0.1.x` installs are unsupported and should upgrade to v2.0.x first.

### What is in scope

- Security flaws in Ars0n Framework v2 components: `server/`, `client/`, `docker/mcp-server/`, `docker/docker-broker/`, `docker/session-keeper/`, `extension/`, Docker network/broker isolation, authentication/RBAC, `.rs0n` bundle import/export, or SSRF/IMDS guards.

### What is out of scope

- Vulnerabilities inside third-party upstream scanners bundled under `docker/<tool>/`. Report those directly to the upstream tool project, then open a **Tool Update** issue on GitHub once a patched release is available.
- Findings that rely on intentionally exposing the local development Compose file (`docker-compose.yml` without `docker-compose.prod.yml`) directly to the public internet without TLS or an external `ARS0N_MASTER_KEY`.
- Local denial of service caused by running unthrottled scans against your own computer.

## Steps

1. Choose one of the two private reporting channels:
   - **GitHub Private Vulnerability Reporting (preferred):** Go to [github.com/R-s0n/ars0n-framework-v2/security/advisories/new](https://github.com/R-s0n/ars0n-framework-v2/security/advisories/new) and submit a private advisory.
   - **Email:** Send your report to `security@ars0nsecurity.com` with the subject `[Ars0n Framework v2] Vulnerability Report`.
2. Include these details so the issue can be reproduced quickly:
   - Affected component (`server/`, `client/`, `docker/mcp-server/`, `docker/docker-broker/`, `docker/session-keeper/`, `extension/`, or container name)
   - Minimal step-by-step reproduction or proof of concept
   - Expected impact (such as auth bypass, RBAC bypass, SSRF, container escape, XSS, or command injection)

## Check that it worked

Ars0n Framework v2 is maintained by Harrison Richardson (`rs0n`) and Ars0n Security with these response targets:

- **Acknowledgement:** within 72 hours
- **Triage and severity classification:** within 5 business days
- **Tier 0 critical fixes** (`api`, `client`, `nginx`, `docker-broker`, `mcp-server`, `session-keeper`, `extension`): targeted within 48 to 72 hours of confirmation

## If something goes wrong

- If you have a non-security bug or a request to update an upstream scanner binary, use [Report a bug](../fix/report-a-bug.md) instead of the private security channel.

## Related pages

- [How secrets are stored](./how-secrets-are-stored.md)
- [How scanners are kept apart](./how-scanners-are-kept-apart.md)
- [Report a bug](../fix/report-a-bug.md)
- [Get help](../fix/get-help.md)
