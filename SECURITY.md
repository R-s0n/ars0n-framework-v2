# Security Policy

## Supported Versions

Security fixes are backported to the current release line of **Ars0n Framework v2**.

| Version | Supported |
|---|---|
| `2.0.x` / `2.0.0-rc.*` | Yes |
| `beta-0.1.x` and earlier | No (upgrade to v2.0.x) |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected security vulnerabilities.

Use one of these private reporting channels instead:

1. **GitHub Private Vulnerability Reporting (Preferred):** Use the **Security -> Advisories -> Report a vulnerability** button on [github.com/R-s0n/ars0n-framework-v2](https://github.com/R-s0n/ars0n-framework-v2/security/advisories/new).
2. **Email:** Send details to `security@ars0nsecurity.com` with subject `[Ars0n Framework v2] Vulnerability Report`.

Please include:
- Affected component (`server/`, `client/`, `docker/mcp-server/`, `docker/docker-broker/`, `docker/session-keeper/`, `extension/`, or a specific `docker/<tool>/` container)
- Clear reproduction steps or a minimal proof of concept
- Impact assessment (auth bypass, RBAC bypass, SSRF, container escape, XSS, command injection, etc.)

## Response Targets

Ars0n Framework v2 is maintained by Harrison Richardson (`rs0n`) / **Ars0n Security**:
- **Acknowledgement:** Within 72 hours
- **Triage & Severity Classification:** Within 5 business days
- **Tier 0 Critical Fixes** (`api`, `client`, `nginx`, `docker-broker`, `mcp-server`, `session-keeper`, `extension`): Targeted within 48 to 72 hours of confirmation

## Scope and Safe Harbor

In-scope reports cover vulnerabilities in **Ars0n Framework v2 itself** (including its Docker topology, execution broker, authentication, RBAC, MCP server, session keeper, bundle import/export, and Chrome extension).

Out-of-scope:
- Vulnerabilities inside third-party upstream scanners bundled in `docker/<tool>/` (report directly to the upstream tool maintainer, and open a `Tool Update` issue here once an upstream fix is released)
- Findings that rely on intentionally exposing the local development Compose file (`docker-compose.yml` without `docker-compose.prod.yml`) directly to the public internet without TLS or a custom `ARS0N_MASTER_KEY`
- Denial-of-service from running unthrottled scans against your own local machine
