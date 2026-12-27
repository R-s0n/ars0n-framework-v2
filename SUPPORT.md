# Support & Community Channels

To keep bug reports clean and help you get answers quickly, **Ars0n Framework v2** uses three clearly separated support channels:

## 1. GitHub Discussions (Start Here for Q&A and Ideas)
Best for Day-1 setup help, Docker troubleshooting, VPS hosting questions, MCP client setup, feature ideas, and sharing workflows:
- **Install & Setup Q&A:** Docker Desktop, Compose profiles, reverse proxy, TLS, and upgrade questions
- **Workflows & MCP:** Questions on Wildcard/Company/URL workflows, agent roles, and Claude Code / MCP clients
- **Ideas & Show and Tell:** Feature proposals, hunting tips, and `.rs0n` lab datasets

Link: [github.com/R-s0n/ars0n-framework-v2/discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions)

## 2. GitHub Issues (Reproducible Bugs & Tool Updates Only)
Use our structured YAML issue forms strictly for:
- **Bug Reports:** Reproducible defects with OS, Docker version, exact steps, and sanitized logs
- **Tool Update Requests:** New upstream releases or CVE patches for bundled security tools in `docker/<tool>/`

Blank issues are disabled; general questions opened as issues will be converted to GitHub Discussions.

## 3. rs0n.win Security Forum (Methodology & Advanced Hunting)
For deep bug bounty methodology discussions, target selection, MCP hunting strategies, and peer community discussion, join [rs0n.win](https://rs0n.win).

## 4. Security Vulnerabilities
Never post security vulnerabilities publicly. Follow [SECURITY.md](./SECURITY.md) to report privately via GitHub Private Vulnerability Reporting or `security@ars0nsecurity.com`.

## Before Asking for Help
Run the built-in environment doctor from your checkout directory and include its output (with no secrets):
```bash
node scripts/doctor.mjs
```
