---
title: Report a bug
type: how-to
summary: What to send so it can be fixed.
---

## Before you start

- Check that your issue is a reproducible bug in Ars0n Framework v2 or an outdated upstream scanner tool, not a general setup question (use [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions) for setup Q&A).
- **Never report security vulnerabilities in a public GitHub issue.** Follow [Report a security problem](../security/report-a-security-problem.md) instead.
- Check [Known issues](../whats-new/known-issues.md) and search [Find your error message](./find-your-error-message.md) first in case a fix already exists.

## Steps

1. Run the environment doctor so you have exact host and container details (with no secrets):

```bash
node scripts/doctor.mjs
```

2. Collect sanitized logs from the affected service (remove any target domains, API keys, cookies, or tokens before pasting):

```bash
docker logs --tail 100 ars0n-framework-v2-api-1
```

3. Open the structured issue chooser at [github.com/R-s0n/ars0n-framework-v2/issues/new/choose](https://github.com/R-s0n/ars0n-framework-v2/issues/new/choose) and pick the right form:
   - **Bug Report:** Reproducible defects in the UI, Go API, MCP server, session keeper, extension, or build scripts.
   - **Tool Update Request:** A new upstream release or CVE fix for one of the bundled scanners under `docker/<tool>/`.
4. Fill in:
   - Ars0n Framework version (from the top bar or `/api/version`)
   - Operating system and Docker / Compose version
   - Exact steps to reproduce (using a made-up example like `northwind.example` rather than private client targets)
   - What you expected vs. what actually happened
   - Sanitized `doctor.mjs` output and relevant log lines

If you spot a mistake in any documentation page, click **Report a mistake** in the right column of that page to open a pre-filled issue form with the page name attached.

## Check that it worked

Your GitHub issue opens with the template sections filled out cleanly and no sensitive tokens or real private program targets exposed.

## If something goes wrong

- **Blank issues are disabled:** Always pick one of the structured YAML forms from the issue chooser. General questions opened as issues are converted to GitHub Discussions.

## Related pages

- [Get help](./get-help.md)
- [Run the doctor](./run-the-doctor.md)
- [Known issues](../whats-new/known-issues.md)
- [Report a security problem](../security/report-a-security-problem.md)
