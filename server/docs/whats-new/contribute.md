---
title: Contribute
type: how-to
summary: Ideas, bugs and tool updates.
---

## Before you start

- Ars0n Framework v2 is open source under **GNU General Public License v3.0 (`GPL-3.0`)** with no CLA. You are always free to fork, study, modify, and self-host your own copy.
- During **Year 1 (Stage 0)** of the v2.0 cycle, direct external pull requests are paused while Harrison Richardson (`rs0n`) stabilizes the v2.0 architecture, security boundaries, and supply-chain gates. External PRs are automatically closed with a pointer to `CONTRIBUTING.md` and `GOVERNANCE.md`.

## Steps

Choose the channel that matches how you want to help right now:

1. **Report reproducible bugs:** Open a structured Bug Report on [GitHub Issues](https://github.com/R-s0n/ars0n-framework-v2/issues/new/choose) with your OS, Docker version, exact steps, and sanitized `node scripts/doctor.mjs` output. See [Report a bug](../fix/report-a-bug.md).
2. **Request upstream tool updates:** When a bundled scanner under `docker/<tool>/` releases a new version or security fix, open a **Tool Update** issue on GitHub.
3. **Share ideas, workflows, and hunting tips:** Post in [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions) or join the community forum at [rs0n.win](https://rs0n.win).
4. **Report security vulnerabilities privately:** Use GitHub Private Vulnerability Reporting or email `security@ars0nsecurity.com`. See [Report a security problem](../security/report-a-security-problem.md).
5. **Maintain your own GPL-3.0 fork:** Follow [Work on the code](./work-on-the-code.md) to run all test suites, generators, and supply-chain audits locally.

### Community graduation plan (`GOVERNANCE.md`)

| Stage | Target window | Community participation |
| --- | --- | --- |
| **Stage 0 (current)** | Year 1 (v2.0.x launch) | Issues, Discussions, private security reports, and community GPL-3.0 forks. |
| **Stage 1** | Year 2 Q3 | Community triage roles and DCO (`Signed-off-by`) PRs for `docs/`, `knowledge-base/`, and `wordlists/`. |
| **Stage 2** | Year 2 Q4 | DCO PRs for `docker/<tool>/` scanner updates gated by `sccheck.mjs` and per-tool CI builds. |
| **Stage 3** | Year 3+ | Issue-first core PRs (`server/`, `client/`, `docker/mcp-server/`, `extension/`) with trusted co-maintainers. |

## Check that it worked

- Bug reports and tool updates appear under [GitHub Issues](https://github.com/R-s0n/ars0n-framework-v2/issues), and ideas or workflow tips appear in GitHub Discussions or on `rs0n.win`.

## If something goes wrong

- **Your external PR was closed automatically:** That is the Stage 0 policy workflow (`.github/workflows/pr-policy.yml`) keeping review queues honest during Year 1. Open a Bug Report, Tool Update issue, or Discussion thread instead so the change is tracked.

## Related pages

- [Work on the code](./work-on-the-code.md)
- [Report a bug](../fix/report-a-bug.md)
- [Roadmap](./roadmap.md)
- [Licenses](../security/licenses.md)
