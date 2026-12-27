# Contributing to Ars0n Framework v2

Thank you for your interest in **Ars0n Framework v2**!

## License and Freedom to Fork

Ars0n Framework v2 is open source under **GNU General Public License v3.0 (`GPL-3.0`)**. You are always free to fork, modify, customize, and self-host your own copy under the terms of `LICENSE`.

## Year 1 Contribution Model (Solo-Maintainer Phase)

During Year 1 of the v2.0 release cycle, **direct code pull requests from external contributors are paused** while Harrison Richardson (`rs0n`) stabilizes the v2.0 architecture, security boundaries, and release cadence. External pull requests are automatically and politely closed with a link to this document and [GOVERNANCE.md](./GOVERNANCE.md).

That does **not** mean your input is unwelcome. The highest-impact ways to contribute right now are:

1. **Bug Reports:** File reproducible bug reports using our GitHub Issue templates (include OS, Docker version, steps to reproduce, and sanitized logs).
2. **Upstream Tool Update Requests:** Use the `Tool Update` issue template when a bundled security tool releases a new version or security patch.
3. **Ideas, Workflows, and Q&A:** Share feature ideas, hunting workflows, and install troubleshooting in **GitHub Discussions** or on [rs0n.win](https://rs0n.win).
4. **Security Reports:** Report security issues privately following [SECURITY.md](./SECURITY.md).

## Opening Pull Requests in Year 2+

When community pull requests open in Stage 1+ (see [GOVERNANCE.md](./GOVERNANCE.md)), contributions will remain pure **`GPL-3.0`** inbound=outbound with a lightweight Developer Certificate of Origin (`Signed-off-by` commit sign-off) and **no corporate CLA**.

## Local Development Checks

If you are building or testing your own fork locally, see [docs/DEVELOPMENT.md](./docs/DEVELOPMENT.md) for running the Go, React, MCP, Session Keeper, WAF Probe, and Chrome Extension test suites.
