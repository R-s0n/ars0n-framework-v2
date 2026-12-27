## Notice: Year 1 Solo-Maintainer Policy

During Year 1 of the Ars0n Framework v2.0 cycle, external pull requests are paused while the maintainer stabilizes v2.0 architecture and supply-chain gates. External PRs are automatically closed with links to [GOVERNANCE.md](./GOVERNANCE.md) and [GitHub Discussions](https://github.com/R-s0n/ars0n-framework-v2/discussions). You are always welcome to fork under `GPL-3.0`!

---

## Summary
- What changed and why?

## Verification
- [ ] Go tests pass (`cd server && TRIAGE_ALLOW_UNMEASURED=1 go test -race -count=1 ./...`)
- [ ] Docker broker tests pass (`cd docker/docker-broker && go test -race -count=1 ./...`)
- [ ] Client Vitest + production Vite build pass (`cd client && npx vitest run && npm run build`)
- [ ] MCP, Session Keeper, and Extension unit tests pass
- [ ] `node scripts/supply-chain/release-audit.mjs` passes
- [ ] Commits include `Signed-off-by:` DCO sign-off (pure `GPL-3.0`, no CLA)
