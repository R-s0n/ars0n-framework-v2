---
title: Check what you downloaded
type: how-to
summary: Signed images, parts list and origin.
---

## Before you start

- To verify prebuilt GHCR container signatures, install [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/) (`cosign version`).
- To audit a source checkout locally, make sure Node.js 20+ is installed on your machine.

## Steps

### 1. Verify signed GHCR container images with Cosign

Every official multi-arch image (`linux/amd64` and `linux/arm64`) published to `ghcr.io/r-s0n/ars0n-framework-v2-*` by `.github/workflows/release-images.yml` is signed keyless with Sigstore Cosign and includes an attached SBOM (`sbom: true`) and SLSA build provenance (`provenance: mode=max`).

Verify any service image (for example `api`) before running it:

```bash
cosign verify \
  --certificate-identity-regexp "^https://github\.com/R-s0n/ars0n-framework-v2/\.github/workflows/release-images\.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/r-s0n/ars0n-framework-v2-api:v2.0.0-beta.1
```

You can inspect the attached SBOM and provenance attestation for an image digest using Docker Buildx:

```bash
docker buildx imagetools inspect ghcr.io/r-s0n/ars0n-framework-v2-api:v2.0.0-beta.1 --format '{{json .SBOM}}'
```

### 2. Run the supply-chain invariant audit on a source checkout

From the root of your `ars0n-framework-v2` checkout, run:

```bash
node scripts/supply-chain/release-audit.mjs
```

This checks all supply-chain invariants in one pass:

- SHA-256 integrity of `scripts/supply-chain/sccheck.mjs` and `scripts/supply-chain/pyhash.mjs`.
- Every Dockerfile (all 62, including the 5 shared base images in `docker/_bases/`) pins external `FROM` base images by immutable `@sha256:` digest, rejects piped `curl | sh` installers, rejects unpinned `go install ...@latest`, and verifies removal of the untrusted `emSign ECC Root CA - G3` certificate.
- `docker-compose.yml` keeps PostgreSQL pinned to `postgres:18.6-trixie` by digest and allows only `docker-broker` to mount `/var/run/docker.sock`.
- Every GitHub Actions `uses:` reference in `.github/workflows/*.yml` is pinned to a 40-character commit SHA.
- `VERSION`, generated catalogs, and governance documents are in sync.

### 3. Verify the Chrome extension package

When building the browser extension archive locally:

```bash
node scripts/package-extension.mjs
```

The script generates a deterministic ZIP under `dist/ars0n-manual-crawl-extension-<version>.zip` excluding tests and Markdown documentation so you can compare its SHA-256 checksum across builds.

## Check that it worked

- `cosign verify` prints `Verified OK` and shows the GitHub Actions workflow identity for `R-s0n/ars0n-framework-v2`.
- `node scripts/supply-chain/release-audit.mjs` exits `0` with zero violations.

## If something goes wrong

- **`cosign verify` fails on a tag:** Confirm you used an official release tag published under `ghcr.io/r-s0n/` (and verify the tag name matches a published GitHub Release).
- **`release-audit.mjs` fails on local edits:** Check the exact Dockerfile or workflow line printed by the script and pin any new image or action by digest/SHA.

## Related pages

- [How scanners are kept apart](./how-scanners-are-kept-apart.md)
- [Licenses](./licenses.md)
- [Report a security problem](./report-a-security-problem.md)
- [Work on the code](../whats-new/work-on-the-code.md)
