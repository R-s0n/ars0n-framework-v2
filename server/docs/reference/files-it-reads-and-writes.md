---
title: Files it reads and writes
type: reference
summary: .rs0n, CSV, HackerOne, Burp and OpenAPI.
---

## The list

Every file format Ars0n Framework v2 imports, exports, or reads from disk:

| Format / extension | Direction | Where in the app | Size / format rules | What it contains |
| --- | --- | --- | --- | --- |
| **`.rs0n`** (`rs0n-export-<stamp>.rs0n`) | Read and write (`admin`) | **Settings > Data** (Export / Import) | Gzip-compressed archive; max upload **2 GB** (`2048 MB` on Caddy). Reads `1.0`, `2.0` and `2.1`, writes `2.1`. | Portable target database export: scope targets, `parent_id` links, workflow assignments, scans, subdomains, live servers, screenshots, endpoints, attack vectors, request flows, notes, goals, and threat models. Tokens, cookies and passwords are replaced with `[REDACTED-...]` marks by default, also inside recorded requests and responses. Never contains global API keys, Master KEK, or user accounts. |
| **CSV bundle** (`ars0n-csv-export-<stamp>.zip`) | Write (`admin`) | **Settings > Data > Export data** | Standard ZIP of UTF-8 CSV files; optional **Curated only** mode. | Spreadsheet-ready exports of target subdomains, live web servers, endpoints, and scan results. Tokens, cookies and passwords are replaced with marks. |
| **HackerOne scope CSV** (`.csv`) | Read | **Scope targets > Import CSV** | Standard HackerOne program scope CSV. | Wildcard and URL targets that are eligible for submission, and deny rules for the hosts that are out of scope. The review lists every other row and why it is left out. |
| **Custom workflow JSON** (`<slug>.workflow.json`) | Read and write | **Workflows** catalog and workflow editor | UTF-8 JSON (`ars0n-workflow` v1 schema); validated strictly on import. | Custom workflow `name`, `base` (`company`, `wildcard`, `url`), step order, `parent` links, disabled tool IDs (`off_tools`), and nested workflow selections. |
| **OpenAPI / Swagger** (`.json`, `.yaml`, `.yml`) | Read | **Tools > API populator** | OpenAPI 3.0, OpenAPI 3.1 or Swagger 2.0, in JSON or YAML. Parts in other files are not read. | API paths, HTTP methods, parameters, and request schemas used to seed Burp Suite (`admin`, local mode only). |
| **Burp Suite URL list** (plain text) | Read | **Tools > URL populator** | Hostnames or URLs, one per line or separated by commas. A comma inside a URL stays part of it. | Deduplicated URLs sent through your local Burp proxy (`127.0.0.1:8080` by default). |
| **Wordlists** (`.txt`) | Read and write (`admin` upload) | `./wordlists` directory and **FFUF > Configure** | Plain-text newline-separated words/paths. Mounted read-only (`ro`) into scanner containers. | Custom path, parameter, and subdomain brute-force wordlists. |
| **PostgreSQL custom dump** (`.dump`) | Read and write (host CLI) | `pg_dump -Fc` / `pg_restore` | Binary custom format written inside container (`-f /tmp/backup.dump`) then copied via `docker cp`. | Full database backup including users, encrypted vault rows, custom workflows, and all targets. Requires matching Master KEK to decrypt secrets. |
| **Master KEK backup** (`.ars0n_master_key`) | Read and write (host CLI) | `api_secrets` volume (`/app/temp/.ars0n_master_key`) or `ARS0N_MASTER_KEY` | 32-byte encryption key (64 hex characters when passed via env var). | Encrypts and decrypts API keys, AI keys, OOB webhook secrets, TOTP secrets, and stored target sessions. |
| **Chrome extension archive** (`.zip`) | Write (developer CLI) | `node scripts/package-extension.mjs` | Deterministic ZIP under `dist/ars0n-manual-crawl-extension-<version>.zip`. | Packaged Manifest V3 browser extension excluding test files and Markdown docs. |

## Notes

- **Security boundaries on import:** `.rs0n` uploads enforce a strict table allowlist, gzip expansion checks, SSRF filtering on URL imports, and quiet import behavior (never auto-starting scans or session keepers).
- **Safe self-reimport:** Importing a redacted `.rs0n` export back into the install it came from never overwrites existing live credentials with `[REDACTED-...]` marks.

## Related pages

- [Export your data](../guides/export-your-data.md)
- [Import a .rs0n file](../guides/import-a-rs0n-file.md)
- [Build your own workflow](../workflows/build-your-own-workflow.md)
- [Send URLs or an API file to Burp](../guides/send-urls-or-an-api-file-to-burp.md)
