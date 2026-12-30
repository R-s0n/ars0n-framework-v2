---
title: Containers, ports and volumes
type: reference
summary: All 59 services and where data is kept.
---

## The list

<!-- generated:containers -->
Total services defined in `docker-compose.yml`: **59**. Named volumes: **9** (`api_secrets`, `api_temp`, `broker_token`, `caddy_config`, `caddy_data`, `ffuf_ipc`, `mcp_exports`, `postgres_data`, `session_keeper_ipc`).

| Service | Published ports | Networks | Profiles | Volumes |
| --- | --- | --- | --- | --- |
| `api` | - | edge-net, control-net | default | `api_temp`, `api_secrets`, `broker_token`, `ffuf_ipc`, `session_keeper_ipc`, `./wordlists` |
| `arjun` | - | scanner-net | recon, full | `./wordlists` |
| `assetfinder` | - | scanner-net | recon, full | - |
| `cacheboom` | - | scanner-net | vectors, full | - |
| `cewl` | - | scanner-net | recon, full | - |
| `clairvoyance` | - | scanner-net | vectors, full | `./wordlists` |
| `client` | - | edge-net | default | - |
| `cloud_enum` | - | scanner-net | recon, full | - |
| `commix` | - | scanner-net | vectors, full | `./wordlists` |
| `dalfox` | - | scanner-net | vectors, full | `./wordlists` |
| `db` | - | control-net | default | `postgres_data` |
| `db-init` | - | control-net | default | `./docker/db/provision-roles.sh` |
| `dnsx` | - | scanner-net | recon, full | - |
| `docker-broker` | - | control-net | default | `/var/run/docker.sock`, `broker_token` |
| `domdig` | - | scanner-net | vectors, full | `./wordlists` |
| `ffuf` | - | scanner-net | recon, full | `./wordlists`, `ffuf_ipc` |
| `forbidden` | - | scanner-net | vectors, full | `./wordlists` |
| `gau` | - | scanner-net | recon, full | - |
| `ghauri` | - | scanner-net | vectors, full | `./wordlists` |
| `git-dumper` | - | scanner-net | vectors, full | `./wordlists` |
| `github-recon` | - | scanner-net | recon, full | - |
| `gittools` | - | scanner-net | vectors, full | `./wordlists` |
| `gospider` | - | scanner-net | recon, full | - |
| `graphql-cop` | - | scanner-net | vectors, full | `./wordlists` |
| `graphw00f` | - | scanner-net | vectors, full | `./wordlists` |
| `http2smugl` | - | scanner-net | vectors, full | - |
| `httpx` | - | scanner-net | recon, full | - |
| `jwt-tool` | - | scanner-net | vectors, full | `./wordlists` |
| `katana` | - | scanner-net | recon, full | - |
| `lfihunt` | - | scanner-net | vectors, full | - |
| `lfimap` | - | scanner-net | vectors, full | `./wordlists` |
| `linkfinder` | - | scanner-net | recon, full | - |
| `mantra` | - | scanner-net | vectors, full | `./wordlists` |
| `mcp-server` | `127.0.0.1:${ARS0N_MCP_PORT:-3001}:3001` | edge-net, control-net | default | `mcp_exports` |
| `metabigor` | - | scanner-net | recon, full | - |
| `nginx` | `${ARS0N_HTTP_PORT:-80}:8080` | edge-net | dev-only | - |
| `nomore403` | - | scanner-net | vectors, full | `./wordlists` |
| `nuclei` | - | scanner-net | recon, full | `./wordlists` |
| `oracle` | - | scanner-net, control-net | default | - |
| `pphack` | - | scanner-net | vectors, full | `./wordlists` |
| `recollapse` | - | scanner-net | vectors, full | - |
| `session-keeper` | - | keeper-egress-net | default | `session_keeper_ipc` |
| `shuffledns` | - | scanner-net | recon, full | `./docker/shuffledns/wordlists` |
| `smugglex` | - | scanner-net | vectors, full | `./wordlists` |
| `snallygaster` | - | scanner-net | vectors, full | `./wordlists` |
| `sqlidetector` | - | scanner-net | vectors, full | - |
| `sqlmap` | - | scanner-net | vectors, full | `./wordlists` |
| `ssrfmap` | - | scanner-net | vectors, full | - |
| `sstimap` | - | scanner-net | vectors, full | - |
| `subdomainizer` | - | scanner-net | recon, full | - |
| `subfinder` | - | scanner-net | recon, full | - |
| `tinja` | - | scanner-net | vectors, full | `./wordlists` |
| `trufflehog` | - | scanner-net | vectors, full | `./wordlists` |
| `upload-bypass` | - | scanner-net | vectors, full | `./wordlists` |
| `waf-probe` | - | scanner-net | recon, full | - |
| `waybackurls` | - | scanner-net | recon, full | - |
| `wcvs` | - | scanner-net | vectors, full | `./wordlists` |
| `x8` | - | scanner-net | recon, full | `./wordlists` |
| `xssfuzz` | - | scanner-net | vectors, full | `./wordlists` |
<!-- /generated -->

## Notes

Only `nginx` (port 80) and `mcp-server` (loopback `127.0.0.1:3001`) publish host ports in the default local stack. All scanner containers stay on isolated Docker networks.

### Custom tools network and switch

When `ARS0N_CUSTOM_TOOLS=1` (the default in `docker-compose.yml`), `docker-broker` creates an isolated bridge network named `${COMPOSE_PROJECT_NAME}_custom-tools-net` (`br-ars0n-tools`, inter-container communication disabled) the first time a custom tool runs. It uses `ARS0N_TOOLS_SUBNET` if set, or selects the first free `/24` subnet in `10.201.50.0/24` through `10.201.59.0/24`. `scripts/setup-egress-firewall.sh` and `scripts/doctor.mjs` cover `br-ars0n-tools` alongside `br-ars0n-scan` and `br-ars0n-keep`. When `ARS0N_CUSTOM_TOOLS` is unset, both `api` and `docker-broker` turn custom tools off completely.

## Related pages

- [How it is built](../run/how-it-is-built.md)
- [Use less memory](../run/use-less-memory.md)
- [How scanners are kept apart](../security/how-scanners-are-kept-apart.md)
