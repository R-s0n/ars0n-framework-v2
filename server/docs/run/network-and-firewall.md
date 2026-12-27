---
title: Network and firewall
type: how-to
summary: Ports, outgoing traffic and private addresses.
---

## Before you start

- Understand the four Docker bridge networks created by `docker-compose.yml`:
  - `edge-net`: public edge (`nginx` or `caddy`), `client`, `api`, `mcp-server`.
  - `control-net` (`internal: true`): private control plane for `api`, `db`, `docker-broker`, `mcp-server`, and `oracle` with no direct internet route.
  - `scanner-net` (fixed Linux bridge `br-ars0n-scan`): 50 scanner containers plus `oracle`.
  - `keeper-egress-net` (fixed Linux bridge `br-ars0n-keep`): `session-keeper`.
- On a cloud VPS, you need `sudo` access on the Linux host to configure `DOCKER-USER` iptables rules and your cloud provider's security group.

## Steps

### 1. Restrict inbound ports on a server

Allow only these inbound ports in your cloud firewall or host firewall:

| Port | Protocol | Service | Local install | Server (`docker-compose.prod.yml`) |
| --- | --- | --- | --- | --- |
| `80` | TCP | `nginx` (local) or `caddy` (prod) | Bound on host | Open to internet (HTTP -> HTTPS redirect & ACME) |
| `443` | TCP / UDP | `caddy` (HTTPS + HTTP/3) | Not used | Open to internet |
| `3001` | TCP | `mcp-server` | `127.0.0.1:3001` only | **Closed** (proxied over HTTPS by Caddy) |
| `5432`, `8443`, `23750` | TCP | `db`, `api`, `docker-broker` | Internal only | **Closed** |

### 2. Block cloud metadata and private subnets from scanners (Linux VPS)

Host firewalls like `ufw` do not filter traffic leaving Docker bridges unless rules are installed in the `DOCKER-USER` chain. Because `docker-compose.yml` assigns fixed bridge names (`br-ars0n-scan` and `br-ars0n-keep`), rules survive `docker compose down` and `up`.

Run the included idempotent egress firewall script and install its systemd unit so rules persist after reboot:

```bash
chmod +x scripts/setup-egress-firewall.sh
sudo ./scripts/setup-egress-firewall.sh --install-systemd
```

This adds an `ARS0N-EGRESS` chain jumped from `DOCKER-USER` that blocks:

- Cloud metadata and link-local ranges: `169.254.0.0/16`, `100.100.100.200/32`, `fe80::/10`, `fd00:ec2::254/128`
- Loopback, RFC1918, CGNAT, and IPv6 ULA: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`

Intra-bridge access to `oracle:8000` and normal outbound internet scanning stay allowed.

### 3. Enforce AWS EC2 IMDSv2 hop limit = 1 (if on AWS)

```bash
aws ec2 modify-instance-metadata-options \
  --instance-id i-xxxxxxxxxxxxxxxxx \
  --http-tokens required \
  --http-put-response-hop-limit 1
```

### 4. Scanning private or internal lab targets (opt-in)

`session-keeper` refuses private addresses, and on a server `api` does too. Cloud metadata and the services of the framework itself are refused on every install. If you are testing an internal lab that you are allowed to test:

- Put `ARS0N_ALLOW_PRIVATE_TARGETS=true` in `.env` and run `docker compose up -d`.
- If using `setup-egress-firewall.sh` on Linux, pass `--imds-only` so cloud metadata stays blocked while private RFC1918 lab ranges remain reachable.

## Check that it worked

```bash
sudo ./scripts/setup-egress-firewall.sh --check
node scripts/doctor.mjs
```

Both commands should report the `ARS0N-EGRESS` chain active.

## If something goes wrong

- **Scanners cannot reach an authorized internal lab (`10.x` / `192.168.x`):** Put `ARS0N_ALLOW_PRIVATE_TARGETS=true` in `.env`, run `docker compose up -d`, and switch the host firewall script to `--imds-only`.
- **Caddy HTTPS fails behind a firewall:** Verify TCP `80` and TCP `443` reach Caddy without interruption.

## Related pages

- [Harden a server](../security/harden-a-server.md)
- [How scanners are kept apart](../security/how-scanners-are-kept-apart.md)
- [Run it on a server](./run-it-on-a-server.md)
- [Environment variables](../reference/environment-variables.md)
