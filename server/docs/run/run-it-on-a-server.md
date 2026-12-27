---
title: Run it on a server
type: how-to
summary: Your own domain, HTTPS and secrets.
---

## Before you start

- Prepare a Linux `x86_64` or `arm64` VPS with Docker Engine and Docker Compose v2 (`docker compose version`):
  - **Full stack:** 16 GB RAM, 4+ vCPU, 60+ GB SSD recommended.
  - **Lightweight profile (`core` or `core + recon`):** 4 to 8 GB RAM, 2+ vCPU, 25+ GB SSD.
- Create a DNS `A` (and optional `AAAA`) record pointing your subdomain (for example `ars0n.northwind.example`) to the server's public IP.
- Open only TCP `80`, TCP `443`, and UDP `443` on your cloud firewall. Keep PostgreSQL (`5432`), API (`8443`), Broker (`23750`), and MCP (`3001`) closed to the internet.

## Steps

### 1. Create production secrets in `.env`

`docker-compose.prod.yml` enables `ARS0N_PUBLIC_MODE=true` and refuses to boot if any required secret is missing or weak. Create `.env` in the repo root and lock down its permissions:

```bash
cat > .env <<EOF
ARS0N_DOMAIN=ars0n.northwind.example
ARS0N_MASTER_KEY=$(openssl rand -hex 32)
ARS0N_BROKER_TOKEN=$(openssl rand -hex 32)
DB_PASSWORD=$(openssl rand -hex 24)
DB_APP_PASSWORD=$(openssl rand -hex 24)
DB_MCP_RO_PASSWORD=$(openssl rand -hex 24)
# The Compose files of this install. Every docker compose command, build.sh and update.sh read them here.
COMPOSE_PATH_SEPARATOR=,
COMPOSE_FILE=docker-compose.yml,docker-compose.ghcr.yml,docker-compose.prod.yml
# Optional: set a known first-run setup token instead of reading it from docker logs
# ARS0N_BOOTSTRAP_TOKEN=$(openssl rand -hex 24)
EOF
chmod 600 .env
```

> [!WARNING]
> **Store a separate offline copy of `ARS0N_MASTER_KEY`.** All encrypted API keys, TOTP secrets, and saved session tokens in PostgreSQL depend on this key. You can also mount it as a read-only secret file at `/run/secrets/ars0n_master_key` (`ARS0N_MASTER_KEY_FILE`).

### 2. Fix `./wordlists` ownership for the non-root `api` user

```bash
chown -R 1000:1000 ./wordlists
```

### 3. Get the images and start

With ready-made images this takes 2 to 5 minutes:

```bash
docker compose pull
docker compose up -d
```

On a small server (4 to 8 GB RAM), put `docker-compose.profiles.yml` in the `COMPOSE_FILE` line as well, before `docker-compose.prod.yml`. Then only the core starts, and each scanner starts when you use it:

```bash
docker compose --profile full pull
docker compose --profile full up --no-start
docker compose up -d
```

To build from source instead, take `docker-compose.ghcr.yml` out of the `COMPOSE_FILE` line. The script also starts the app:

```bash
./build.sh
```

### 4. Finish first-run admin setup

1. Read the one-time setup token from the API logs (unless you set `ARS0N_BOOTSTRAP_TOKEN`):

```bash
docker logs ars0n-framework-v2-api-1 2>&1 | grep -i bootstrap
```

2. Open `https://ars0n.northwind.example/setup` in your browser, paste the token, and create your admin account.
3. Immediately enroll a Passkey (bound automatically to `ARS0N_RP_ID=${ARS0N_DOMAIN}`) or TOTP MFA under **Account & Security**.

### 5. Install cloud metadata and scanner egress rules

Run the firewall hardening script on your VPS so scanner containers cannot reach cloud metadata (`169.254.169.254`) or private subnets. See [Network and firewall](./network-and-firewall.md) and [Harden a server](../security/harden-a-server.md).

## Check that it worked

1. Run the environment doctor on the VPS:

```bash
node scripts/doctor.mjs
```

2. Confirm HTTPS and API health from outside the server:

```bash
curl -sS https://ars0n.northwind.example/api/version
```

## If something goes wrong

- **`api` exits on startup in public mode:** Check `docker logs ars0n-framework-v2-api-1` for missing `ARS0N_MASTER_KEY`, `ARS0N_BROKER_TOKEN`, or weak `DB_PASSWORD`.
- **`port is already allocated` on port `80` or `443`:** Another web server runs on this machine. Stop it, then run `docker compose up -d`.
- **Port `80` shows the app without HTTPS:** Compose did not use the server file. Check the two `COMPOSE_` lines in `.env`, then run `docker compose up -d --remove-orphans`.
- **Caddy cannot issue a TLS certificate:** Confirm DNS points to the VPS IP and ports `80` and `443` are open in your cloud firewall.
- **Behind Cloudflare:** Set SSL/TLS mode to **Full (strict)**. Prefer Streamable HTTP (`/mcp`) over legacy SSE (`/sse`), or use DNS-only mode, because Cloudflare enforces a 100-second idle timeout on proxied HTTP connections.

## Related pages

- [Harden a server](../security/harden-a-server.md)
- [Network and firewall](./network-and-firewall.md)
- [Back up](./back-up.md)
- [Check health and logs](./check-health-and-logs.md)
