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
DOCKER_SOCK_GID=$(stat -c '%g' /var/run/docker.sock)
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

### 3. Pull ready-made images or build from source

For the fastest install (2 to 5 minutes), pull prebuilt GHCR images with the production overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.prod.yml pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.prod.yml up -d
```

On a smaller VPS (4 to 8 GB RAM), include `docker-compose.profiles.yml` and `--profile recon`:

```bash
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.profiles.yml -f docker-compose.prod.yml --profile recon pull
docker compose -f docker-compose.yml -f docker-compose.ghcr.yml -f docker-compose.profiles.yml -f docker-compose.prod.yml --profile recon up -d
```

If you prefer building from source on the VPS, run `./build.sh` first, then start with the production overlay:

```bash
chmod +x build.sh
./build.sh
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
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
- **Caddy cannot issue a TLS certificate:** Confirm DNS points to the VPS IP and ports `80` and `443` are open in your cloud firewall.
- **Behind Cloudflare:** Set SSL/TLS mode to **Full (strict)**. Prefer Streamable HTTP (`/mcp`) over legacy SSE (`/sse`), or use DNS-only mode, because Cloudflare enforces a 100-second idle timeout on proxied HTTP connections.

## Related pages

- [Harden a server](../security/harden-a-server.md)
- [Network and firewall](./network-and-firewall.md)
- [Back up](./back-up.md)
- [Check health and logs](./check-health-and-logs.md)
