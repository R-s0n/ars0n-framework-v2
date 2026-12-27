---
title: Send URLs or an API file to Burp
type: how-to
summary: The Tools page, step by step.
---

## Before you start

- Run Burp Suite locally with its proxy listener active (default `127.0.0.1:8080`).
- Sending requests through the local Burp Suite bridge (`/burpsuite/populate`) requires the **`admin`** role and is enabled on local installs only. In public VPS mode (`docker-compose.prod.yml`), the local Burp bridge is disabled (`ARS0N_ENABLE_LOCAL_BURP=false`) and `host.docker.internal` is removed.
- Make sure every URL or API endpoint you send belongs to an authorized target.

## Steps

### 1. Verify your Burp Suite proxy settings

1. Click **Tools** in the top bar (or jump there from a **Send to Burp** action inside a results table).
2. Confirm your **Burp Proxy IP** (default `127.0.0.1`) and **Burp Proxy Port** (default `8080`). You can also save these defaults under **Settings > Integrations**.
3. Click **Verify proxy** to confirm Ars0n Framework can reach your running Burp proxy listener.

### 2. Populate Burp from a list of URLs or domains

1. Stay on the **URL Populator** tab inside the **Tools** page.
2. Paste newline-separated or comma-separated domains or URLs (for example `app.northwind.example`, `api.northwind.example/v1/health`) into the input box.
   Ars0n Framework deduplicates the list automatically.
3. Pick the default protocol (`https` or `http`) for bare hostnames.
4. Click **Populate Burp** and watch the progress counter as each URL is proxied through Burp Suite so it appears in your Burp **Target > Site map** and **Proxy > HTTP history**.

### 3. Populate Burp from an OpenAPI / Swagger file

1. Switch to the **OpenAPI / Swagger** tab on the **Tools** page.
2. Upload or paste an OpenAPI 3.x or Swagger 2.0 specification (both **JSON** and **YAML** are supported).
3. Review the parsed list of endpoints (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `HEAD`), base URL, parameters, and generated example request bodies.
   Endpoints whose required fields have no schema example are flagged so you can fill in valid values before sending.
4. Select the endpoints you want to seed and click **Populate Burp**.

## Check that it worked

- Open Burp Suite and check **Proxy > HTTP history** and **Target > Site map**.
- Every sent URL or API route appears inside Burp ready for Intruder, Repeater, or manual inspection.

## If something goes wrong

- **Proxy verification fails on local Docker:** Make sure Burp's proxy listener is reachable from Docker (on Windows/macOS via `host.docker.internal`, or bind Burp to all interfaces / the Docker bridge interface on Linux) and is not blocked by your host firewall.
- **`403` on `/burpsuite/populate`:** Confirm you are signed in as an `admin` and that `ARS0N_ENABLE_LOCAL_BURP` is not disabled on a server install. There, a Burp proxy with a private address also needs `ARS0N_ALLOW_PRIVATE_TARGETS=true` in `.env`.
- **OpenAPI parse error:** Validate that your JSON or YAML syntax is well-formed and includes a `paths` object.

## Related pages

- [Integrations](../reference/integrations.md)
- [Files it reads and writes](../reference/files-it-reads-and-writes.md)
- [Read, filter and export results](./read-filter-and-export-results.md)
- [Replay and change a request](./replay-and-change-a-request.md)
