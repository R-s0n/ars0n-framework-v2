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

### 1. Check the Burp Suite proxy settings

1. Click **Tools** in the top bar.
2. Check **Proxy IP address** (default `127.0.0.1`) and **Proxy port** (default `8080`), and click **Save proxy settings** when you changed them.
   Both tools use this one saved proxy. It is the same setting as under **Settings > Integrations**. If you change it here and click **Populate Burp**, it is saved first.

### 2. Populate Burp from a list of URLs or domains

1. Stay on the **URL populator** tab.
2. Paste domains or URLs into the list, one per line or separated by commas, for example `app.example.com` and `http://api.example.com:8080/v1/health`.
   A URL goes out as you typed it. A comma inside a URL, such as `?ids=1,2`, stays part of the URL.
3. Pick the protocol for entries without `http://` or `https://`.
4. Click **Verify list**. It shows the URLs that go out and names the entries that are no web address.
5. Click **Populate Burp**.

### 3. Populate Burp from an OpenAPI or Swagger file

1. Open the **API populator** tab and choose an OpenAPI 3.0, OpenAPI 3.1 or Swagger 2.0 file (JSON or YAML).
2. Check **Address of the API**. It comes from the file. If the file does not name a host, type the address, for example `https://api.example.com`.
3. Type an **API key or token** if the API needs one. It is sent where the file says, as a header, a cookie or a query parameter.
4. Select the endpoints. **PUT**, **PATCH** and **DELETE** are not selected at first, because they can change or delete data. Open a row to see the full request.
5. Click **Populate Burp**. If the file gives no value for a required field, the app asks you for it. A field that you leave empty is sent with the example shown in it.

Parts of the API that are in another file (`$ref` to a file or a URL) are not read. Those endpoints have a note in the table.

## Check that it worked

- Open Burp Suite and check **Proxy > HTTP history** and **Target > Site map**.
- Every sent URL or API request appears inside Burp ready for Intruder, Repeater, or manual inspection.
- The page says how many requests got an answer and gives the reason for those that failed. A `502` or `504` counts as failed, because Burp gives those when it cannot reach the site.

## If something goes wrong

- **Nothing gets through on local Docker:** Make sure Burp's proxy listener is reachable from Docker (on Windows/macOS via `host.docker.internal`, or bind Burp to all interfaces / the Docker bridge interface on Linux) and is not blocked by your host firewall.
- **`403` when you send:** Confirm you are signed in as an `admin` and that `ARS0N_ENABLE_LOCAL_BURP` is not disabled on a server install. There, a Burp proxy with a private address also needs `ARS0N_ALLOW_PRIVATE_TARGETS=true` in `.env`.
- **Could not read the API file:** Check that the file is valid JSON or YAML and has a `paths` object.

## Related pages

- [Integrations](../reference/integrations.md)
- [Files it reads and writes](../reference/files-it-reads-and-writes.md)
- [Read, filter and export results](./read-filter-and-export-results.md)
- [Replay and change a request](./replay-and-change-a-request.md)
