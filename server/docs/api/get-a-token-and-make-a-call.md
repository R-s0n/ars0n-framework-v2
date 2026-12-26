---
title: Get a token and make a call
type: how-to
summary: Create a token, choose read or write, send one request.
---

## Before you start

- Sign in to Ars0n Framework v2 (both `admin` and `member` accounts can create personal API tokens).
- Decide whether your script only needs to read data (`api:read`) or also create targets, launch scans, and update notes (`api:read` + `api:write`).
- Remember that every token runs as your user account and respects your instance role (`admin` vs. `member`) and per-target ACLs (`owner`, `editor`, `viewer`).

## Steps

### 1. Mint a personal API token

1. Click your account name in the top-right corner and open **Account & Security**.
2. Go to the **API Tokens** tab and click **Create token**.
3. Choose **Command line** (`api`) as the client type, enter a clear name (for example `Daily target sync`), choose an expiration (default `90` days), and pick the smallest scopes needed:
   - **`api:read`:** Read-only `GET` endpoints across targets you can access.
   - **`api:write`:** Mutating `POST`, `PUT`, `PATCH`, and `DELETE` endpoints (plus legacy mutating scan triggers) on targets where you have edit permission.
4. Click **Create** and copy the generated token immediately. It is displayed once and stored hashed in PostgreSQL.

### 2. Store the token in an environment variable

Never hardcode tokens in scripts you commit to Git:

```tabs:os
=== Windows
$env:ARS0N_TOKEN = "YOUR_TOKEN_HERE"
=== macOS and Linux
export ARS0N_TOKEN="YOUR_TOKEN_HERE"
```

### 3. Send your first API call

All browser and external requests go through the `/api` prefix (`http://localhost/api/...` locally, or `https://your-domain.example/api/...` on a server). Bearer-authenticated API calls do not require a browser CSRF cookie.

```tabs:lang
=== cURL
curl -sS http://localhost/api/scopetarget/read \
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os
import requests

resp = requests.get(
    "http://localhost/api/scopetarget/read",
    headers={"Authorization": f"Bearer {os.environ['ARS0N_TOKEN']}"},
    timeout=15,
)
print(resp.status_code, resp.json())
=== JavaScript
const resp = await fetch("http://localhost/api/scopetarget/read", {
  headers: {
    Authorization: `Bearer ${process.env.ARS0N_TOKEN}`,
  },
});
console.log(resp.status, await resp.json());
```

## Check that it worked

- The request returns HTTP `200 OK` with a JSON array of the scope targets visible to your account (or `[]` if you have not added a target yet).
- Sending a `POST` request with an `api:read`-only token fails with HTTP `403` and `"error": "insufficient_scope"`.

## If something goes wrong

- **`401 unauthorized`:** Confirm you sent `Authorization: Bearer <token>` with no trailing newline or typo, and verify the token has not been revoked or expired under **Account & Security**.
- **`403 admin_required`:** The endpoint is an instance-administration route (such as `/api/api-keys`, `/admin/users`, or `/api/database-export`), which requires an `admin` account.
- **`403 target_access_denied`:** Your account does not have read or write access on that restricted target.

## Related pages

- [Answers and errors](./answers-and-errors.md)
- [Targets](./targets.md)
- [Scans](./scans.md)
- [Roles and permissions](../reference/roles-and-permissions.md)
