---
title: Catch out-of-band callbacks
type: how-to
summary: Webhooks and collectors for blind bugs.
---

## Before you start

- Configuring or testing global OOB webhook settings requires the **`admin`** role.
- Choose an out-of-band (OOB) callback receiver you control. Ars0n Framework supports five provider options out of the box:
  - **`rs0n_io`** (paid private OAST webhooks at `rs0n.io/webhook`, with automatic collector sync and creation via `https://api.rs0n.io/v1/webhook`)
  - **`webhook_site`** (Webhook.site)
  - **`interactsh`** (self-hosted or managed Interactsh)
  - **`burp_collaborator`** (Burp Collaborator)
  - **`custom`** (any HTTP-pollable receiver or self-hosted callback server you run)

## Steps

### 1. Configure your global OOB collector

1. Click **Settings** in the top bar and open the **OOB and webhooks** tab.
2. Choose your **Provider** (`rs0n.io`, `Webhook.site`, `Interactsh`, `Burp Collaborator`, or `Custom`).
3. Fill in the connection fields:
   - **For `rs0n.io`:** Paste your `rs0n.io` API key and click **Sync collector** (or **Create collector**). The other fields fill in by themselves.
   - **For other providers:** Enter the **Webhook URL** (where targets send callbacks), the **URL with the received requests** (if the provider has one), and the **Header for reading the results** if that URL needs a key.
4. Click **Save OOB settings**. Secrets (API keys and auth headers) are encrypted at rest with AES-256-GCM under your Master KEK and are never echoed back in plaintext on subsequent reads.

### 2. Test the collector

1. Click **Test webhook** in **Settings > OOB and webhooks**.
2. Ars0n Framework verifies that the configured endpoint is reachable (and pollable if a results URL is set) and records a verified timestamp.

### 3. Use it automatically in blind scans

Once saved globally, tools that test blind callbacks (such as **REcollapse**, **Nuclei DAST**, and **Server-side request forgery** workflows) inherit your webhook URL automatically unless you override it on a specific target.

## Check that it worked

- **Settings > OOB and webhooks** displays a **Configured** and **Verified** status with your masked credential preview (for example `****abcd`).
- Running a blind callback check against an authorized test target delivers DNS or HTTP callbacks to your collector.

## If something goes wrong

- **Test fails with DNS or TLS error:** Check that your listening URL is reachable from the `api` and `scanner-net` containers and uses a valid certificate.
- **`403 admin_required`:** Ask an instance `admin` to configure the global OOB webhook under **Settings > OOB and webhooks**.
- **Want zero external third-party OOB traffic:** Run your own self-hosted Interactsh or custom callback receiver and choose the `custom` or `interactsh` provider.

## Related pages

- [OOB and webhooks](../reference/oob-and-webhooks.md)
- [Server-side request forgery](../workflows/url/redirect-ssrf.md)
- [What leaves your computer](../security/what-leaves-your-computer.md)
- [How secrets are stored](../security/how-secrets-are-stored.md)
