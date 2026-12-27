---
title: From a company name to its attack surface
type: tutorial
summary: The whole Company workflow with a practice company.
---

## What you will have at the end

You will take an organization name (`Northwind Group`), discover its ASNs, IP ranges, live on-prem web servers, root domains, and cloud assets, merge everything into **Full attack surface**, and promote discovered root domains and web servers into child Wildcard and URL targets.

## Before you start

- Sign in to Ars0n Framework v2.
- Confirm your bug bounty program or engagement authorizes company-wide discovery for the organization you test.
- Optional: add API keys under **Settings > API keys** (SecurityTrails, GitHub, Shodan, Censys) if you want to run keyed root-domain sources in addition to free keyless sources.

## Step by step

1. Click **Add scope target**, pick **Company**, type `Northwind Group` (or your authorized company name), and click **Add scope target**.
2. Open **ASN and network ranges** in the left rail.
   Run **Amass Intel** and **Metabigor** to collect ASNs and CIDR blocks owned by the organization. Click **Consolidate** inside this step to review, trim out third-party hosting ranges, and save verified network ranges.
   A green unlock banner appears once verified ranges exist.
3. Open **Live web servers (on-prem)** (nested under **ASN and network ranges**).
   Run **IP and port scan** to discover live web servers listening inside the verified IP blocks.
4. Open **Root domains (no API key)** and run **CTL** (certificate transparency), **Google dorking**, and **Reverse Whois** to collect root domains belonging to the company.
   If you added provider keys, open **Root domains (API key)** and run **SecurityTrails**, **GitHub Recon Tools**, **Shodan CLI / API**, and **Censys**.
5. Open **Consolidate root domains** and run **Consolidate**.
   Review the merged list and remove unrelated or third-party domains before continuing.
6. Open **Wildcard workflow** (nested under **Consolidate root domains**).
   Select one or more verified root domains (such as `northwind.example`) and promote them into child Wildcard targets (`*.northwind.example`). Each child links back to `Northwind Group`.
7. Open **Cloud assets (DNS)** and **Cloud assets (brute force and crawl)** to run **Amass Enum**, **DNSx**, **Cloud Enum**, and **Katana** across your verified root domains for S3 buckets, Azure blobs, GCP storage, and cloud apps.
8. Open **Full attack surface** and click **Consolidate**.
   Every ASN, network range, live on-prem server, root domain, cloud asset, and wildcard finding merges into one inventory (preserving any manual assets you added).
9. Open **Nuclei scanning**, pick your templates and severities, and run a targeted scan across the verified attack surface.

## Check your result

- **Full attack surface** shows counts across network ranges, live web servers, root domains, and cloud assets.
- Opening the target switcher shows your promoted child Wildcard and URL targets indented neatly under `Northwind Group`.
- Clicking a child target shows the clickable parent path at the top of the left rail.

## What to try next

- [From one wildcard to live web servers](./from-one-wildcard-to-live-web-servers.md)
- [A workflow inside a workflow](../workflows/a-workflow-inside-a-workflow.md)
- [Build your own workflow](../workflows/build-your-own-workflow.md)
