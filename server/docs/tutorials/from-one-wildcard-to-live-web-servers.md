---
title: From one wildcard to live web servers
type: tutorial
summary: Collect, merge, probe, and pick the servers worth your time.
---

## What you will have at the end

You will run all three discovery rounds on a Wildcard target (`*.northwind.example`), capture screenshots and metadata, rank every live server by ROI score in **Decision point**, and promote your highest-value hosts into child URL workflows.

## Before you start

- Have an authorized Wildcard target added (for example `*.northwind.example`), either standalone or promoted from a Company target.
- Optional: set polite rate limits under **Settings > Rate limits** and program headers under **Settings > Custom HTTP** before running active probing.

## Step by step

1. Select `*.northwind.example` in the target switcher.
2. Open **Active enumeration** and run **Amass Enum** for DNS records and active subdomain discovery.
3. Open **Subdomain scraping** and run **Passive OSINT**, **Assetfinder**, **GAU**, **CTL**, and **Subfinder** in parallel. These query public archives, certificates, and passive datasets without touching the target.
4. Open **Consolidate and probe, round 1**.
   Click **Consolidate** to merge every subdomain discovered so far, then run **httpx** to verify which subdomains answer over HTTP or HTTPS.
5. Open **Brute force** (nested under round 1).
   Run **CeWL** against live sites to build a target-specific wordlist, then run **ShuffleDNS** to brute-force additional subdomains with wildcard filtering.
6. Open **Consolidate and probe, round 2**, click **Consolidate**, and run **httpx** again. Every round probes the whole list, not only the new subdomains, so a long list takes several minutes each time.
7. Open **JavaScript and link discovery** and run **GoSpider** and **Subdomainizer** to extract hostnames and endpoints referenced inside live pages and JavaScript bundles.
8. Open **Consolidate and probe, round 3**, click **Consolidate**, and run **httpx** one last time.
9. Open **Decision point**.
   Click **Capture** on **Metadata reconnaissance** to gather TLS details, security headers, tech stacks, and screenshots. Then open **ROI report** in the **More actions** menu of the card to see which live servers score highest (login portals, API gateways, admin panels, staging hosts).
10. Open **URL workflow** (nested under **Decision point**), pick the top 2 or 3 high-ROI servers (for example `https://app.northwind.example`), and add them as child URL targets.
11. Optional: open **Nuclei scanning** to run curated vulnerability templates against the live web server list.

> [!NOTE]
> **Want to run rounds 1 through 3 automatically?** Use the **Auto scan** button in the Wildcard workspace header or schedule multiple Wildcard targets from **Global scans**. See [Scan a wildcard automatically](../guides/scan-a-wildcard-automatically.md).

## Check your result

- Each consolidation round grows or stabilizes your unique subdomain count, and **httpx** lists every responding host with status codes and titles.
- The **ROI report** shows screenshots, technology fingerprints, and ROI scores, highest first.
- Your chosen URL targets appear indented under `*.northwind.example` in the target switcher.

## What to try next

- [From a login page to a ranked list of inputs](./from-a-login-page-to-a-ranked-list-of-inputs.md)
- [Scan a wildcard automatically](../guides/scan-a-wildcard-automatically.md)
- [Decision point](../workflows/wildcard/decision-point.md)
