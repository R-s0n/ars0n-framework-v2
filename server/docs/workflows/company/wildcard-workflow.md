---
title: Wildcard workflow
type: step
summary: Work each root domain in its own Wildcard workflow.
---

## What this step is for

Promote verified root domains discovered inside your Company target into dedicated child **Wildcard** targets (`*.northwind.example`) so you can run subdomain enumeration, consolidation, probing, and ROI ranking on each domain separately.

## What it needs

Consolidated root domains from [Consolidate root domains](./consolidate-root-domains.md) for the active Company target (for example `Northwind Group`).

## Do this

1. Review the consolidated root domains listed for your Company target.
2. Confirm that each domain you pick is genuinely owned by the company and inside your written authorization.
3. Click **Add** (or **Open**) next to a root domain to create or open its child Wildcard target (for example `*.northwind.example`).
   - If that Wildcard target already exists, Ars0n Framework reuses it instead of creating a duplicate.
   - If the parent Company target is **restricted**, the new child Wildcard target stays **restricted** with the same collaborators.
4. Open the child Wildcard target to begin subdomain discovery. Any ASNs, network ranges, and subdomains discovered under the child flow back into the Company target's [Full attack surface](./attack-surface.md) when you consolidate.

## What good looks like

Each verified root domain belonging to the organization has a clean child Wildcard target linked to its parent Company target, while third-party or out-of-scope domains are left out.

## The tools

This step is a built-in workflow handoff rather than a standalone scanner. Each promoted domain opens a full Wildcard workflow starting at [Active enumeration](../wildcard/active-enumeration.md) and [Subdomain scraping](../wildcard/subdomain-scraping.md).

## What comes next

- [Subdomain scraping](../wildcard/subdomain-scraping.md): Collect subdomains for the promoted wildcard domain from passive public sources.
- [Full attack surface](./attack-surface.md): Consolidate company ranges, root domains, cloud assets, and wildcard findings together.
