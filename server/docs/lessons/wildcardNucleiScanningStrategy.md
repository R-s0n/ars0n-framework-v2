---
title: Configuring Wildcard Nuclei Scans Safely
type: lesson
summary: Selecting the right template categories, severity filters, exclusions, and rate limits keeps wildcard Nuclei runs fast, accurate, and compliant with bug bounty program rules.
---

Selecting the right template categories, severity filters, exclusions, and rate limits keeps wildcard Nuclei runs fast, accurate, and compliant with bug bounty program rules.

## Template Selection and Rate Pacing

Use template categories and severity checkboxes to focus on high-signal checks first. Narrow noisy templates using the Exclusions tab rather than ignoring alerts after a scan finishes.

Lower rate limits and concurrency for smaller or rate-sensitive estates, and add required program identification headers in Settings, Custom HTTP.

### Key points

- Combine broad exposure/CVE categories with stack-specific individual templates
- Use custom headers in Settings, Custom HTTP when programs require researcher attribution
- Respect rate limits to avoid WAF blocks that hide real findings across remaining hosts

## Practical tips

- Save your Nuclei configuration once and reuse it as new live servers appear in later rounds
- Export or promote confirmed findings into Notes and your URL workflow for manual verification
