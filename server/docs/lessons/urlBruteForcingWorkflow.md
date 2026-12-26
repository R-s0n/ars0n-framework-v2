---
title: Wordlists, Filters, and Reading ffuf Results
type: lesson
summary: Effective content discovery is mostly about two decisions - which wordlist you use, and how you filter the results.
---

Effective content discovery is mostly about two decisions: which wordlist you use, and how you filter the results. This lesson covers choosing wordlists, calibrating filters, and interpreting what ffuf finds.

## Choosing the Right Wordlist

The wordlist determines what you can find - you'll never discover a path that isn't in your list. Start with a solid general content-discovery list (SecLists' common.txt, or the raft-* lists), which cover the paths and files that exist on the widest range of servers.

Then specialize based on what you know about the target. If it runs PHP, fuzz with .php extensions; if it's a Java app, look for /actuator and .jsp; if you found an /api, switch to API-focused wordlists. A smaller list tuned to the tech stack finds more real hits per request than a giant generic list - and it's gentler on the target.

Extensions matter as much as paths. The same wordlist run with -e .bak,.old,.zip,.sql,.txt can turn up backup and config files that the base list would miss entirely. Backups and source archives are among the highest-impact content-discovery finds.

### Key points

- You can only find paths that are in your wordlist
- Start general (common.txt/raft), then specialize to the tech stack
- Targeted lists find more per request and are gentler on the target
- Add extensions (.bak, .old, .zip, .sql) to find backups and config files

## Calibrating Filters and Reading Results

The number-one reason content discovery produces garbage is an uncalibrated baseline. Many apps return '200 OK' with a friendly 'page not found' template for anything that doesn't exist. If you don't filter that, every word in your list looks like a hit. Determine the soft-404's response size (or word count) and filter it, so only genuinely different responses show up.

Read hits by status and size together. 200 with an unusual size is a strong hit. 301/302 redirects often reveal directory structure (and where they redirect to matters). 401/403 means the path exists but is protected - still valuable, because protected endpoints are sometimes bypassable and always confirm the resource is real. 500 errors can indicate something is breaking in an interesting way.

Every interesting hit is a new endpoint, not a finished finding. Feed it back into your process: browse it in the proxy, run parameter enumeration against it, and test it manually. Content discovery's job is to hand your later testing steps a richer, more complete set of targets.

### Key points

- Calibrate against the soft-404 baseline or everything looks like a hit
- Read status + size together: 200/redirect/403/500 each tell you something
- 403/401 hits are still leads - they confirm a protected resource exists
- Each hit becomes an input to manual testing and parameter enumeration

### Examples

Discovery with extensions to catch backups

```text
ffuf -u https://target/FUZZ -w raft-medium.txt -e .php,.bak,.zip
```

Auto-calibrate: let ffuf learn and filter the soft-404 baseline

```text
ffuf ... -ac
```

## Practical tips

- Use SecLists - common.txt to start, raft-* and api wordlists to specialize
- Always calibrate the baseline (-ac) or filter the soft-404 size manually
- Add -e with backup/config extensions to catch high-impact files
- Chase 403/401 hits - 'exists but forbidden' is often bypassable
- Feed every hit back into manual testing and parameter enumeration

## Further reading

- [SecLists - Discovery/Web-Content](https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content): The wordlists to use for content discovery
- [ffuf - filter options](https://github.com/ffuf/ffuf#filter-options): How to separate real hits from baseline noise
