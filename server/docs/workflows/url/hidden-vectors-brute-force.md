---
title: Hidden vectors: brute force
type: step
summary: Hidden content and parameters with wordlists.
---

## What this step is for

Brute-force hidden content and parameters with wordlists.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Hidden vectors: brute force**.
2. Start the tools (**ffuf**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [ffuf](../../tools/ffuf.md): Hidden paths and parameters, brute-forced in a paced scan flow.

## What comes next

- [Consolidate attack vectors](./attack-vectors.md): Turn endpoints into a ranked list of inputs to attack.

## Questions

### Why does fuzzing for hidden PATHS come before everything else, and what happens when it is skipped?

Crawling finds what the application advertises and archives find what it used to advertise. Neither finds the thing nobody links to, and the thing nobody links to is usually the least protected thing on the target: the admin panel, the staging route, the old API version, the backup file left in the web root.

It goes first because every later step is bounded by the endpoint list. Parameter enumeration finds hidden inputs on endpoints you already have. The access-control sections need endpoints that already answered 401 or 403. The scanners run against attack vectors, and vectors are built from endpoints. Miss the admin panel here and nothing downstream can find it.

The cost of skipping it is invisible, which is why it is worth stating plainly. On this framework's first full engagement the fuzzing phase ran ten steps against parameters, headers and cookies and never once put FUZZ in the path. The access bypass section ended with zero targets, because nothing had ever requested a path that returns a 403, on a target where an unauthenticated admin bypass was real. Nothing errored. It just reported clean.

[Go deeper](../../lessons/urlContentDiscoveryMethodology.md)

### How do I drive ffuf well: calibration, filtering, recursion and pacing?

Baseline first, filters second, volume last. Before sending thousands of requests, request something that certainly does not exist and read what comes back. If a miss is a 404, matching on status is enough. If a miss is a 200 carrying a themed not-found page, status matching finds everything and tells you nothing, and you filter on size, words or lines instead with -fs, -fw or -fl.

Auto-calibration (-ac) sends random paths first, measures the response, and filters anything matching it. It is the right default on a soft-404 target and it can silently hide real findings that resemble the baseline. Run a calibrated and an uncalibrated pass on anything important and compare the counts.

Then extensions, recursion and pacing. Use -e to hunt backups and configuration (.bak, .old, .zip, .sql), which are the highest-value hits in content discovery. Use -recursion with a bounded -recursion-depth, because unbounded recursion multiplies your request count by the number of directories you find. Use -rate and -p to stay inside what the target tolerates; on production, tuning the flags is worth far more than raw threads, because a scan that gets you blocked returns nothing.

[Go deeper](../../lessons/urlContentDiscoveryFfuf.md)

### Which wordlist should I use, and does bigger mean better?

No. A list matched to the target finds more with fewer requests than a generic million-line list, and it finishes in time to act on. Start small with common.txt or quickhits.txt to learn the response shapes and set the filters, then move to raft-medium-directories and raft-medium-files as the working default, and raft-large only when the target justifies the time.

Once you know the stack, use a list built for it, and fuzz extensions matched to it rather than every extension you can think of. The same request budget spent on a matched list finds substantially more.

Build target-specific lists as you go from the application's own vocabulary: its pages, its JavaScript, its error messages. Internal naming is consistent and almost never appears in a public wordlist. And delete stale uploaded lists, because a list assembled for a previous target quietly costs coverage on this one.

[Go deeper](../../lessons/urlContentDiscoveryWordlists.md)

### Why do we also brute-force for hidden endpoints, headers, and cookies?

We're in the Endpoint Brute Forcing phase. Crawling and archive mining found the endpoints the app links to or has been seen using; brute forcing finds the ones nobody links to at all - by taking a wordlist of common paths and filenames and asking the server, one by one, 'does /admin exist? does /backup.zip exist? does /api/internal exist?'

This matters because the most sensitive things are often the least advertised: admin panels, backup files, config files, staging endpoints, debug interfaces, and forgotten API routes. If the server responds to /.git/config or /backup.sql, you've found something no crawler ever would have.

Brute forcing is active and noisy - you're sending many requests to the target - so it's the phase where you most need to be deliberate: respect the program's rules, avoid hammering the target, and be aware of WAFs and rate limits (which is exactly why the WAF Probe runs first).

[Go deeper](../../lessons/urlBruteForcingMethodology.md)

### How do WAF Probe and ffuf work together in this step?

ffuf (Fuzz Faster U Fool) is the brute-forcer: it takes a wordlist and a target URL with a FUZZ keyword (e.g., https://target/FUZZ), sends a request for every word, and shows you which paths return interesting responses. It's extremely fast and highly configurable - threads, rate limits, matchers, and filters.

The danger is that fast, aggressive fuzzing against a protected target gets you blocked: a WAF returns 403 to everything, or a rate limiter throttles you, and your results become useless (or your IP gets banned). Tuning ffuf blind is guesswork.

That's what WAF Probe solves. It probes the target first to detect whether a WAF is present (and which vendor), how the target rate-limits, and what a blocked response looks like - then recommends a safe ffuf configuration (request rate, delay, threads, response filters) and lets you apply it with one click. Run WAF Probe, apply its recommendations, then run ffuf tuned to the target.

In short: WAF Probe is reconnaissance for your fuzzing, and ffuf is the fuzzing. Using them in that order means you fuzz effectively without tripping defenses - the difference between clean results and a banned IP.

[Go deeper](../../lessons/urlBruteForcingTools.md)

### How do I choose wordlists, tune ffuf, and interpret results responsibly?

Wordlist choice is everything. Start with a general content-discovery list (like SecLists' common.txt or the raft lists), then get specific: if the app is PHP, add .php extensions; if you found an /api, fuzz it with API-specific wordlists. A targeted wordlist finds more with fewer requests than a giant generic one.

Tune ffuf to the target: set the request rate and delay based on the WAF Probe's recommendation, pick a sensible thread count, and use matchers/filters so you see signal, not noise. The key skill is filtering out the 'baseline' response - if every missing page returns a 200 with a 1,024-byte 'not found' template, filter that size so real hits stand out.

Interpret results by looking at status codes and response sizes together. 200 is an obvious hit; 401/403 can mean 'this exists but you're not authorized' (still a lead - maybe it's bypassable); 301/302 redirects reveal structure; and anomalous sizes flag pages that behave differently. Every interesting hit becomes a new endpoint to test manually.

Above all, hunt responsibly: stay in scope, keep request rates reasonable, prefer smaller targeted wordlists over brute-forcing the entire internet's worth of paths, and stop if you're clearly being blocked rather than escalating. Good hunters are welcome back; ones who knock over targets are not.

[Go deeper](../../lessons/urlBruteForcingWorkflow.md)
