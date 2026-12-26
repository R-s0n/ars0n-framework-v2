---
title: WAF Probe + ffuf - Probe First, Fuzz Smart
type: lesson
summary: ffuf is a fast, powerful web fuzzer - but aggressive fuzzing against a defended target gets you blocked.
---

ffuf is a fast, powerful web fuzzer - but aggressive fuzzing against a defended target gets you blocked. WAF Probe profiles the target's defenses first and hands ffuf a safe, tuned configuration. This lesson explains how they work together.

## ffuf: The Fuzzer

ffuf (Fuzz Faster U Fool) replaces a FUZZ keyword in a URL with each line of a wordlist and fires the requests concurrently. Point it at https://target/FUZZ with a content-discovery wordlist and it will tell you which paths return interesting responses - extremely quickly.

Its power is in its filtering. ffuf can match or filter responses by status code, response size, word count, line count, or regex. The single most important skill is calibrating filters against the 'baseline': many apps return a 200-OK soft-404 page for anything that doesn't exist, so you filter that page's size or word count to make the real hits visible.

ffuf also controls request rate, delay, threads, headers, and cookies - everything you need to fuzz as an authenticated user, at a safe speed, against a specific target. But choosing those values blind is guesswork, which is where WAF Probe comes in.

### Key points

- ffuf swaps FUZZ in a URL for each wordlist entry and fires fast
- Matchers/filters (status, size, words, regex) separate hits from noise
- Calibrating against the soft-404 baseline is the key skill
- It controls rate, delay, threads, headers - but the values must be chosen well

### Examples

Basic content discovery, match interesting status codes

```text
ffuf -u https://target/FUZZ -w common.txt -mc 200,301,403
```

Filter the 1024-byte soft-404 page, cap at 20 req/s

```text
ffuf -u https://target/FUZZ -w list.txt -fs 1024 -rate 20
```

## WAF Probe: Recon for Your Fuzzing

Before fuzzing, WAF Probe sends a small set of carefully chosen requests to answer three questions: Is there a WAF, and which vendor? How does the target rate-limit - at what request rate does it start blocking? And what does a blocked or baseline response look like (status and size)?

From those answers it produces a recommended ffuf configuration: a safe request rate and delay (so you stay under the rate limit), a sensible thread count, response filters for the WAF's block page (so blocked responses don't pollute your results), and header tweaks if the default user-agent is being blocked. One click applies all of it to the ffuf config.

The logic is simple but important: if a WAF returns 403 to everything, unfiltered ffuf shows thousands of useless 403s and you learn nothing; if you fuzz faster than the rate limiter allows, you get throttled and your results are incomplete - or your IP is banned. Probing first turns fuzzing from a gamble into a tuned operation.

### Key points

- WAF Probe detects the WAF vendor, the rate limit, and the block signature
- It recommends a safe rate, delay, threads, and filters for ffuf
- 'Apply All' writes those recommendations straight into the ffuf config
- Probing first prevents blocked/incomplete results and IP bans

## Practical tips

- Always Scan with WAF Probe, review the recommendations, then Apply All before running ffuf
- If a WAF is detected, expect to filter its block page (WAF Probe adds this filter for you)
- Lower thread counts and add delay for sensitive or heavily-defended targets
- Fuzz as a logged-in user (add your session cookie/header) to reach authenticated paths
- Re-probe if the target's behavior changes mid-engagement

## Further reading

- [ffuf](https://github.com/ffuf/ffuf): The fast web fuzzer used in this step
- [ffuf - usage](https://github.com/ffuf/ffuf#usage): Matchers, filters, and rate-control options explained
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/): Understanding WAF behavior during testing
