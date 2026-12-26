---
title: Driving ffuf Well
type: lesson
summary: ffuf sends one request per wordlist entry and shows you which ones came back interesting.
---

ffuf sends one request per wordlist entry and shows you which ones came back interesting. Everything that separates a useful run from a wall of noise is in how you decide what interesting means, and that decision has to be made against the target's own baseline rather than from a template.

## Baseline First, Filters Second, Volume Last

Before sending tens of thousands of requests, learn what a definitely-missing path looks like on this target. Request something that certainly does not exist and read the response. If a miss returns a 404, matching on status is enough. If a miss returns a 200 carrying a themed not-found page, status matching finds everything and tells you nothing, and you have to filter on size, word count or line count instead.

That is what the filter flags are for. Use -fc to drop status codes, -fs to drop a response size, -fw to drop a word count and -fl to drop a line count. Filtering on size or words is usually more effective than status on a modern application, because the interesting difference is in the body rather than the code.

Then scale up. Start with a small curated list to set the filters, then run a larger one once they are right. Running the largest list first means discovering your filters were wrong after a hundred thousand requests rather than after two hundred.

### Key points

- Measure the not-found response before choosing how to filter
- -fc status, -fs size, -fw words, -fl lines
- On modern apps, size and word filters beat status filters
- Small list to tune, large list to cover

### Examples

First pass: match everything and look at the shape of the results

```text
ffuf -u https://target/FUZZ -w common.txt -mc all
```

Second pass: the 1024-byte not-found page filtered out by size

```text
ffuf -u https://target/FUZZ -w raft-medium-directories.txt -fs 1024
```

## Auto-Calibration, and When It Lies

The -ac flag makes ffuf send a handful of deliberately random paths first, measure what the target returns for them, and filter anything matching that shape. It is the fastest way to get a clean result on a target with a soft not-found page, and it is the right default.

It is also capable of hiding real findings. Auto-calibration suppresses responses that RESEMBLE the baseline, so on an application whose genuine content resembles its own not-found page, real results get filtered away silently. This has been measured on this framework in the opposite direction too: turning calibration off on one bypass tool took a clean report to three bypasses that did not exist.

The habit worth building is to run once with calibration and once without on anything important, and to compare the counts. A large difference is telling you something about the target's response shapes that you want to know.

### Key points

- -ac calibrates against random paths and filters what matches
- It is the right default on a target with a soft 404
- It can silently drop real findings that resemble the baseline
- Compare a calibrated and an uncalibrated run on anything that matters

## Extensions, Recursion and Pacing

Once you know the stack, fuzz for its file types. The -e flag appends extensions to every word, so -e .php,.bak,.old,.zip,.sql,.json turns a directory list into a hunt for backups and configuration. Backup files are among the highest-value results in content discovery because they are frequently readable and frequently contain credentials.

Recursion turns a discovered directory into a new starting point automatically. Use -recursion with -recursion-depth to bound it: unbounded recursion on a large wordlist multiplies your request count by the number of directories you find, which is how a considerate scan becomes a denial of service by accident.

Pace it deliberately. Use -rate to cap requests per second and -p to add a delay between them. On a production target, tuning the flags is worth far more than raw thread count: a fast scan that gets you blocked returns nothing, and a blocked IP ends the engagement. If the framework has measured a safe rate for this target, use that number rather than a default.

### Key points

- -e appends extensions; backups and config are the high-value hits
- -recursion with -recursion-depth, always bounded
- -rate and -p to stay within what the target tolerates
- Tuning beats threads on anything in production

### Examples

Recursive directory discovery, bounded, paced at a measured safe rate

```text
ffuf -u https://target/FUZZ -w raft-medium-directories.txt -recursion -recursion-depth 2 -rate 5
```

Backup and configuration hunt over a known directory

```text
ffuf -u https://target/FUZZ -w files.txt -e .bak,.old,.zip,.sql,.json -fc 404
```

## Practical tips

- Measure the not-found response before you choose a filter
- Tune on a small list, then scale to raft-medium and raft-large
- Keep 401 and 403 in your results deliberately; they feed the bypass section
- Bound recursion depth, always
- Use the rate the target probe measured rather than a default
- Fuzz extensions as a separate run: mixed baselines ruin the filters for both

## Further reading

- [Everything you need to know about ffuf - Codingo](https://codingo.com/posts/2020-08-29-everything-you-need-to-know-about-ffuf/): Calibration, filtering and pacing, from the tool's own community
- [ffuf](https://github.com/ffuf/ffuf): The flag reference
