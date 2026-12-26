---
title: Exposed Git directories
type: step
summary: Rebuild source code from an exposed .git folder.
---

## What this step is for

Find Git directories the server exposes and rebuild the code from them.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Exposed Git directories**.
2. Start the tools (**git-dumper**, **GitTools**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [git-dumper](../../tools/git-dumper.md): A git repository rebuilt from an exposed .git.
- [GitTools](../../tools/gittools.md): Every commit of an exposed .git, rebuilt for searching.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### Why is an exposed repository so much worse than one exposed file?

An exposed configuration file gives you that file. An exposed repository gives you the application: every source file, every configuration template, every deployment script, and the full history of changes with author names, timestamps, and commit messages.

The history is the part people underestimate. Secrets get committed by accident, noticed, and removed in a later commit, but removing them from the current files does not remove them from the history. A repository that looks clean today can contain a live database password from eighteen months ago, so recovering deleted commits is routine here.

Source access also converts the rest of the engagement, because every other bug class gets easier when you can read the code and see exactly which parameters are handled, where the validation is, and which access checks were forgotten.

[Go deeper](../../lessons/urlExposedGitMethodology.md)

### How do git-dumper and GitTools rebuild a repository over plain HTTP?

Directory listing is usually disabled, so the tools cannot simply walk the directory. Instead they start from the files whose names are fixed, parse them, and follow the references inside: the index and reference files name commits, commits name trees, trees name blobs, and each is fetched by its own hash-derived path. From a handful of known filenames they recover the whole object graph.

git-dumper does this end to end and produces a working repository. GitTools is modular, covering finding, dumping, and extracting separately, which is more useful when a dump is partial and you want to work with what was recovered.

Partial recovery is normal and still valuable. Files excluded from version control were never in the repository, but loose objects that were never packed are recoverable individually, and that is exactly where deleted content lives. An incomplete dump is worth reading, not discarding.

[Go deeper](../../lessons/urlExposedGitTools.md)

### How do I report this responsibly given that confirming it means downloading their source?

The proof is that the metadata is publicly retrievable, which is a single request and its response. You do not need to include source code to establish that source code is exposed, and including it puts a copy of the target's intellectual property into a ticketing system.

Where the history contains live credentials, that is a second and more urgent finding. Report it redacted, identify which system it is for so it can be rotated, and do not use it. Reading the source to guide your testing is legitimate research; extracting data from a database whose credentials you recovered is not.

Say plainly what you did: that you confirmed the exposure, whether you reconstructed the repository, what you looked at, and that you deleted it. File it the day you find it rather than mining it for weeks, since the exposure is live the entire time.

[Go deeper](../../lessons/urlExposedGitValidation.md)
