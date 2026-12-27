---
title: Command injection and SSTI
type: step
summary: Inputs that reach a shell or a template.
---

## What this step is for

Find inputs that reach a system command or a server-side template. Each tool's Configure picks which vectors it runs on.

## What it needs

Consolidated attack vectors from [Consolidate attack vectors](./attack-vectors.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Command injection and SSTI**.
2. Start the tools (**Commix**, **SSTImap**, **TInjA**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Commix](../../tools/commix.md): OS command injection detection and exploitation.
- [SSTImap](../../tools/sstimap.md): Server-side template injection across 30+ engines.
- [TInjA](../../tools/tinja.md): Template injection on the server and in the browser.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### Why are command injection and template injection grouped together?

They share an outcome. Command injection appears wherever an application shells out, which is more places than you would expect: converting an image, generating a PDF, pinging a host, extracting an archive, calling a command-line utility because there was no library. Template injection appears when user input is used to build a template rather than being passed into one as data.

Modern template engines are powerful enough that reaching the template language usually means reaching the runtime behind it, so both classes end at code execution on the server. Both are much rarer than injection into a database and worth far more when found.

They are also the two classes where a careless payload does real damage. The safe proof for command injection is a delay or an out-of-band callback; for template injection it is arithmetic that comes back as a computed answer. Destructive payloads are never necessary and are frequently out of scope.

[Go deeper](../../lessons/urlCmdiMethodology.md)

### What do Commix, SSTImap, and TInjA each do, and which vectors are worth running them on?

Commix specialises in command injection, trying a wide range of separators and encodings, handling blind cases, and escalating to an interactive shell once it succeeds. SSTImap detects template injection and then exploits it per engine. TInjA is the detection specialist, working out whether a template engine is reachable and which one, which makes it a good fast first pass before SSTImap.

These tools cannot meaningfully test every vector and running them everywhere wastes hours. A parameter holding a numeric page index is not going to reach a shell. Spend the time on parameters whose names or values suggest a filename, a hostname, a command, a format, a template, or a rendered message.

This is the section where the skipped list matters as much as the findings. A vector that was skipped was not tested, and a skipped vector is not a clean vector.

[Go deeper](../../lessons/urlCmdiTools.md)

### How do I confirm execution rather than a coincidence?

A slow response is the weakest signal because applications are slow for many reasons. Turn a delay into evidence by varying it: if a five second sleep gives a five second delay and a ten second sleep gives ten, against a prompt no-payload baseline, the delay is under your control.

A callback is the strongest signal, since a request arriving at a host you own from the target's infrastructure has no innocent explanation. Use a unique identifier per vector so attribution is unambiguous, and record the source address, which often reveals internal infrastructure.

Three things produce a meaningless clean result here: every eligible vector was skipped, the tool returned a cached verdict, or the tool refused its command line. A fourth is a collector that was never reachable, which turns every blind case into a silent clean.

[Go deeper](../../lessons/urlCmdiValidation.md)
