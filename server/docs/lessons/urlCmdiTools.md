---
title: Commix, SSTImap, and TInjA
type: lesson
summary: Commix automates command injection, SSTImap automates template injection with exploitation, and TInjA detects and identifies the template engine.
---

Commix automates command injection, SSTImap automates template injection with exploitation, and TInjA detects and identifies the template engine. They are only useful on vectors that could plausibly reach a shell or a template, so vector selection matters more here than in most sections.

## What Each One Is For

Commix specialises in command injection. It tries a wide range of separators, encodings, and injection styles, handles both result-based and blind cases, and can escalate to an interactive pseudo-terminal once it succeeds. It also has a session cache that will return an old verdict on a repeat run, so a flush belongs in every invocation.

SSTImap detects template injection and then exploits it, identifying the engine and offering file read and code execution where the engine allows it. It covers the common Python, Ruby, Java, and JavaScript engines.

TInjA is the detection specialist. It focuses on working out whether a template engine is reachable and which one it is, across a large set of engines. It is quicker than SSTImap and a good first pass, with SSTImap following up on whatever it flags.

### Key points

- Commix: command injection, broad payload coverage, can escalate to a shell
- SSTImap: template injection detection plus exploitation per engine
- TInjA: fast engine detection, a good first pass before SSTImap
- Flush caches between runs or you will re-read an old verdict

## Not Every Vector Is Eligible

These tools cannot meaningfully test every attack vector, and running them everywhere wastes hours. A parameter that only ever holds a numeric page index is not going to reach a shell. The vectors worth spending time on are the ones whose names or values suggest a filename, a hostname, a command, a format, a template, or a rendered message.

Header vectors need particular care. Only certain headers plausibly reach a shell or a template, so a section that reports clean across every header is often reporting that nothing eligible was tested rather than that the headers are safe.

This is the section where reading the skipped list matters as much as reading the findings. A vector that was skipped was not tested, and a skipped vector is not a clean vector.

### Key points

- Numeric and enum parameters rarely reach a shell or a template
- Prioritise parameters naming files, hosts, commands, formats, or templates
- Only some headers are plausible carriers
- Read the skipped list; skipped is not clean

## Practical tips

- Select vectors deliberately rather than running these across everything
- Configure an out-of-band collector first, since blind command injection is common
- Run TInjA before SSTImap to narrow down where to spend the expensive scan
- Flush the session cache on every run
- Keep sleeps short, and avoid running them repeatedly against production
- Check the skipped list to understand what a clean result actually covered

## Further reading

- [Commix](https://github.com/commixproject/commix): Automated command injection with blind support
- [SSTImap](https://github.com/vladko312/SSTImap): Template injection detection and exploitation
