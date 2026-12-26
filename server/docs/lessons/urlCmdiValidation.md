---
title: Confirming Execution Rather Than Coincidence
type: lesson
summary: Both of these classes are usually detected by a side effect - a delay, a callback, or a computed value.
---

Both of these classes are usually detected by a side effect: a delay, a callback, or a computed value. Each of those has an innocent explanation, so confirming the finding means ruling the innocent explanation out.

## Ruling Out the Boring Explanation

A slow response is the weakest of the three signals, because applications are slow for many reasons. To turn a delay into evidence, vary it. If a five second sleep produces a five second delay and a ten second sleep produces a ten second delay, and a request without the payload returns promptly, the delay is under your control and that is the finding. A single slow response is not.

A callback is the strongest signal, because a request arriving at a host you own from the target's infrastructure has no innocent explanation. Use a unique identifier per test so you can tell which vector caused which callback, and record the source address and timestamp.

A computed value is the cleanest proof for template injection. If the response contains the result of arithmetic you sent rather than the arithmetic itself, something evaluated it. Make the operands unusual so the result cannot appear by chance.

### Key points

- Vary the sleep duration and show the delay tracks it
- Always take a no-payload baseline for timing comparisons
- A callback from the target's infrastructure has no innocent explanation
- Use unusual operands so a computed result cannot be a coincidence

## How These Scans Report Nothing

There are three ways to get a clean result here that means nothing. Every eligible vector was skipped, so the scan tested an empty list. The tool returned a cached verdict from a previous run rather than scanning. Or the tool refused its command line and exited before sending anything.

All three produce the same visible outcome: a completed scan with no findings. The distinguishing signals are the runtime, the number of vectors actually attempted, and the skipped list. A section that reports clean across twenty vectors in ten seconds did not test twenty vectors.

Out-of-band findings have their own version of this. If the collector was not configured, or the target cannot reach it, a blind command injection produces no callback and therefore no finding. That is a limitation of the setup, not a property of the target.

### Key points

- Skipped, cached, and refused all look identical to clean
- Compare runtime against the number of vectors as a sanity check
- A missing collector turns every blind case into a silent clean
- Confirm the collector is reachable before trusting an out-of-band clean result

## Practical tips

- Take a baseline timing before every timing-based test
- Repeat timing tests at least three times to rule out network variance
- Use a unique callback identifier per vector so attribution is unambiguous
- Test that your collector is reachable from the target before relying on it
- Record the callback source address; it often reveals internal infrastructure
- Report the safe proof, not an escalation you did not need

## Further reading

- [OWASP WSTG - Testing for Command Injection](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/12-Testing_for_Command_Injection): The manual methodology and safe proofs
- [PortSwigger - Blind OS Command Injection](https://portswigger.net/web-security/os-command-injection#blind-os-command-injection-vulnerabilities): Detecting execution when nothing comes back in the response
