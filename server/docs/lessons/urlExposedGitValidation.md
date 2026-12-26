---
title: Reporting an Exposed Repository Responsibly
type: lesson
summary: This is one of the highest-impact findings you can report and one of the easiest to mishandle, because confirming it means downloading the target's source code onto your machine.
---

This is one of the highest-impact findings you can report and one of the easiest to mishandle, because confirming it means downloading the target's source code onto your machine.

## Proving It Without Publishing It

The proof is that the metadata is publicly retrievable, which is a single request and its response. You do not need to include source code in the report to establish that the source code is exposed, and including it creates a copy of the target's intellectual property in a ticketing system.

Where the history contains live credentials, that is a second and more urgent finding. Report it as such, redacted, and identify which system the credential is for so it can be rotated. Do not use it.

Say plainly what you did: that you confirmed the exposure, whether you reconstructed the repository, what you looked at, and that you deleted it. Programs are used to this finding and the handling statement is what makes the difference between a straightforward triage and an awkward one.

### Key points

- A single request and response proves the exposure
- Do not paste source code into the report
- Live credentials from the history are a separate, urgent finding
- State what you accessed and that you deleted it

## What to Do With the Access Meanwhile

Reading the source to understand the application is legitimate research within the scope you have been given, and it will make the rest of your testing far more effective. Where it leads you to another vulnerability, report that vulnerability on its own merits with a working proof of concept, rather than as a code-reading observation.

There is a line, and it is around what you do with what you learn. Understanding the authentication logic so you can test it is research. Extracting customer data from a database whose credentials you recovered is not, and no program treats it as such.

Report the exposure promptly rather than mining it for weeks. The exposure is live the entire time, and a finding that sat unreported while you extracted value from it reads very differently from one reported the day it was found.

### Key points

- Reading the source to guide testing is legitimate
- Report resulting bugs with their own proof of concept
- Never use recovered credentials against live systems
- Report the exposure promptly rather than mining it first

## Practical tips

- Prove the exposure with one request rather than with an attached archive
- Grep the history for credentials before anything else
- Report any live credential as a separate, urgent item
- Do not paste proprietary source into a report or a chat
- Delete the reconstructed repository after filing, and say so
- File the exposure the day you find it

## Further reading

- [OWASP - Information Exposure](https://owasp.org/www-community/Improper_Error_Handling): Framing for disclosure findings and their impact
