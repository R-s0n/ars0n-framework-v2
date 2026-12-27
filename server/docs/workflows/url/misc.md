---
title: Miscellaneous
type: step
summary: Uploads, tokens and prototype pollution.
---

## What this step is for

Test file uploads, JSON web tokens and prototype pollution. Each tool's Configure picks which vectors it runs on.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Miscellaneous**.
2. Start the tools (**Upload_Bypass**, **jwt_tool**, **pphack**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [Upload_Bypass](../../tools/upload-bypass.md): File upload restriction bypasses from a saved request.
- [jwt_tool](../../tools/jwt-tool.md): JWT attacks: alg none, key confusion and secret cracking.
- [pphack](../../tools/pphack.md): Client-side prototype pollution.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### What connects file upload bypass, JWT analysis, and prototype pollution?

Nothing, other than not fitting the other sections. Upload bypass is about defeating checks on what may be uploaded, and its severity depends entirely on what happens to the file afterwards: stored in object storage is low risk, written where the web server will execute it is remote code execution.

JWT problems are all about what the server verifies. The classic failures are accepting an unsigned token, accepting an algorithm the caller chose, confusing symmetric with asymmetric, or not verifying the signature at all. Since anyone holding the token can read it, working out what the server trusts is straightforward.

Prototype pollution is JavaScript object semantics: attacker-controlled keys merged into an object without filtering can modify the prototype every other object inherits from, changing the behaviour of code that never touched the input. It is routinely over-claimed, because setting a prototype property proves the merge is unsafe and nothing more. Impact needs a gadget.

[Go deeper](../../lessons/urlMiscMethodology.md)

### What does each of Upload_Bypass, jwt_tool, and pphack need to work?

Upload_Bypass needs a marker telling it what a successful upload looks like. Without one it cannot distinguish success from rejection, and an unmarked run reports every attempt as a finding. jwt_tool configures its own proxy settings, which is surprising if traffic suddenly stops appearing where you expected it.

pphack drives a headless browser, so it is slow, and because it depends on page timing it is not deterministic. Whether the page's own scripts have merged the payload into the prototype by the moment it looks is a race.

That race was measured against a target pphack reports as vulnerable when run directly: three hits in six identical runs. At one run per vector that is a coin flip, so a clean result across two dozen vectors on a target with documented pollution is the expected outcome rather than a surprise. Timing-dependent detectors need repetition, not a single run.

[Go deeper](../../lessons/urlMiscTools.md)

### How do I validate each of these three, and what are their specific false positives?

For an upload, acceptance is not the finding. Retrieve the stored file and check whether it is served, from which origin, and whether it is interpreted rather than downloaded. For a JWT, modify a claim and see whether the server acts on the change; if it rejects the token, the signature is verified and there is nothing here regardless of what the token contains.

For pollution, show both that the property can be set and that some code reads it and does something as a result. Only the second part is impact, and it is the part that has to appear in the report.

The specific false positives: an unmarked upload run reports everything as successful; a privileged claim inside a token is entirely normal and only an accepted forgery is a finding; and pollution without a named gadget is a weakness rather than a vulnerability, which is how it should be described.

[Go deeper](../../lessons/urlMiscValidation.md)
