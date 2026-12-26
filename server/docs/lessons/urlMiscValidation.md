---
title: Validating Uploads, Tokens, and Pollution
type: lesson
summary: Each of these three classes is confirmed differently, and each has a specific way of looking like a finding when it is not.
---

Each of these three classes is confirmed differently, and each has a specific way of looking like a finding when it is not. This is the check for each.

## The Three Confirmations

For an upload, accepting the file is not the finding. The finding is what happens to it afterwards, so the confirmation is retrieving it: request the stored file and see whether it is served, whether it is served from the application's own origin, and whether it is interpreted rather than downloaded. A file accepted and stored somewhere inert is a weak finding at best.

For a JWT, the confirmation is that the server accepts a token you modified. Change a claim, send it, and see whether the server acts on the change. If it rejects the token, the signature is being verified and there is nothing here regardless of what the token contains.

For prototype pollution, the confirmation has two parts: that the property can be set, and that some code reads it and does something as a result. Only the second part is impact, and it is the part that needs to appear in the report.

### Key points

- For uploads, retrieve the file; acceptance alone is not the finding
- For JWTs, modify a claim and see whether the server acts on it
- For pollution, show the property is set and that something reads it
- In all three cases the second step is the one that establishes impact

## The Specific False Positives

An upload tool without a success marker reports everything as successful, because it has no way to recognise a rejection. That produces a long list of confident findings from a run in which nothing was uploaded at all, and it is the single most common failure in this section.

A JWT finding based only on the token's contents is not a finding. Plenty of tokens carry a role or an administrator flag, and that is entirely normal; what matters is whether the signature is verified. Reporting the presence of a privileged claim without demonstrating that a modified token is accepted is a common and easily avoided mistake.

A pollution finding without a gadget is a weakness rather than a vulnerability. It is still worth reporting on some programs, but it should be described as what it is, and an empty result from a single timing-dependent run should not be described as anything at all.

### Key points

- An unmarked upload run reports every attempt as a success
- A privileged claim in a token is normal; an accepted forgery is the finding
- Pollution without a gadget is a weakness, and should be labelled as one
- A single empty run from a timing-dependent detector proves nothing

## Practical tips

- Always retrieve the uploaded file and note the URL and content type it is served with
- Clean up uploaded test files, and tell the program where they are
- Modify a JWT claim and confirm the server acts on it before reporting anything
- Name the specific gadget when reporting prototype pollution
- Re-run timing-dependent detectors several times before recording a clean result
- Describe a weakness as a weakness; over-claiming costs credibility on later reports

## Further reading

- [PortSwigger - JWT Attacks](https://portswigger.net/web-security/jwt): The verification failures and how to test each one
- [PortSwigger - Prototype Pollution Gadgets](https://portswigger.net/web-security/prototype-pollution/client-side): Finding the gadget that turns pollution into impact
