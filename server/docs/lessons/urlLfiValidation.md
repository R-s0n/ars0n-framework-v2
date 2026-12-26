---
title: Proving a File Was Actually Read
type: lesson
summary: An LFI finding is only convincing if the response demonstrably contains file content the application would never have served.
---

An LFI finding is only convincing if the response demonstrably contains file content the application would never have served. This is how to establish that cleanly, and how to judge the impact once you have.

## Evidence That Holds Up

The proof is content, not a status code. A 200 response proves the endpoint answered; it says nothing about what it answered with. What you want is recognisable file content in the response body that the application has no legitimate reason to include, together with the baseline response for the same endpoint without the traversal so the difference is obvious.

Choose your demonstration file carefully. Something universally present and entirely uninteresting makes the cleanest proof of concept, because it establishes the vulnerability without exposing anything sensitive in your report. Prove the capability first, then assess reach separately.

Once the capability is proved, the impact question is which files are reachable. Application configuration is usually the highest-value target because it tends to hold database credentials, API keys, and secrets for other systems, which is how a file read becomes a much larger finding.

### Key points

- The evidence is recognisable file content, not a status code
- Always include the baseline response for comparison
- Use a harmless well-known file for the proof of concept
- Assess impact by which files are reachable, especially configuration

## Escalation and Restraint

On a stack where inclusion executes, it is legitimate to establish whether execution is reachable, because that changes the severity from high to critical and the program needs to know. Establish it, document it, and stop.

Restraint matters more here than in most classes because file read is trivially over-exploitable. Reading a configuration file to demonstrate impact is proportionate; walking the filesystem, retrieving customer data, or pulling private keys is not, and it will usually breach the program's rules.

If what you retrieve contains live credentials, do not use them. Note in the report that they were exposed, redact them in your evidence, and let the program rotate them. Using recovered credentials is a separate act that almost no program authorises.

### Key points

- Establishing that execution is reachable is worth doing, then stop
- Configuration files demonstrate impact proportionately
- Do not walk the filesystem or retrieve personal data
- Never use credentials you recover; report them redacted

## Practical tips

- Show the baseline and the traversal response side by side
- Pick a harmless well-known file for the proof of concept
- Redact any secret you happen to retrieve, and say that you have
- Note the operating system, since it changes which paths are worth trying
- If the response is truncated, say so, since partial content is still proof
- Stop at proof of impact rather than demonstrating everything you could reach

## Further reading

- [OWASP - Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal): The attack, its variants, and its defences
