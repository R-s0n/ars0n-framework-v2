---
title: Secrets and data leaks
type: step
summary: Exposed files, keys and tokens.
---

## What this step is for

Find secrets and sensitive data the target exposes.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **Secrets and data leaks**.
2. Start the tools (**snallygaster**, **Mantra**, **TruffleHog**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [snallygaster](../../tools/snallygaster.md): Leftover files such as .git, .env and backups.
- [Mantra](../../tools/mantra.md): API keys and credentials hardcoded in JavaScript and HTML.
- [TruffleHog](../../tools/trufflehog.md): Leaked credentials, verified as live.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### How does sensitive data end up publicly readable in the first place?

Three ways. Files get left where the web server will serve them, because a deployment copied a directory rather than a build: backups, database dumps, editor swap files, deployment archives, and configuration with the wrong extension. Secrets get compiled into client-side code, because anything the browser needs the browser has and minification hides nothing.

The third is APIs returning more than the interface displays. An endpoint that returns a full user object so the page can show a display name is handing out email addresses, roles, internal identifiers, and sometimes password hashes to anyone who reads the response rather than the rendered page.

Not every secret is a finding. Analytics identifiers, publishable payment keys, and map tokens are public by design, and reporting one as a leaked credential is a known way to waste a triager's time. Capability decides severity: a key that identifies is a note, a key that can read data or spend money is a finding.

[Go deeper](../../lessons/urlSensitiveLeakMethodology.md)

### What do snallygaster, Mantra, and TruffleHog each look at?

Three different places. snallygaster works server-side, requesting a long list of paths that indicate a misconfigured deployment. Mantra works client-side, reading JavaScript for embedded credentials, which is where most of this problem lives now that so much logic ships to the browser. TruffleHog is the pattern matcher, and its distinguishing feature is verification: for many providers it can check whether a discovered credential is actually live.

Verification is what converts a match into a finding, and it is the difference between a report a triager accepts immediately and one they close. But an unverified result is not the same as an invalid credential, since network restrictions and unsupported providers both produce one.

Coverage is entirely determined by the directory list you supply. Point these at the site root only and they check the site root, so an application deployed under a path prefix will look clean while its real directory is untested.

[Go deeper](../../lessons/urlSensitiveLeakTools.md)

### How do I confirm a leak without making it worse?

For an exposed file, one unauthenticated request that returns the content is the whole proof. You do not need to download an entire database dump to establish that a database dump is downloadable.

For a credential, the confirmation is knowing what it can do rather than doing it. If a verification check has already established it is live, quote that; otherwise describe its apparent scope from where it was found. Using someone's credential is a separate action that programs almost never authorise.

If you retrieve real personal data, stop reading it. Note the categories, redact the specifics, and say clearly that you retained no copy. Report live credentials with urgency rather than sitting on them while you explore, because the exposure window is open to everyone else at the same time.

[Go deeper](../../lessons/urlSensitiveLeakValidation.md)
