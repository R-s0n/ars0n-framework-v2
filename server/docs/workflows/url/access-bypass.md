---
title: 403 and access bypass
type: step
summary: Reach pages that answer 401 or 403.
---

## What this step is for

Find pages that answer 403 but open with a changed path, method or header.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Review the requirements and configure any needed options on the cards in **403 and access bypass**.
2. Start the tools (**nomore403**, **Forbidden**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [nomore403](../../tools/nomore403.md): 401 and 403 bypasses through headers, verbs and paths.
- [Forbidden](../../tools/forbidden.md): 4xx bypasses through protocols, methods and malformed requests.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### Why is a 403 bypass possible at all, and what makes one a real finding?

In a typical deployment the access rule and the routing live in different components. A proxy or gateway decides that requests to an administrative path are refused, and an application server decides which handler runs. If the two normalise the request differently, one can see a forbidden path where the other sees an ordinary one.

The most productive family exploits forwarding headers, which exist so a proxy can tell a back end what the original request was. Where a back end routes on such a header while the front end applies its rules to the literal path, you get refused on one path and served another. Other families exploit normalisation differences such as slashes, case, and encoding, or simply change the verb.

The finding is not a status code change, it is reaching protected content. The standard of proof is naming a privileged string in the body that the denial withheld: a username, an administrative control, a record. Without one you have a status code, not a finding.

[Go deeper](../../lessons/urlAccessBypassMethodology.md)

### What do nomore403 and Forbidden actually compare against?

Both work through a matrix of techniques: forwarding headers, path mutations, alternative verbs, and origin claims. Families that were not run are untested rather than clean, so record which ones actually executed before reading a clean result as meaningful.

The critical thing to understand is their baseline. Their only content baseline is the original denial. They compare a candidate against the 403 page and report a bypass if it differs enough. What they never do is fetch the URL they actually requested without the added header and compare against that.

That omission is why so many findings here are false. If the tool requests an ordinary public page with an extra header that does nothing, the public page comes back, it differs from the denial page in both status and length, and it gets reported as a bypass. Nothing was bypassed; a public page was fetched.

[Go deeper](../../lessons/urlAccessBypassTools.md)

### What is the negative control, and why does it kill most of these findings?

Three requests in this order. First the protected path plainly, confirming it is still refused. Second the finding's own URL with no added header, which is the control and the request nobody makes. Third the finding's request exactly as reported.

Compare the third against the control before comparing it against the denial. If it is identical to the control, the header changed nothing and the finding is dead, because the tool only noticed that an allowed page differs from a denial page. On the reference target, two of three reported bypasses were exactly this.

If it survives, then compare against the denial and identify what came back that the denial withheld. Name the technique in the report, since it determines the fix, include all three exchanges so a sceptical triager can confirm in a minute, and try the working technique against every other protected path before submitting.

[Go deeper](../../lessons/urlAccessBypassValidation.md)
