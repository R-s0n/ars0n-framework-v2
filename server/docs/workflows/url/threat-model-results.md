---
title: Threat model results
type: step
summary: Every threat with its status and evidence.
---

## What this step is for

Every documented threat by STRIDE category, with its status and evidence.

## What it needs

A URL scope target (for example `https://app.northwind.example`). No prior step is required to open this step.

## Do this

1. Open **Threat model results** for your active target.
2. Review the consolidated data and verify scope coverage before continuing.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

This step uses built-in workspace controls rather than standalone scanner cards.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### How do I work through these six categories without drowning?

Nothing on this page is a finding yet. A threat is a statement that something might be possible, which makes it a hypothesis with a test attached. You do not report a threat, you test it, and the result is either a finding with evidence or a threat you can close. Both are progress.

That also means the model is only as good as its specificity. A threat saying the API might have authorization problems cannot be tested; one saying a standard user might read another user's order by changing the order identifier can be tested in a single request.

Work spoofing and elevation of privilege first, because they cover authentication and authorization and those are the classes the tools above cannot find on their own. Use tampering and information disclosure as a coverage check on the scans you already ran. Repudiation is hard to test externally but worth recording, and denial of service is usually out of scope, so record it and stop.

[Go deeper](../../lessons/urlThreatModelResultsMethodology.md)

### What is the Possible Attacks list for?

Knowing an endpoint has a spoofing threat does not tell you what to send. The attack list closes that gap by naming the concrete techniques under each category, so instead of thinking about spoofing in the abstract you work through session fixation, token forgery, weak credential recovery, and the rest.

It is most useful when a category is new to you, and it stays useful as a completeness check: working down the list and asking whether each technique applies catches the ones you would have skipped because they never occurred to you.

Filter by what you already know. If you recorded that the application uses session cookies rather than bearer tokens, the token-specific techniques drop away immediately. Where a technique clearly applies but you cannot test it from where you are, record that rather than skipping it silently, because it tells the program where to look with the access you do not have.

[Go deeper](../../lessons/urlThreatModelResultsAttacks.md)

### How do I turn the model into a test plan and then into a report?

Order by two things: how bad it would be if true, and whether you can actually demonstrate it. A critical threat you cannot reach is worth less of your time than a high one you can test in five minutes. Anything touching money, personal data, authentication, or permissions goes near the top by default.

Reachability is the factor people forget. A threat against an administrative function you have no account for may be untestable directly but reachable indirectly, through an access-control bypass or an endpoint that was never protected in the first place. That indirect route is usually where the interesting work is.

A confirmed threat is already most of a report: the endpoint, the mechanism, the object at risk, the steps, and the impact assessment. Add the evidence and you are done. Keep the threats you disproved rather than deleting them, since they record what you checked and stop you re-testing the same thing next month.

[Go deeper](../../lessons/urlThreatModelResultsPrioritization.md)
