---
title: Reading the Threat Model by Category
type: lesson
summary: The six STRIDE categories on this page are not a report, they are a worklist.
---

The six STRIDE categories on this page are not a report, they are a worklist. Each threat you recorded names a place to test and a specific thing to try, and this is how to work through them without drowning.

## A Threat Is a Hypothesis

Nothing on this page is a finding yet. A threat is a statement that something might be possible: that this endpoint might accept a forged identity, that this parameter might let you modify data you do not own, that this action might leave no audit trail. Each one is a hypothesis with a test attached.

That framing matters because it tells you what to do next. You do not report a threat, you test it. The result of the test is either a finding with evidence, or a threat you can close as not present, and both outcomes are progress.

It also means the model is only as good as its specificity. A threat that says the API might have authorization problems cannot be tested. A threat that says a standard user might be able to read another user's order by changing the order identifier can be tested in one request, and that is the level of detail worth writing.

### Key points

- A threat is a hypothesis with a test, not a finding
- Testing it yields either evidence or a closed threat
- Both outcomes are progress worth recording
- Specific threats are testable; vague ones are not

## What Each Category Is Good For

Spoofing and elevation of privilege are where the highest-value findings usually are, because they cover authentication and authorization, and those are the classes automated tools cannot find on their own. Work these first.

Tampering and information disclosure map most directly onto what the tool sections above already scanned for, so use them to check coverage: a tampering threat against a parameter no scanner tested is a gap you can close immediately.

Repudiation and denial of service are the two most often skipped. Repudiation is genuinely hard to test from outside, since you cannot see the logs, but it is worth recording where an action leaves no visible trace. Denial of service is usually out of scope, and where it is, the right move is to record the threat and not test it.

### Key points

- Spoofing and elevation of privilege hold the highest-value findings
- Tampering and information disclosure double as a coverage check on the scans
- Repudiation is hard to test externally but worth recording
- Denial of service is usually out of scope; record it and stop

## Practical tips

- Work spoofing and elevation of privilege first; the tools cannot help you there
- Use tampering and disclosure threats to find vectors the scans never covered
- Close threats explicitly when you test them and find nothing
- Rewrite any threat you cannot turn into a single concrete test
- Do not test denial of service unless the program says you may
- Revisit the model after scanning; results usually suggest threats you did not think of

## Further reading

- [Microsoft - The STRIDE Threat Model](https://learn.microsoft.com/en-us/previous-versions/commerce-server/ee823878(v=cs.20)): The original framing of the six categories
- [OWASP Threat Modeling](https://owasp.org/www-community/Threat_Modeling): Threat modelling as a practice rather than a document
