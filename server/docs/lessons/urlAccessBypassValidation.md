---
title: The Negative Control
type: lesson
summary: Most findings in this section die to one extra request.
---

Most findings in this section die to one extra request. This is that request, why it works, and what to do with the candidates that survive it.

## Three Requests, In This Order

First, request the protected path plainly and confirm it is still refused. Record the status and the length. Second, request the finding's own URL with no added header. This is the control, and it is the request nobody makes. Third, send the finding's request exactly as reported.

Now compare the third response against the second, before you compare it against the first. If the third is identical to the control, the added header changed nothing and the finding is a false positive: the tool only noticed that an allowed page differs from a denial page.

If the third differs from the control, you have something. Then compare it against the first, the denial, and identify what it contains that the denial withheld. That is the finding, and that string is what goes in the report.

### Key points

- Denial, control, then the finding's own request
- Compare against the control first, not against the denial
- Identical to the control means the header did nothing
- Only after it beats the control does the comparison against the denial matter

## Reporting the Survivors

A surviving finding should name the technique, the protected resource, and the privileged content that came back. Naming the technique matters because the fix is different for each: a trusted forwarding header is fixed in the proxy configuration, a normalisation difference is fixed by aligning the two components, and a verb gap is fixed in the access rule itself.

Include all three requests and responses. A triager who can see the denial, the control, and the bypass side by side can confirm the finding in under a minute, and this is a class where triagers have seen a great many false positives and are appropriately sceptical.

Then generalise before you submit. A technique that works on one protected path very often works on all of them, and a report covering the whole administrative surface is worth considerably more than one covering a single URL.

### Key points

- Name the technique, since it determines the fix
- Include the denial, the control, and the bypass in the evidence
- Point at the specific privileged content that came back
- Test the technique against every protected path before submitting

## Practical tips

- Never skip the control request, even when the finding looks obvious
- Compare bodies rather than lengths; pages vary in size on their own
- Quote the privileged string in the report rather than describing it
- Try the working technique across the whole protected surface
- Note whether the bypass works unauthenticated, which raises the severity
- Where a finding fails the control, dismiss it explicitly so it does not resurface

## Further reading

- [OWASP Top 10 - Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/): Context and severity framing for the report
