---
title: Replaying a Whole Flow, and Editing One Request Inside It
type: lesson
summary: The repeater replays one request.
---

The repeater replays one request. This replays the sequence, in the order it was captured, and sends your edited version of any step in place of the original. That combination is what makes a multi-step mechanism testable at all.

## Why the Sequence Has to Run

Most of what you want to test is step three of four. Step three needs a session step one established, a CSRF token step two handed out, and an identifier the application minted somewhere along the way. Replayed alone it fails, and it fails in a way that looks like the application refusing you rather than like a missing prerequisite. People abandon real findings at exactly this point.

Running the whole flow removes the ambiguity. Steps one and two run as captured and do their job, step three arrives with everything it expects, and now the response to step three means something. This is also the shape almost every access-control test takes: establish an identity, obtain a reference, then use the reference in a way the rules say should be refused.

A detected flow runs linearly, in the order the requests were captured. There are no conditions and no branching in one, because a detected flow is a reading of history and history did not branch. When you need it to make decisions, the same flow copies into the Request Flow Builder as editable steps.

### Key points

- Step three usually cannot be tested without steps one and two
- A failed lone replay is often a missing prerequisite, not a refusal
- Detected flows replay linearly, in capture order, with no branching
- Copy the flow into the builder when it needs to react to what comes back

## Your Edit Is What Gets Sent

Any node in the graph opens as raw bytes, and saving creates a version exactly as the repeater does. Nothing is overwritten: the observed request stays as the original, and the picker walks back through everything you saved. That is what makes editing inside a flow safe enough to be useful, because you are never one keystroke away from losing what the target originally received.

When the flow runs, the version each step will send is chosen explicitly, named on the node, counted in the header, listed in the dry run, and sent as an explicit pairing rather than left to a default at the far end. Quietly sending the original bytes after somebody spent ten minutes editing them is the worst outcome available here, so the run tells you what it is carrying and expects you to have read it.

The run opens on a dry run, for the same reason Detect Flows does. The first click asks what would be sent, in what order, how many requests, and which steps are skipped and why. Sending is a second, deliberately different click. Change the configuration and the plan is invalidated, because a dry run of a different configuration is not evidence about this one. Results then land on the graph itself as each node's badge, with one toggle back to the captured statuses, because what happened during the crawl and what happened during your run are two different facts and must never be read as one.

### Key points

- Editing a step inside a flow creates a version; the original is kept
- The run states which version every step will send, before it sends anything
- The first click is a dry run; sending is a separate, differently labelled click
- Run results replace the captured badges on the graph and toggle back

## Practical tips

- Replay the flow unmodified once and confirm it still works before you change anything
- Read the dry run's skipped list; a step skipped for a good reason changes what the run proves
- Edit only the step you are testing and leave the rest as captured, so the cause is unambiguous
- A flow captured an hour ago may already be stale, since tokens and identifiers expire
- When a run fails at step one, fix the session before you look at anything else
- Note which step a proving version belongs to; a version out of its sequence is not a repro

## Further reading

- [OWASP WSTG - Testing for Bypassing Authorization Schema](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema): The tests that need a sequence rather than a single request
- [OWASP WSTG - Business Logic Testing](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/10-Business_Logic_Testing/): Where the order of the requests is itself the vulnerability
