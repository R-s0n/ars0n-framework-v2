---
title: Configure - Engagement Rules Belong to the Programme
type: lesson
summary: Before anything on this card sends a request, this is where you say what it may touch and what every request has to carry.
---

Before anything on this card sends a request, this is where you say what it may touch and what every request has to carry. The custom header and the rate limit are per target because programmes differ, and getting them wrong is a rules violation rather than a matter of taste.

## The Header Is Not a Preference

Programmes tell you how to identify your traffic, and they do not all say the same thing. One requires a header naming the programme and your handle on every single request, because their security operations centre reads unlabelled probing as an attack and will block you or escalate it. Another wants a tag appended to a real browser User-Agent instead, and caps you at forty-five requests a minute. A third asks for neither.

One global header and one global rate limit, shared by every target, makes switching programmes something you have to remember to do, and forgetting means sending unlabelled traffic to a programme whose brief says the label is mandatory. That is not a mistake you get to explain afterwards. So every field on this screen belongs to this target, and falls back to the global setting only when this target has not overridden it. Which of those two is happening is printed next to the field, on every field, always.

There is a preview of exactly what a request will carry, and it says plainly when no programme header is set. A half-configured header is a blocked save rather than a warning, because a value with no name is not a header at all, and a name that is not a legal token does not produce a header either; it produces a malformed request that some servers answer with a 400.

### Key points

- Identification requirements differ per programme and are mandatory where stated
- The header, the User-Agent and the rate limit are per target, not global
- Every field says whether it is this target's value or the global fallback
- A name with no value, or an illegal header name, is refused rather than sent

## Scoping, and the Difference Between a Deselection and an Exclusion

The endpoint list here is scoping. Everything is selected by default, because the corpus is the corpus, and unticking an endpoint says not this one, not today. It is a checkbox and it behaves like one; tick it back on whenever you want.

An exclusion is a completely different statement. It is a safety rule with a written reason, made in Detect Flows, enforced by the server on the endpoint and again on every redirect destination. An endpoint is on that list because requesting it texts a one-time code to a real customer, or cancels a real order. So excluded rows have no checkbox at all: there is a padlock, the rule that matched, and the reason somebody wrote. Removing one is done where it was written, deliberately, with a confirmation, so that nobody skimming this screen can text a stranger with a stray click.

Three things are true whatever you configure here: a host outside this target's scope is never contacted, the rate limit applies, and conditional flows are capped. They are listed on the screen as fixed edges rather than as cautions, so you know where the boundaries are instead of hunting for a setting that does not exist.

### Key points

- A deselection is scoping and reversible; an exclusion is a safety rule with a reason
- Excluded rows have no checkbox at all, deliberately
- Exclusions are enforced on redirect destinations as well as on the endpoint itself
- Scope, the rate limit, and the execution caps hold whatever else is configured

## Practical tips

- Read the programme brief and set this screen before you run anything, not after the first run
- Set the header the moment you add the target, while the brief is still in front of you
- Use the preview to confirm what a request will actually carry rather than assuming
- Cap the rate at whatever the brief says, not at whatever the target survives
- Write an exclusion, with the reason, for anything that emails, texts, charges or cancels
- Re-check this screen after switching programmes: a header naming the wrong one is worse than none

## Further reading

- [RFC 9110 - Field Names](https://www.rfc-editor.org/rfc/rfc9110#name-field-names): What is and is not a legal header name
- [MDN - User-Agent](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/User-Agent): The header most programmes ask you to tag your traffic with
