---
title: The Request Flow Builder - Flows That Make Decisions
type: lesson
summary: The builder is where you assemble a flow by hand - these requests, in this order, with the token step two captured carried into step three, and rules that decide what happens next b
---

The builder is where you assemble a flow by hand: these requests, in this order, with the token step two captured carried into step three, and rules that decide what happens next based on what came back.

## Assembling a Flow, and Carrying Values Between Steps

There are two ways to start: empty, or by copying a detected flow in as editable steps. The second is the one that actually gets used, because retyping a login by hand when the crawl already recorded it is work for nothing.

The point of a built flow is the wiring. A step can capture a value out of its response, from the body, a header, or a cookie, and a later step references it with a placeholder. That is how a CSRF token minted in step one reaches the POST in step two, and how an identifier the application invented in step two reaches the request in step four. Without it a hand-built flow is just four requests that happen to be next to each other.

A placeholder whose value never arrives is the classic silent failure: step two's capture does not fire, step three sends the literal placeholder text, and the target answers with something plausible. So an unresolved reference is reported on the step, naming the step that was supposed to produce the value, while you are still typing, and the send is refused rather than made.

Every seeded step arrives ON, exactly as it was recorded, whatever verb it uses. A flow whose POST arrived switched off is a flow that proves nothing when it passes, so the decision is yours: read the steps, and turn off the ones you do not want sent. The switch on each step is the control, and it is honoured on every run.

### Key points

- Seed from a detected flow rather than retyping a login
- A step captures a value; a later step references it by placeholder
- An unresolved placeholder is named before the run, not discovered after it
- Seeded steps arrive on; the per-step switch is yours to turn off

## Conditionals: When the Response Decides What Happens Next

A straight line stops being enough as soon as the target can answer in more than one way. A login returning 200 with a session goes one way; the same login returning 302 to a device-verification page has to go another. A condition on a step is a rule of the form: look at the response, and if this is true, do that.

The vocabulary is deliberately small, because a dropdown cannot produce a syntax error at two in the morning. A field (the status, one named header, the body, the body size, the response time), an operator, and an action: continue, go to a named step, retry this step, stop the run, or fail the run. Rules are tried top to bottom and the first match wins, so ordering is meaning. A rule for status at least 400 placed above a rule for status exactly 403 means the second can never fire, and the builder says so rather than letting you discover it mid-run.

The last row is the catch-all: what to do when none of the rules above matched. It can only ever be last, and that is enforced rather than suggested, because a catch-all in the middle makes every rule beneath it dead. There is also no test for a header being absent, because an absent header matches nothing at all, not even is-not. Test for the header being present, and put what you wanted for the missing case in the catch-all.

### Key points

- A condition is a field, an operator, and an action, chosen from small lists
- Rules are tried top to bottom and the first match wins, so ordering is meaning
- The catch-all is always last, and the builder keeps it there
- There is no absent test: check for present, and handle the rest in the catch-all

## Loop Caps, and Why They Are Not Settings

A goto that points backwards closes a loop. That is legitimate, because a bounded retry is a real thing to build, and it is also exactly how you accidentally send a live programme thousands of requests in a minute. A loop against a live target is a denial of service, and denial of service is out of scope on every programme this framework is pointed at.

So the flow's graph is walked while you are authoring it, and a cycle is named the moment the goto that closes it is picked. The caps that would stop a runaway are printed next to the run button rather than discovered by hitting one: a budget of executed steps, a per-step execution cap, a retry cap, and a wall-clock limit. The budget counts executions and not steps, so a four-step flow that goes round five times has executed twenty.

None of them is a checkbox, and there is no control anywhere that turns one off. When a run stops it says why: which cap fired, or that a condition stopped it, or that the flow simply finished. A run that ends with no stated reason is how an operator concludes the target is broken when the fault was in their own flow.

### Key points

- A backwards goto is allowed; an unbounded one is not survivable on a live target
- Cycles are named while you author them, not discovered while they run
- The caps sit next to the run button and cannot be disabled
- Every run states why it stopped, and names the cap when a cap fired

## Practical tips

- Seed from a detected flow and delete what you do not need, rather than building from nothing
- Wire the value capture and replay the flow once before you add a single condition
- Order rules from most specific to most general, because the first match wins
- Give every branching step a catch-all, so an unexpected response has somewhere to go
- Bound your retries deliberately instead of relying on the caps to stop you
- Read the run trace: it says which condition matched on each execution

## Further reading

- [RE2 syntax](https://github.com/google/re2/wiki/Syntax): The regular expression dialect the matches operator accepts
- [PortSwigger - Race conditions](https://portswigger.net/web-security/race-conditions): A bug class where the order and timing of a sequence is the vulnerability
