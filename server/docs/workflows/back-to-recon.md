---
title: Back to recon
type: concept
summary: The Recon, Enumeration and Testing loop, and what happens when a target reaches 100%.
---

## What it is

Finishing a workflow does not mean a target stops changing. Companies register new domains, teams launch new servers, and web apps add new routes every week. **Back to recon** turns `100%` from a dead end into the start of the next round: Recon finds targets, Enumeration maps one app, Testing attacks what you mapped, and then the next round starts back at Recon.

## The three categories

Every lesson in Ars0n Framework belongs to one of three categories, and the sidebar and Overview track a percentage for each category that has counted lessons in the workflow:

| Category | Meaning |
|---|---|
| **Recon** | Find what belongs to the target: networks, domains, subdomains, servers, cloud |
| **Enumeration** | Take one app and map it: every page, input and login |
| **Testing** | Attack what you mapped, and check each finding |

Nested workflows contribute to every category that sits inside them using the mean of their counted children in that category. For example, a Company's **Wildcard workflow** sits under Recon in the lesson list, while its child URL workflows drive Company Enumeration and Testing without dragging Recon below 100% because of an unfinished attack check. Categories with no counted lessons are omitted; when a workflow has only one category, the sidebar and Overview show no separate category bars.

## What changes at 100%

- **On the last lesson:** When the final counted lesson brings the target to `100%`, the completion banner says the target is at `100%` and offers a **Back to recon** button that takes you to the Overview.
- **In the sidebar:** The top card shows a **Back to recon** button below the category bars so you can return to the Overview from any lesson.
- **On the Overview:** A single completion card replaces the progress and Up next cards. It shows `100%`, the Recon -> Enumeration -> Testing loop, a primary **Back to recon** button that opens the top suggestion, and **Where to look again** (or **Where to go next** on URL targets). What you found stays above it in the [key metrics](./how-workflows-work.md#key-metrics) row.

## How the next-round suggestions are picked

When you open the Overview of a target at `100%`, the server inspects what happened on that target (and its parent, if you have access to it) and returns up to three concrete next steps, at most one per lesson:

- **Unmerged results first:** A tool finished after your last snapshot and found domains or subdomains that are not in the consolidated list yet.
- **Steps that fell behind:** New network ranges arrived after your last port scan, or new subdomains arrived after your last httpx or brute-force run (leaving out names only brute force itself found).
- **Skipped sources:** Keyed or no-key root-domain sources that were skipped or turned off.
- **Older recon lessons and sibling targets:** Lessons that have not run recently, waiting root domains on a parent Company, waiting live web servers on a parent target (with clue counts), or adding a missing parent Company or wildcard domain.
- **Checked today goes last:** Any lesson that already ran in the last 24 hours moves to the bottom of the list so fresher suggestions come first.

Clicking **Back to recon** or any suggestion opens the target lesson or the **Add scope target** dialog. It never starts a scan on its own.

## Related pages

- [New and gone](./new-and-gone.md)
- [How workflows work](./how-workflows-work.md)
- [Build your own workflow](./build-your-own-workflow.md)
- [A workflow inside a workflow](./a-workflow-inside-a-workflow.md)
