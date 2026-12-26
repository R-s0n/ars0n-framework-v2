---
title: nomore403 and Forbidden
type: lesson
summary: Both take a refused URL and re-send it many ways - header injection, path mutation, verb changes, and alternative sources.
---

Both take a refused URL and re-send it many ways: header injection, path mutation, verb changes, and alternative sources. They differ in coverage and in output, and they share a reporting weakness that makes their results look far stronger than they are.

## What They Try

Both tools work through a matrix of techniques. Forwarding headers that name an alternative path or host, path mutations covering slashes and case and encoding, alternative HTTP verbs, and header values that claim a different origin address. Forbidden organises these into named families that can be run selectively, which matters because a full run is slow.

Running only some families is a common configuration, and it is where a misleading clean result comes from: families that were never run are untested, not clean. If a section reports no bypass but only two of the available families executed, the honest summary is that most of the technique space was not explored.

The tools are also sensitive to how they are invoked. Both validate their own arguments, and Forbidden in particular will print a complaint and exit successfully without writing a report, which is indistinguishable from a clean scan unless something reads its output.

### Key points

- Headers, path mutations, verbs, and origin claims are the four broad families
- Families that were not run are untested rather than clean
- Forbidden can refuse its arguments and still exit successfully
- An exit code is not a reliable signal for either tool

## The Baseline They Do Not Take

This is the single most important thing to understand about both tools. Their only content baseline is the original denial. They compare a candidate response against the 403 page, and if it differs enough they report a bypass. What they never do is fetch the URL they actually requested without the added header, and compare against that.

That omission is why so many findings in this section are false. If the tool requests an ordinary public page with an extra header, the header does nothing, and the ordinary page comes back, the response differs from the denial page in both status and length, so it is reported as a bypass. Nothing was bypassed; a public page was fetched.

The fix is a step the tools do not perform for you: fetch the finding's own URL with no added header, and compare the finding against that. If they are identical, the header did nothing and the finding is dead. That one request eliminates most of what this section reports.

### Key points

- Both tools compare only against the denial page
- Neither fetches the plain version of the URL it actually requested
- An allowed page plus a useless header looks exactly like a bypass
- The negative control is the step that kills most of these findings

## Practical tips

- Run every technique family, and record which ones actually executed
- Always take the negative control before triaging a candidate
- Check that the tool produced a report at all rather than trusting its exit
- Watch for soft 403s that return 200 with a denial body, which break length comparisons
- When a technique works, try it against every other protected path
- Treat a section with no 403 endpoints as having nothing to test, not as clean

## Further reading

- [nomore403](https://github.com/devploit/nomore403): Bypass technique matrix for 403 responses
- [PortSwigger - Bypassing Access Controls](https://portswigger.net/web-security/access-control#bypassing-access-controls): The techniques these tools automate, explained
