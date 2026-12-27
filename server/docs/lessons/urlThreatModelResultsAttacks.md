---
title: Using the Possible Attacks Reference
type: lesson
summary: Each category has a Possible Attacks list - the concrete attack techniques that fall under that letter of STRIDE.
---

Each category has a Possible Attacks list: the concrete attack techniques that fall under that letter of STRIDE. It exists to turn an abstract category into specific things to try against the specific endpoints you have recorded.

## From a Category to a Technique

Knowing that an endpoint has a spoofing threat does not tell you what to send. The attack list closes that gap by naming the techniques that fall under the category, so instead of thinking about spoofing in the abstract you are working through session fixation, token forgery, weak credential recovery, and the rest.

This is most useful when you are new to a category, and it stays useful as a completeness check. Working down a list of techniques and asking whether each applies to this endpoint catches the ones you would have skipped because they did not occur to you.

It is also where the connection to the tool sections becomes obvious. Many of the techniques listed under tampering and information disclosure are exactly what the scanners above automate, which tells you which threats can be checked with a scan and which need you.

### Key points

- The list turns a category into named techniques you can actually send
- Working the list is a completeness check against your own blind spots
- Some techniques map onto scans; others need manual testing
- The mapping tells you where your time is best spent

## Applicability Before Effort

Not every technique applies to every application. An attack against a token format the target does not use is not worth an hour, and a list is a prompt rather than a checklist to complete exhaustively. Filter by what you know about the application from the manual crawl and the mechanisms you recorded.

The fastest filter is the mechanism. If you recorded that the application uses session cookies rather than bearer tokens, the token-specific techniques drop away immediately. If you recorded that it has a file upload, the upload techniques become relevant even though no scan flagged anything.

Where a technique clearly applies but you cannot test it from where you are, record that. A threat marked as applicable but untestable externally is more useful than one silently skipped, because it tells the program where to look with the access you do not have.

### Key points

- A technique that does not match the application's mechanisms is not worth time
- Filter using the mechanisms you recorded during preparation
- The presence of a mechanism can make a technique relevant even with no scan hit
- Record applicable but untestable threats rather than dropping them

## Practical tips

- Read the attack list before testing a category, not after
- Filter by the mechanisms you recorded rather than trying everything
- Note which techniques the scans already covered so you do not repeat them
- Record techniques you cannot test externally rather than skipping them silently
- Add threats as you go; the list will remind you of things the crawl missed
- Link each threat to a specific endpoint so it stays testable

## Further reading

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/): A test case for essentially every technique in these lists
