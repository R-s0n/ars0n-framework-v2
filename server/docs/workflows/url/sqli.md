---
title: SQL and NoSQL injection
type: step
summary: Inputs that reach a database query.
---

## What this step is for

Find inputs that reach a SQL or NoSQL query. Each tool's Configure picks which vectors it runs on.

## What it needs

Consolidated attack vectors from [Consolidate attack vectors](./attack-vectors.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **SQL and NoSQL injection**.
2. Start the tools (**sqlmap**, **Ghauri**, **SQLiDetector**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [sqlmap](../../tools/sqlmap.md): SQL injection detection and database takeover.
- [Ghauri](../../tools/ghauri.md): SQL injection detection with fewer requests.
- [SQLiDetector](../../tools/sqlidetector.md): Error-based SQL injection, flagged from database errors.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### Why does SQL injection still exist, and what is a finding actually worth?

Parameterised queries have been the standard fix for twenty years and most of an application will use them. Injection survives in the places that did not fit the pattern: a dynamic sort column, a search filter assembled from optional clauses, a legacy report generator, a stored procedure that concatenates internally.

That is why finding it is about coverage rather than cleverness. The vulnerable parameter is rarely the login field, because the login field was hardened first. It is the category filter, the export format, the internal search nobody reviewed. Hidden parameters are disproportionately likely to be unreviewed for the same reason.

Impact varies enormously inside this one class. Retrieving one extra row is modest; reading arbitrary tables is severe; writing to the database or reaching the host is critical. Schema enumeration is normally enough to establish severity, and dumping a production customer table is neither required nor authorised.

[Go deeper](../../lessons/urlSqliMethodology.md)

### How do sqlmap, Ghauri, and SQLiDetector differ, and what makes them report a false clean?

sqlmap is the most thorough tool available and the slowest, and it can escalate to reading files and running commands where the configuration allows. Ghauri covers the same core techniques far faster and makes an excellent second opinion because its internals differ. SQLiDetector is not an exploitation tool at all; it matches database error signatures, which is a useful first sweep but only means the application surfaced an exception.

Two traps produce a clean result that means nothing. Ghauri caches results by host, so a repeat run can return an old verdict instantly, including one produced by a broken earlier configuration. This framework forces a flush every run; if you run these tools by hand, do it yourself.

The second is a rejected option. A fractional value where the tool only accepts whole seconds is enough. During this project that produced 53 vectors reported clean in forty seconds having sent zero requests, against a target with confirmed SQL injection. Both traps look identical to a fast clean scan, so compare runtime against vector count.

[Go deeper](../../lessons/urlSqliTools.md)

### What does the technique named on a finding tell me?

Boolean-based blind injects a condition and watches whether the page differs between the true and false versions. It proves the query is under your control but returns no data by itself. Time-based blind reads the answer from the response time and is slow but works when nothing is reflected.

UNION query appends a second SELECT so its results come back in the response, and error-based provokes a database error containing the data you asked for. These are the strongest everyday results because data visibly crosses into the page. Stacked queries execute a second statement entirely, which is the most dangerous because writes become possible.

Reproduce it before reporting. For boolean-based that means two requests side by side with a visible difference; for time-based it means repeated timings against a baseline so jitter is ruled out; for UNION it means the data itself, redacted if it is real. A tool's verdict is not evidence.

[Go deeper](../../lessons/urlSqliTechniques.md)
