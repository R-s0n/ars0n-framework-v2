---
title: SQL Injection - Still the One That Ends Engagements
type: lesson
summary: SQL injection means the application built a query by pasting your input into it, so you can change what the query does.
---

SQL injection means the application built a query by pasting your input into it, so you can change what the query does. It is decades old, still present, and still the fastest route from one parameter to the entire database. This section runs three tools that find it in different ways.

## Why It Still Exists

Parameterised queries have been the standard fix for twenty years, and most of an application will use them. Injection survives in the places that did not fit the pattern: a dynamic ORDER BY, a search filter assembled from optional clauses, a legacy report generator, a migration script that became a feature, or a stored procedure that concatenates internally.

That is why finding it is a matter of coverage rather than cleverness. The vulnerable parameter is rarely the obvious login field, because the login field was hardened first. It is the category filter, the sort column, the export format, the internal admin search that nobody reviewed.

It also explains why hidden parameters matter so much here. A parameter the developer forgot to document is a parameter nobody reviewed for injection either.

### Key points

- Most of the application is parameterised; the exceptions are where the bug lives
- Dynamic ORDER BY and optional filter clauses are classic weak points
- The obvious inputs were hardened first, so look at the unglamorous ones
- Hidden parameters are disproportionately likely to be unreviewed

## What a Finding Is Actually Worth

Impact ranges enormously within this one bug class. Retrieving one extra row from one table is a real finding but a modest one. Reading arbitrary tables, including credentials or personal data, is severe. Writing to the database, reading files from the host, or achieving code execution through a stacked query is critical.

The technique the tool used tells you roughly where on that scale you are. A blind technique proves the query is injectable but returns no data by itself. A UNION or error-based technique actually brings data back into the response. Time-based blind is the slowest and often the only one available, and it proves control without proving reach.

Report what you proved, and stop escalating once impact is established. Enumerating a schema is usually enough to demonstrate severity; dumping a production customer table is not required and is very likely outside what the program authorised.

### Key points

- Blind proves injectability; UNION and error-based prove data retrieval
- Time-based is slow and proves control without proving reach
- Schema enumeration is normally enough to establish severity
- Do not dump real customer data to prove a point

## Practical tips

- Prioritise filters, sort parameters, search, and export options over login forms
- Include hidden parameters in your testing; they are less likely to have been reviewed
- Note the DBMS as soon as the tool fingerprints it, since it changes every subsequent payload
- Stop at proof of impact rather than mass extraction
- Test JSON bodies too, not only query strings, since NoSQL injection lives there
- Keep the raw request and response for the report; a technique name is not evidence

## Further reading

- [PortSwigger - SQL Injection](https://portswigger.net/web-security/sql-injection): The complete free course with labs per technique
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html): The defences and therefore the gaps
