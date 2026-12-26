---
title: What an Attack Vector Is and Why It Is the Unit of Testing
type: lesson
summary: Everything upstream produced URLs, endpoints, and parameter names.
---

Everything upstream produced URLs, endpoints, and parameter names. This step folds all of it into one list of attack vectors, where a vector is a single testable thing: one request carrying user-controlled input, with one place a payload goes. Every scanner in the sections below runs against this list.

## From a List of URLs to a List of Tests

A URL is not a test. The same path can accept different verbs, different parameter combinations, and input in several different places, and each of those is a separate thing to check with separate behaviour behind it. Conversely the same URL captured forty times during a crawl with forty different search terms is one test, not forty.

An attack vector resolves that. Its identity is the verb, the host, the path, the set of parameters in play, and the single insertion point being targeted. Two captures that agree on all of those are the same vector no matter how different the values looked, and two captures that differ on any of them are different vectors even if the URL looks identical.

That definition is what makes the numbers on this card mean something. Unique Attack Vectors is the real size of the testable surface, not the size of your crawl log.

### Key points

- Identity is verb plus host plus path plus parameter set plus insertion point
- Different values for the same parameter are the same vector
- The same path with a different parameter set is a different vector
- The count here is the true size of the surface, after deduplication

## Why the Parameter Set Is Part of the Identity

It is tempting to key a vector on the path and a single parameter name, but applications routinely branch on which parameters are present. A search endpoint called with a term alone may run one query; called with a term and a category filter it may run a completely different one, joining another table and reaching code the first path never touches.

Treating those as the same vector means testing one and assuming the other. Treating them as different vectors costs more requests and finds bugs that only exist on the second code path. That is why the parameter set, not just the parameter under test, is part of the key.

The same logic applies to the verb. A GET and a POST to the same path frequently run different handlers with different validation, and an application that carefully sanitises its GET parameters may do nothing at all for the body of a POST.

### Key points

- Applications branch on which parameters are present, not just their values
- Two parameter sets on one path can reach entirely different code
- GET and POST to the same path are usually different handlers
- Over-merging vectors is a silent loss of coverage

## Practical tips

- Consolidate after every discovery step, so later scans include what you just found
- Read the vector list before scanning; it is the last chance to notice a whole feature is missing
- Add vectors manually when you know an input exists that no tool captured, such as a form you never submitted
- Sort by parameter name to spot the interesting ones quickly: url, redirect, file, id, template, cmd
- If the count looks small for the size of the application, the crawl is incomplete, not the app simple
- Notes on a vector survive into results, so record why one looked interesting while you still remember

## Further reading

- [OWASP WSTG - Identify Application Entry Points](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/06-Identify_Application_Entry_Points): The systematic way to enumerate every input an application accepts
