---
title: Local file inclusion
type: step
summary: Inputs that read files on the server.
---

## What this step is for

Find inputs that make the server read a local file. Each tool's Configure picks which vectors it runs on.

## What it needs

Consolidated attack vectors from [Consolidate attack vectors](./attack-vectors.md).

## Do this

1. Review the requirements and configure any needed options on the cards in **Local file inclusion**.
2. Start the tools (**LFImap**, **LFIHunt**) and watch progress on the cards or in **Activity**.
3. Open **Results** when runs finish to filter, verify, and keep what belongs in scope.

## What good looks like

Scans finish cleanly without rate-limit or credential errors, and the findings or records appear in the card results window.

## The tools

- [LFImap](../../tools/lfimap.md): File inclusion discovery and exploitation.
- [LFIHunt](../../tools/lfihunt.md): Five file inclusion checks over a URL list.

## What comes next

Review your findings in **Notes**, export reports, or continue with the remaining steps in the rail.

## Questions

### What is the difference between reading a file and including one?

Path traversal is the read case: the application opens the file you named and sends it back, and traversal sequences walk out of the intended directory. What you get is disclosure, which is valuable when the file holds credentials, configuration, source, or keys.

File inclusion is the execution case. On stacks where naming a file causes it to be interpreted rather than merely read, PHP being the classic example, controlling the filename can mean controlling what code runs. That changes the severity completely, so it is worth establishing which of the two you are dealing with.

Look for names like file, path, page, template, and doc, but also for behaviour: anything that downloads, exports, previews, renders, or attaches is naming a file somewhere. Language and theme selectors are a frequently missed case because they map a short user string onto a path and are rarely thought of as file handling at all.

[Go deeper](../../lessons/urlLfiMethodology.md)

### What do LFImap and LFIHunt do, and what makes them report a false clean?

LFImap is the broader tool, covering traversal, PHP wrappers, remote inclusion, and log-poisoning routes to execution, with a wide set of filter bypasses tried automatically. LFIHunt is more focused and includes a batch mode that is useful across many vectors at once. They overlap on plain traversal and diverge on the exotic techniques.

The most common way to get a worthless clean result here is a malformed target URL. If the parameter is not correctly marked, the tool sends payloads to the wrong place and correctly reports that nothing came back. During this project a query-string handling bug did exactly that, and it affected every section sharing the same code path.

The symptom is uniform results across vectors that should behave differently. Real applications are inconsistent, so when every vector returns exactly the same verdict in exactly the same way, suspect the harness rather than the target and run one vector by hand to check.

[Go deeper](../../lessons/urlLfiTools.md)

### How do I prove a file was really read, and how far should I take it?

The proof is content, not a status code. A 200 proves the endpoint answered and says nothing about what it answered with. Show recognisable file content the application has no legitimate reason to include, alongside the baseline response for the same endpoint without the traversal.

Use a harmless, universally present file for the proof of concept so you establish the capability without exposing anything sensitive in the report. Then assess impact separately by working out which files are reachable, since application configuration usually holds the database credentials and API keys that turn a file read into something much larger.

Restraint matters more here than in most classes because this is trivially over-exploitable. Reading one configuration file to demonstrate impact is proportionate; walking the filesystem or retrieving customer data is not. If you recover live credentials, redact them, report them, and do not use them.

[Go deeper](../../lessons/urlLfiValidation.md)
