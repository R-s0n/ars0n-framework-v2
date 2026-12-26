---
title: Local File Inclusion and Path Traversal
type: lesson
summary: If a parameter names a file and the application does not constrain where that name can point, you can read files the application never meant to serve.
---

If a parameter names a file and the application does not constrain where that name can point, you can read files the application never meant to serve. On some stacks the same bug becomes code execution, which is why it is worth chasing beyond the first configuration file you retrieve.

## Reading Versus Including

Path traversal is the read case: the application opens the file you named and sends it back. Traversal sequences walk out of the intended directory and into the rest of the filesystem. What you get is disclosure, which is valuable when the file contains credentials, configuration, source code, or keys.

File inclusion is the execution case. On stacks where naming a file causes it to be interpreted rather than merely read, PHP being the classic example, controlling the filename can mean controlling what code runs. That turns a disclosure bug into remote code execution and changes the severity completely.

The distinction matters when you are deciding how far to push. On a stack where inclusion executes, it is worth establishing whether execution is reachable. On a stack where it only reads, the finding is the disclosure and the useful next step is finding the most sensitive file you can reach.

### Key points

- Traversal reads; inclusion can execute
- PHP is the classic stack where inclusion means execution
- Severity depends on which of the two you are dealing with
- On a read-only stack, impact comes from which file you reach

## Where the Parameters Are

The obvious names are file, path, page, template, document, doc, folder, and view. Beyond names, look at behaviour: any endpoint that downloads, exports, previews, renders, or attaches something is naming a file somewhere, even if the parameter is called id.

Language and theme selectors are a frequently missed case, because they map a short user-supplied string onto a file path and are rarely thought of as file handling at all. Log viewers, backup downloaders, and report exporters are others.

Filters are common and often incomplete. An application that strips one level of traversal can be defeated by nesting; one that appends an extension can sometimes be defeated by a null byte on older stacks; one that blocks a literal sequence may miss its encoded form. The tools in this section try these systematically, which is their main advantage over manual testing.

### Key points

- Look for names like file, path, page, template, and doc
- Anything that downloads, exports, previews, or renders names a file
- Language and theme selectors map user input onto paths
- Filters are usually incomplete rather than absent

## Practical tips

- Start with a file that certainly exists and is harmless to read as your probe
- Try encoded and double-encoded traversal when the plain form is filtered
- Test both directions: absolute paths as well as relative traversal
- On PHP, remember that wrappers can turn a read into something more
- Read what you retrieve; configuration files often contain credentials for other systems
- Do not retrieve customer data to prove the point when a configuration file will do

## Further reading

- [PortSwigger - Path Traversal](https://portswigger.net/web-security/file-path-traversal): Traversal with labs covering the common filters and bypasses
- [PortSwigger - File Upload and Inclusion](https://portswigger.net/web-security/file-upload): Where inclusion becomes execution
