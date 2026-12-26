---
title: Miscellaneous - Upload Bypass, JWT, and Prototype Pollution
type: lesson
summary: Three bug classes that do not fit the other sections and do not resemble each other.
---

Three bug classes that do not fit the other sections and do not resemble each other. What they share is that each depends on a specific mechanism being present, so the first question in each case is whether the target has that mechanism at all.

## Three Unrelated Mechanisms

File upload bypass is about defeating the checks on what may be uploaded. The severity depends entirely on what happens to the file afterwards: an upload stored in object storage and served as a download is low risk, while one written into a directory the web server will execute from is remote code execution.

JWT problems are about how a token is verified. The classic failures are accepting an unsigned token, accepting an algorithm the caller chose, confusing a symmetric algorithm with an asymmetric one, or simply not verifying the signature at all. Since the token is readable by anyone holding it, working out what the server trusts is straightforward.

Client-side prototype pollution is about JavaScript object semantics. If attacker-controlled keys are merged into an object without filtering, a special key can modify the prototype that every other object inherits from, changing the behaviour of code that never touched the input.

### Key points

- Upload severity depends on where the file lands and whether it executes
- JWT failures are all about what the server verifies
- Prototype pollution changes behaviour in code that never saw the input
- Each requires its specific mechanism to be present at all

## Pollution Needs a Gadget

Prototype pollution deserves a note of its own because it is routinely over-claimed. Proving that you can set a property on the prototype proves the merge is unsafe. It does not prove any impact, because impact requires a gadget: some other piece of code that reads the polluted property and does something dangerous with it.

Without a gadget, the finding is a weakness. With one, it can be cross-site scripting or worse. The gap between those two is entirely about what else is on the page, which means the work of turning pollution into a finding is reading the application's own JavaScript and its libraries for code that reads configuration-style properties without checking they were set deliberately.

Report it accordingly. Saying that a property can be polluted and that a specific gadget in a specific library turns that into script execution is a strong report. Saying that prototype pollution was detected is not.

### Key points

- Setting a prototype property proves the merge is unsafe, nothing more
- Impact requires a gadget that reads the polluted property
- Finding the gadget means reading the page's own scripts and libraries
- Name the gadget in the report or the finding stays a weakness

## Practical tips

- For uploads, find out where the file is served from before assessing severity
- Decode every JWT you are given and look at what claims it carries
- Test whether a JWT signature is verified at all before trying anything clever
- For pollution, look for a gadget before writing anything down
- These sections only apply where the mechanism exists; skip them where it does not
- Check whether uploaded content is served from the same origin, which changes the impact

## Further reading

- [PortSwigger - File Upload Vulnerabilities](https://portswigger.net/web-security/file-upload): Bypass techniques and what makes an upload dangerous
- [PortSwigger - Prototype Pollution](https://portswigger.net/web-security/prototype-pollution): Sources, sinks, and gadgets with labs
