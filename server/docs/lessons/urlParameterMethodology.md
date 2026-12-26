---
title: Hidden Parameters - The Inputs Nobody Advertises
type: lesson
summary: Parameter enumeration discovers the input parameters an endpoint secretly accepts but never shows you.
---

Parameter enumeration discovers the input parameters an endpoint secretly accepts but never shows you. Because these are inputs the developer often forgot to secure, they're a disproportionately rich source of high-impact bugs.

## Why Applications Have Hidden Parameters

Backends routinely accept more parameters than their forms and links expose. Frameworks bind request parameters to variables automatically; features get built, then hidden behind a flag rather than removed; debugging and internal parameters ship to production; and old parameters linger long after the UI that used them is gone. The server still reads all of them - it just doesn't tell you they exist.

From a defender's point of view, an unadvertised parameter feels safe: 'nobody knows it's there.' That assumption is exactly the weakness. Security by obscurity fails the moment a hunter enumerates the parameter, and because it was assumed hidden, it's frequently missing the validation and authorization checks the visible inputs have.

Common high-value hidden parameters include debug/test flags that enable verbose output, admin/role parameters that change privilege, id parameters that select which record you see, and url/redirect parameters that aren't validated. Each is a well-known path to a serious finding.

### Key points

- Backends accept more parameters than the UI reveals
- Hidden parameters often lack the validation visible inputs have
- 'Nobody knows it's there' is an assumption, not a control
- Debug, admin, id, and redirect params are classic high-value finds

## More Inputs Means More Attack Surface

Every parameter an endpoint accepts is another input you can manipulate, and every input is a potential injection point or logic lever. Discovering that a single endpoint quietly accepts three extra parameters effectively multiplies the things you can test there.

This is why parameter enumeration comes after endpoint discovery: first you find the doors (endpoints), then you find all the keyholes on each door (parameters). An endpoint you dismissed as boring can become interesting the moment you discover it accepts a hidden url or admin parameter.

Parameter enumeration turns a flat endpoint into a rich testing target. The output isn't a vulnerability yet - it's a set of new inputs, each of which you'll test against the vulnerability class its name and behavior suggest.

### Key points

- Each parameter is another manipulable input and potential bug
- Enumeration multiplies the testable surface of each endpoint
- Boring endpoints get interesting when hidden parameters appear
- The output is new inputs to test, not finished findings

## Practical tips

- Run parameter enumeration against your highest-value endpoints, not everything
- Watch for debug/test/admin/role parameters - they're often pure logic bugs
- Any hidden id/user/account parameter is an immediate IDOR candidate
- Feed the endpoint's known parameters in as context to improve accuracy
- Treat every discovered parameter as a lead to test, then test it deliberately

## Further reading

- [PortSwigger - API testing](https://portswigger.net/web-security/api-testing): Why hidden parameters matter and how to hunt them
- [OWASP - Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html): How hidden/unexpected parameters lead to privilege and data bugs
