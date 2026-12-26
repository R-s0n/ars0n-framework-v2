---
title: Command Injection and Template Injection - Straight to Execution
type: lesson
summary: These two classes are grouped because they share an outcome.
---

These two classes are grouped because they share an outcome. Command injection runs your input as a shell command; server-side template injection runs it as template code that usually reaches the same place. Both mean code execution on the server, which is the top of the severity scale.

## Where They Come From

Command injection appears wherever an application shells out. Converting an image, generating a PDF, pinging a host, resolving DNS, extracting an archive, running a network diagnostic, calling a command-line utility because there was no library: each of these builds a command string, and if user input reaches that string unescaped the shell will happily treat it as more command.

Template injection appears when user input is used to build a template rather than being passed into one as data. The classic case is a customisable email or a rendered error message where the developer concatenated a name into the template source. Modern template engines are powerful enough that reaching the template language usually means reaching the runtime behind it.

Both are much rarer than injection into a database, and both are worth far more when found. They are also the two classes where a careless payload can genuinely damage a target, so the payloads you choose matter.

### Key points

- Command injection follows anything that shells out to a utility
- Template injection follows input used to build a template rather than fill one
- Both usually mean code execution on the server
- Rarer than SQL injection and considerably more valuable

## Testing Without Breaking Anything

The safe proof for command injection is a delay or a callback, not a destructive command. A sleep proves the shell ran your input and costs the target a few seconds. A DNS or HTTP callback to a collector you control proves it and gives you a timestamped record. Neither reads anything sensitive nor changes anything.

For template injection the safe proof is arithmetic. A payload that makes the template evaluate a simple sum and return the answer proves you reached the template engine, because a plain string would come back unchanged. Once that works, identifying which engine it is tells you how far the injection reaches.

Never use a destructive command as a proof of concept, and never read files unrelated to the demonstration. Sleep, echo, arithmetic, and callbacks are enough to establish critical severity, and they keep the engagement inside what the program authorised.

### Key points

- Prove command injection with a sleep or an out-of-band callback
- Prove template injection with arithmetic that returns a computed answer
- Identify the engine before escalating further
- Destructive payloads are never necessary and are frequently out of scope

## Practical tips

- Focus on parameters that name a host, a file, a format, or a command
- Try shell metacharacters one at a time so you can tell which one survives filtering
- Set up an out-of-band collector before scanning; blind cases are common here
- Use arithmetic as the first template payload, since it is unambiguous and harmless
- Stop escalating once you have proved execution; the severity is already maximal
- Be careful with sleeps on production systems, and keep them short

## Further reading

- [PortSwigger - OS Command Injection](https://portswigger.net/web-security/os-command-injection): Including the blind cases and how to detect them safely
- [PortSwigger - Server-Side Template Injection](https://portswigger.net/web-security/server-side-template-injection): Engine identification and exploitation per engine
