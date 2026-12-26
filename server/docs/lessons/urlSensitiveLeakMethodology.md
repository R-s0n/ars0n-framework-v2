---
title: Sensitive Data Leaks and Exposed Secrets
type: lesson
summary: This section looks for things the target published without meaning to - files left on the web root, secrets committed into JavaScript, credentials in configuration.
---

This section looks for things the target published without meaning to: files left on the web root, secrets committed into JavaScript, credentials in configuration. There is no injection involved, which is what makes these findings so easy to confirm and so easy to over-claim.

## Three Ways Things Leak

Files get left where the web server will serve them. Backups, database dumps, editor swap files, deployment archives, version control metadata, and configuration files with the wrong extension all end up publicly readable because the deployment copied a directory rather than a build.

Secrets get compiled into client-side code. Anything the browser needs, the browser has, and developers routinely embed API keys, tokens, and internal endpoints in JavaScript on the assumption that minification hides them. It does not; it makes them slightly less legible.

Data gets returned by APIs that send more than the interface displays. An endpoint that returns a full user object so the page can show a display name is handing out email addresses, roles, internal identifiers, and sometimes password hashes to anyone who reads the response rather than the rendered page.

### Key points

- Files left in the web root by a directory-copy deployment
- Secrets embedded in client-side JavaScript, where minification hides nothing
- APIs returning more fields than the interface renders
- None of these require an attack, only that you look

## Not Every Secret Is a Finding

Client-side code legitimately contains keys that are meant to be public. Analytics identifiers, publishable payment keys, map tokens, and public application identifiers are all designed to be visible, and reporting one as a leaked credential is a well-known way to waste a triager's time.

What determines whether a key matters is what it can do. A key that only identifies the application is a note; a key that can read data, spend money, or act on behalf of the account is a finding. The distinction is about capability, not about whether the string looks secret.

The same applies to files. An exposed configuration file with no secrets in it is a hardening issue. The same file containing a live database password is critical. Read what you find before deciding what it is worth.

### Key points

- Many client-side keys are public by design
- Capability decides severity, not appearance
- Read the file rather than reporting its existence
- A key that identifies is a note; a key that acts is a finding

## Practical tips

- Read the JavaScript rather than only running a scanner over it
- Check whether a discovered key is a publishable one before reporting it
- Compare API responses against what the interface shows, field by field
- Look for backup and archive extensions on paths you already know
- Note the deployment pattern; one exposed file usually means others
- Never use a credential you find, and say in the report that you did not

## Further reading

- [OWASP WSTG - Review Webpage Content for Information Leakage](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/05-Review_Webpage_Content_for_Information_Leakage): Systematically reading what the client already has
- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html): How secrets should be handled, which explains how they escape
