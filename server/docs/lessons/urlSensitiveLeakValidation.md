---
title: Confirming a Leak Without Making It Worse
type: lesson
summary: These findings are trivially confirmable and correspondingly easy to over-exploit.
---

These findings are trivially confirmable and correspondingly easy to over-exploit. The line between demonstrating a leak and helping yourself to what leaked is the thing to get right.

## Establish Access, Then Stop

For an exposed file the confirmation is a single unauthenticated request that returns the content. Record the request, the status, and enough of the response to show what it is. That is the finding complete; downloading an entire database dump is not required to prove a database dump is downloadable.

For a credential, the confirmation is knowing what it can do, not doing it. If a verification check has already established the key is live, quote that. If it has not, describe the key's apparent scope from where it was found rather than exercising it, because using someone's credential is a separate action that programs almost never authorise.

For an over-sharing API, the confirmation is the response body with the extra fields visible, next to the interface that does not display them. Redact real values while leaving the field names intact, since the field names are the finding.

### Key points

- One unauthenticated request that returns the content is enough
- Do not download bulk data to prove it is downloadable
- Describe a credential's scope rather than exercising it
- For over-sharing APIs, the field names are the finding

## Handling What You Find

If you retrieve something containing real personal data, stop reading it. Note what categories of data were present, redact the specifics, and say clearly in the report that you did not retain a copy. That last sentence matters both legally and for the program's own incident handling.

Live credentials should be reported with urgency rather than sat on while you explore further. An exposed key is being exposed to everyone else at the same time, and the window between your discovery and the rotation is a window in which someone less careful may find it.

Delete what you downloaded once the report is filed, and say that you have. A report that ends with a clear statement about what was accessed, what was retained, and what was destroyed is far easier for a program to close.

### Key points

- Note the categories of data, redact the specifics, retain nothing
- Report live credentials immediately rather than exploring further
- Delete downloaded material and say so
- Clear handling statements make the report easier to accept

## Practical tips

- Confirm with an unauthenticated request from a clean session
- Capture enough of the file to identify it, not all of it
- Redact secrets in evidence but show enough structure to identify the type
- Report live credentials as urgent, ahead of the rest of your findings
- State explicitly what you accessed, retained, and deleted
- Check whether the same misconfiguration exposes other files on the same host

## Further reading

- [OWASP WSTG - Testing for Old Backup and Unreferenced Files](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information): The methodical version of what snallygaster automates
