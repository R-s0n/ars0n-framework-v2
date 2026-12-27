---
title: Content Discovery - The First Command of the Engagement
type: lesson
summary: Crawling finds what an application advertises.
---

Crawling finds what an application advertises. Archives find what it used to advertise. Neither finds the thing nobody links to, and the thing nobody links to is usually the least protected thing on the target. Fuzzing the web root for hidden paths is day one of bug bounty hunting and it belongs before anything clever.

## Why It Goes First

Every later step is bounded by the endpoint list. Parameter enumeration finds hidden inputs on endpoints you already have. The access-control sections need endpoints that already returned a 401 or a 403. The vulnerability scanners run against attack vectors, and vectors are built from endpoints. If the endpoint list is missing the admin panel, then nothing downstream can find it, and every section will report clean while being entirely correct.

This is not a hypothetical ordering argument. On the reference engagement the fuzzing phase ran ten steps against parameters, headers and cookies, and the access bypass section ended with zero targets because there were no 401 or 403 responses anywhere in the database. Nothing had ever requested a path that returns one.

The cost of getting the order wrong is invisible, which is what makes it worth stating plainly. A section with no targets does not error. It completes, reports nothing, and looks exactly like a section that found nothing to report.

### Key points

- Fuzz the web root before parameters, before headers, before anything else
- Every later step is bounded by the endpoint list this step produces
- A section with no targets reports clean rather than failing
- The least advertised resources are usually the least protected

## What You Are Looking For

Administrative interfaces, staging and development routes, old API versions still deployed, backup and archive files, configuration left in the web root, debug endpoints, and anything whose name suggests it was never meant for the public.

Treat 401 and 403 as findings rather than as noise. A 403 means the resource exists and is being withheld, which is both a disclosure of the application's structure and the single best input to an access-control bypass attempt. Most people filter these out along with the 404s, which throws away the most interesting results in the run.

A 301 or 302 is worth reading too: the destination tells you about routing you had not seen, and a redirect to a login page is a strong hint that something authenticated lives there.

### Key points

- Admin panels, staging routes, old API versions, backups, config, debug endpoints
- 401 and 403 are findings, not noise: the resource exists and is being withheld
- Redirect destinations reveal routing you have not mapped
- Anything that looks forgotten is worth more than anything that looks maintained

## Practical tips

- Run it at the web root first, then again under every directory prefix you discover
- Run it again later: a path learned from a JavaScript file suggests siblings worth trying
- Record the 401s and 403s deliberately; they are the input to the bypass section
- Re-run content discovery on every host, not only the apex
- Fuzzing parameters before discovering endpoints is doing step four before step one

## Further reading

- [SecLists - Web Content Discovery](https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content): The standard wordlists, with the raft and quickhits families
- [OWASP WSTG - Review Old Backup and Unreferenced Files](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information): The methodical version of what this automates
