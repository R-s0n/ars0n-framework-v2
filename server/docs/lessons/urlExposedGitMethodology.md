---
title: Exposed Git Directories - The Whole Repository in Public
type: lesson
summary: When a deployment copies a working directory rather than building from one, the version control metadata comes along.
---

When a deployment copies a working directory rather than building from one, the version control metadata comes along. If the web server serves that directory, anyone can reconstruct the source code, the configuration, and the entire commit history including the things that were deleted.

## Why It Is So Much Worse Than One File

An exposed configuration file gives you that file. An exposed repository gives you the application: every source file, every configuration template, every deployment script, and the full history of changes with author names, timestamps, and commit messages.

The history is the part people underestimate. Secrets are committed by accident constantly, noticed, and removed in a later commit. Removing them from the current files does not remove them from the history, so a repository that looks clean today can contain a live database password from eighteen months ago. Recovering deleted commits is a routine part of exploiting this finding.

Source access also converts the rest of the engagement. Every other bug class becomes easier when you can read the code: you can see exactly which parameters are handled, where the validation is, which routes exist, and which access checks were forgotten.

### Key points

- You get the source, the configuration, and the full history
- Deleted secrets remain recoverable from old commits
- Commit messages and author names are their own disclosure
- Source access makes every other bug class easier to find

## How It Happens and Where to Look

The cause is nearly always a deployment that copies a directory. Someone clones or pulls on the server, or rsyncs a working copy, and the metadata directory comes with it. Because it starts with a dot, it is invisible in ordinary directory listings and easy to forget.

The check is a single request for a known metadata file. If it comes back with the expected content rather than the application's not-found page, the directory is being served, and the rest is mechanical recovery.

Do not stop at the site root. Applications deployed under a path prefix have their metadata under that prefix, and an application composed of several deployed components can expose one while the others are fine. Check every directory prefix you discovered.

### Key points

- The cause is deploying a working copy rather than a build
- One request for a known metadata file confirms it
- Check every directory prefix, not only the site root
- Multi-component deployments can expose one part and not others

## Practical tips

- Check every directory prefix you found during discovery, not only the root
- Confirm the response is genuine metadata rather than a catch-all page
- The same deployment mistake exposes other metadata directories too, so check for them
- Look at the commit history for secrets before looking at the current files
- Read the deployment scripts; they name infrastructure the rest of the recon missed
- Report quickly, since the exposure is complete and ongoing

## Further reading

- [OWASP WSTG - Review Webserver Metafiles](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/01-Test_Network_Infrastructure_Configuration): Configuration and deployment testing including exposed metadata
