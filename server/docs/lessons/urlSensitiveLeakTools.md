---
title: snallygaster, Mantra, and TruffleHog
type: lesson
summary: snallygaster probes for files that should not be served, Mantra reads JavaScript for embedded credentials, and TruffleHog matches and verifies secret patterns.
---

snallygaster probes for files that should not be served, Mantra reads JavaScript for embedded credentials, and TruffleHog matches and verifies secret patterns. They complement each other because they look in three different places.

## Three Different Places to Look

snallygaster works on the server side. It requests a long list of paths that indicate a misconfigured deployment, covering version control metadata, backups, core dumps, configuration files, editor artefacts, and framework debug endpoints. It is fast per host and its value comes from the breadth of its list rather than any cleverness.

Mantra works on the client side. It reads JavaScript files and hunts for embedded credentials and tokens, which is where the modern version of this problem mostly lives now that so much application logic ships to the browser.

TruffleHog is the pattern matcher, and its distinguishing feature is verification: for many providers it can actually check whether a discovered credential is live. That single capability separates a real finding from a string that merely matches a regular expression, and it is the difference between a report a triager accepts immediately and one they close.

### Key points

- snallygaster: server-side file exposure across a broad path list
- Mantra: credentials embedded in client-side JavaScript
- TruffleHog: pattern matching with live verification for many providers
- Verification is what converts a match into a finding

## How These Scans Under-Report

These tools take directory prefixes and file paths as their targets rather than parameters, so the quality of the input list determines coverage completely. Point them only at the site root and they check the site root. Applications deployed under a path prefix will look clean while their real directory is untested.

Secret detection is also bounded by its pattern library. A credential in a format nobody has written a rule for will not be found, which is a particular problem for internal and bespoke systems. Reading the JavaScript yourself remains worthwhile even after a clean scan.

Finally, a verified-live check that fails is not the same as a credential that is not live. Network restrictions, rate limits, and providers with no verification support all produce an unverified result for a perfectly valid key.

### Key points

- Coverage is entirely determined by the directory list you supply
- Applications under a path prefix are missed if only the root is scanned
- A bespoke credential format will not match any pattern library
- Unverified does not mean invalid

## Practical tips

- Feed the directory prefixes you discovered, not only the site root
- Read the JavaScript by hand as well; pattern libraries miss bespoke formats
- Prefer verified findings when triaging, but do not dismiss unverified ones outright
- Check the age of any exposed file; old backups often predate current security controls
- Report a live credential immediately, since exposure is ongoing
- Do not use a credential to prove it works when the tool has already verified it

## Further reading

- [snallygaster](https://github.com/hannob/snallygaster): Scanner for files that should not be publicly served
- [TruffleHog](https://github.com/trufflesecurity/trufflehog): Secret detection with live credential verification
