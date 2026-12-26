---
title: Upload_Bypass, jwt_tool, and pphack
type: lesson
summary: Three tools for three unrelated jobs.
---

Three tools for three unrelated jobs. Each has a specific configuration requirement that, if missed, produces confident output about nothing, and those requirements are the most important thing to know about them.

## What Each Needs to Work

Upload_Bypass works through combinations of extension, content type, magic bytes, and filename tricks against an upload endpoint. Its critical requirement is a marker that tells it what a successful upload looks like. Without one it cannot distinguish success from rejection, and an unmarked run will report every attempt as a finding.

jwt_tool analyses and manipulates tokens: decoding, checking for the standard verification failures, and generating tampered variants. Note that it configures its own proxy settings, which can be surprising if traffic suddenly stops appearing where you expected it.

pphack drives a headless browser to detect client-side prototype pollution. Because it needs a real browser and real page execution, it is slower than the others, and because it depends on page timing it is not deterministic.

### Key points

- Upload_Bypass needs a success marker or it invents findings
- jwt_tool sets up its own proxy configuration
- pphack drives a real browser, so it is slow and timing-dependent
- Each has a setup requirement that changes what its output means

## The Coin Flip

pphack's non-determinism is worth stating precisely because it is easy to misread. Whether the page's own scripts have merged the payload into the prototype by the moment the tool looks is a race. Measured against a target that pphack reports as vulnerable when run directly, it produced a hit in three runs out of six.

At one run per vector that is a coin flip, and a section reporting clean across two dozen vectors on a target with documented prototype pollution is the expected outcome rather than a surprise. The framework now retries when a run comes back empty, which converts a coin flip into something usable.

The general lesson applies beyond this tool: a detector that depends on timing needs repetition, and a single empty run from one is not evidence of anything. Where you are running such a tool by hand, run it several times before concluding.

### Key points

- pphack's detection is a race against the page's own scripts
- Measured at three hits in six identical runs against the same target
- One run per vector reports roughly half of what is there as clean
- Timing-dependent detectors need repetition, not a single run

## Practical tips

- Set the upload success marker before running Upload_Bypass, not after
- Decode tokens by hand as well; the interesting claim is often obvious
- Run pphack more than once before accepting an empty result
- Check where an uploaded file ends up, since that determines severity
- For JWTs, test the unsigned and algorithm-confusion cases first, as they are quick
- Verify jwt_tool's proxy configuration if traffic is not appearing where you expect

## Further reading

- [jwt_tool](https://github.com/ticarpi/jwt_tool): Token analysis and the standard verification attacks
- [OWASP - Unrestricted File Upload](https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload): What makes an upload dangerous and how the checks are bypassed
