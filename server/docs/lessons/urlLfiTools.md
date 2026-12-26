---
title: LFImap and LFIHunt
type: lesson
summary: Both automate the same idea, sending traversal and inclusion payloads and looking for signs a file came back, but they differ in coverage and in how they are driven.
---

Both automate the same idea, sending traversal and inclusion payloads and looking for signs a file came back, but they differ in coverage and in how they are driven. Their most important shared property is that a badly formed target URL makes both report nothing.

## The Two Tools

LFImap is the broader of the two. It covers traversal, PHP wrappers, remote inclusion, and log-poisoning routes to execution, and it tries a wide set of filter bypasses automatically. It is the better default when you want coverage.

LFIHunt is more focused and includes a batch mode that is not obvious from its main interface, which makes it useful across many vectors at once. It overlaps heavily with LFImap on plain traversal and diverges on the more exotic techniques.

Neither tool understands your application. They will test whatever parameter they are pointed at, so the value you get is largely determined by whether you pointed them at parameters that plausibly name a file.

### Key points

- LFImap: wider technique coverage including wrappers and log poisoning
- LFIHunt: focused, with a batch mode worth using across many vectors
- They overlap on plain traversal and differ on exotic techniques
- Neither understands context; vector selection is your job

## The Query String Trap

The most common way to get a worthless clean result here is a malformed target URL. If the parameter under test is not correctly marked, or the query string is assembled wrongly, the tool sends payloads to the wrong place and correctly reports that nothing came back. During this project a query-string handling bug did exactly that and it affected every section that shared the same code path, not just this one.

The symptom is a uniform clean result across vectors that should behave differently. Real applications are inconsistent; when every single vector returns exactly the same verdict in exactly the same way, suspect the harness rather than the target.

The check is to take one vector, run the tool's own command by hand with a payload you know should produce a visible difference, and confirm the request went where you expected. One manual run is usually enough to expose the problem.

### Key points

- A malformed target URL sends payloads nowhere and reports clean
- Uniform results across dissimilar vectors indicate a harness problem
- Run one vector by hand to confirm requests land where you expect
- This class of bug affects every section sharing the code path

## Practical tips

- Point these tools only at parameters that plausibly name a file
- Verify one vector by hand before trusting a whole clean section
- Use LFIHunt's batch mode when you have many candidate vectors
- Try both tools on a promising vector, since their technique coverage differs
- Watch for uniform results across dissimilar vectors as a sign of a configuration problem
- Check the skipped list, since a skipped vector is untested rather than clean

## Further reading

- [LFImap](https://github.com/hansmach1ne/LFImap): Local and remote file inclusion scanner
- [OWASP WSTG - Testing for Local File Inclusion](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.1-Testing_for_Local_File_Inclusion): The manual methodology behind the automation
