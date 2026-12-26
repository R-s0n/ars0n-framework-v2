---
title: Find your error message
type: troubleshooting
summary: Paste the text and get the fix.
---

## Known messages

Use the filter box above to paste an error message or narrow by area. Expand any message to see why it happens and the steps to fix it.

## Not in the list?

Run the doctor script from the repository root. It checks Docker, memory, disk space, ports, the database version, and container status, and reports what to fix.

```bash
node scripts/doctor.mjs
```

If the issue is still not clear, collect the output of `node scripts/doctor.mjs` and the relevant container logs, then open [Report a bug](./report-a-bug.md) or ask in [Get help](./get-help.md).
