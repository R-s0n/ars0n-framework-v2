---
title: Practice targets
type: reference
summary: Public sites whose owners invite you to scan them, with their rules.
---

## What these are

You need permission for every site you scan. The owners of the sites on this page give it to everyone: they built them to be scanned. Use them to learn a tool, to check that your install works, or to try an AI assistant before you point it at a real program.

To add one, click **Add scope target**, then **No program yet? Use a practice site**.

> [!WARNING]
> **The permission covers these sites only.** It does not cover other sites, other names on the same domain, or the company that runs them. Read the owner's page before you start, because rules change.

## The sites

| Site | Address | Good for | What the owner says |
|---|---|---|---|
| Gin & Juice Shop (PortSwigger) | `https://ginandjuice.shop` | XSS, SQL injection, XXE, a login, a full first run | "Put your scanner to the test!" |
| Damn Vulnerable Web Application (Pentest-Tools.com) | `https://pentest-ground.com:4280` | SQL injection, XSS, CSRF | "You can scan all the applications and services" |
| GuardianLeaks (Pentest-Tools.com) | `https://pentest-ground.com:81` | SSRF, XSS, code injection | Same page as above |
| Damn Vulnerable GraphQL Application (Pentest-Tools.com) | `https://pentest-ground.com:5013` | GraphQL, command injection | Same page as above |
| RestFlaw (Pentest-Tools.com) | `https://pentest-ground.com:9000` | REST APIs, SQL injection, XXE | Same page as above |
| Firing Range (Google) | `https://public-firing-range.appspot.com` | XSS tools, CORS, clickjacking | A "test bed for automated web application security scanners" |

- **Gin & Juice Shop** lists its own bugs at `https://ginandjuice.shop/vulnerabilities`, with the login `carlos` and `hunter2`. Compare that list with what you found.
- **Pentest-Ground** is shared. Other people may scan it at the same moment, and every app is rebuilt every 30 minutes. If a scan suddenly loses the site or your login, wait a minute and start again.
- **Firing Range** has very many small pages. Start with one folder, such as `/reflected/`, before you crawl all of it.

## Be a good guest

- Keep the default rate limits. These sites are free and shared.
- Do not run denial of service tests, and do not try to reach the servers behind the site.
- Leave nothing behind that would harm the next visitor.

## Sites that look similar but have limits

- `scanme.nmap.org` is for port scans with Nmap, a few times a day. Do not use it for web scans.
- Many practice apps, such as OWASP Juice Shop and DVWA, are meant to run on your own computer. Their public demo sites do not say that you may scan them, so run your own copy instead.

## What they cannot show

All of these are single web apps, so they fit the **URL workflow**. The **Wildcard** and **Company** workflows need a real organization with many hosts. For those, pick a bug bounty program that lists a wildcard in its scope and allows automated scanning. See [Test only what you may](./test-only-what-you-may.md).

## Related pages

- [Your first target](./your-first-target.md)
- [Test only what you may](./test-only-what-you-may.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)
