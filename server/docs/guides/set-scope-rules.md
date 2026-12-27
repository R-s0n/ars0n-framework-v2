---
title: Set scope rules
type: how-to
summary: Keep every tool away from what is out of scope.
---

## Before you start

- Have a scope target: a **Company**, a **Wildcard** or a **URL**.
- Have your program's in-scope hosts, out-of-scope hosts and forbidden paths (such as logout, account deletion or billing) in front of you.
- You need edit permission on the target (`owner`, `editor`, or `admin`).

## Steps

1. Open **Scope targets**. In the row of the target, open the menu at the end and choose **Scope rules**. For a URL target, the same rules are in the results of the **Manual crawling** card.
2. Type or paste a rule in the box. Below it you see what the rule means, and which known hosts it would add or shut out.
3. Click **Add**. A rule that lets in hosts nobody has seen yet, or that puts the target itself out of scope, is only saved after you confirm it.

### How to write a rule

A rule is a host, with a path if you want one. A `!` in front denies.

| Rule | What it does |
| :--- | :--- |
| `!cdn.northwind.example` | Denies this host and everything below it. |
| `!=cdn.northwind.example` | Denies this host only. |
| `!app.northwind.example/admin` | Denies `/admin` and everything below it on this host. |
| `!/logout` | Denies `/logout` on every host of the target. |
| `northwind.example` | Allows this host and everything below it. |
| `*.northwind.example` | Allows everything below this host, but not the host itself. |
| `=api.northwind.example` | Allows this host only. |
| `https://app.northwind.example/shop` | Allows `/shop` and everything below it. |

A pasted address with a path becomes a rule for that path, never for the whole host. An address without a path, or with only `/`, is a rule for the host. `/admin` covers `/admin` and `/admin/users`, but not `/administrator`. Other ways to write the same path, such as `//admin`, `/x/../admin` or `/%61dmin`, count as that path.

### Which rule decides

- A deny rule always wins.
- Without an allow rule, the target itself is the boundary, and deny rules take away from it.
- **The boundary of a URL is its whole domain**, plus the hosts you recorded in a manual crawl. For `https://app.northwind.example` that is every host of `northwind.example`: when a page links to `api.northwind.example`, tools may send requests there too. If your program allows only the one host, add the rule `=app.northwind.example` before you start.
- The first allow rule replaces that boundary. From then on, only what an allow rule names is in scope. So add an allow rule for everything you may test, not only for the new host.
- Rules on a Company also apply to its Wildcards and URLs, and rules on a Wildcard to its URLs. You see them in the list with the target they are set on, and change them there.

### What the rules reach

- **Every tool that sends requests to the target** leaves out what is out of scope, and the run says how many addresses that were. Crawlers also leave denied links alone.
- **Redirects:** A tool follows a redirect only on the same host. Some tools cannot be stopped from following. They do not test an address that redirects to another host, and say so.
- **Logout:** Crawlers leave out pages that sign you out, also without a rule. The check of your endpoint list leaves out addresses that delete something too.
- **The repeater** warns you before it sends a request that is out of scope. You can still send it, because you typed it.
- **Lookups in public sources**, such as Subfinder, still list names that are out of scope. No tool visits them.
- **The browser extension and the session keeper** follow the same rules. The session keeper also opens the hosts that a sign-in needs.

## Check that it worked

- Type an address that must be left alone with a `!` in front, for example `!https://app.northwind.example/logout`. The text below the box says which rule would be made of it.
- Start a tool again. The run says how many addresses were left out of scope.

## If something goes wrong

- **A tool says that nothing is in scope:** An allow rule replaces the normal boundary. Add an allow rule for the target itself, or remove the allow rule.
- **A rule has no remove button:** It is set on the Wildcard or Company above this target. Open **Scope rules** there.
- **The extension captures nothing:** Check that an allow rule matches the exact host in the address bar of Chrome, and that no deny rule does.
- **An address range is refused:** A rule cannot hold a range such as `192.0.2.0/24`. Add the single addresses, for example `!=192.0.2.7`.

## Related pages

- [Test only what you may](../start/test-only-what-you-may.md)
- [Record a manual crawl](./record-a-manual-crawl.md)
- [Keep a session alive](./keep-a-session-alive.md)
- [Import a scope from HackerOne or a CSV file](./import-a-scope-from-hackerone-or-a-csv-file.md)
