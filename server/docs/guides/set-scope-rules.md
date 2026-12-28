---
title: Set scope rules
type: how-to
summary: Keep every tool away from what is out of scope.
---

## Before you start

- Have a scope target: a **Company**, a **Wildcard** or a **URL**.
- Have your program's in-scope hosts, out-of-scope hosts and forbidden paths (such as logout, account deletion or billing) in front of you.
- You need edit permission on the target (`owner`, `editor`, or `admin`).

## What a URL target covers

A URL target starts with one host. Other hosts come in when you open a page there or allow them. Say your target is `https://www.northwind.example`:

| Host | May tools request it? | Why |
| :--- | :--- | :--- |
| `www.northwind.example` | Yes | It is your target. |
| `northwind.example` | Yes | It is the same name without `www`. |
| `shop.northwind.example` | Yes | You opened a page there while you recorded a manual crawl. |
| `api.northwind.example` | Not yet | Only the scripts of the pages call it. It waits until you allow it. |
| `login.northwind.example` | Only to sign in | You marked it **Sign-in only**. No tool scans it. |
| `status.northwind.example` | No | You excluded it. |
| `pay.example.net` | Not yet | It is another site, so opening a page there does not count. Allow it only if your program names it. |

- **One host at a time.** Allowing `shop.northwind.example` does not open `eu.shop.northwind.example`. Excluding a host also excludes everything below it.
- **Opened** means that you opened a page in a tab while you recorded, and the page answered. Images, scripts, frames, redirects and pages that an AI assistant recorded do not count.
- **The whole domain:** If your program lists `*.northwind.example`, turn on **Include the whole domain** when you add the target, or later under **Scope rules**. Tools may then request every host of the domain, also the ones that are found later. There is no such choice for an IP address or a name on a hosting service such as `github.io`, where the other names belong to other people.
- **Rules go first.** A deny rule takes hosts and paths away. The first allow rule replaces the hosts with a **Yes** in this table, see [Which rule decides](#which-rule-decides).

A **Wildcard** target covers its domain and everything below it, and a **Company** target covers what its lists hold.

### Allow a host that waits

1. Open the URL target, click **Results** on the **Manual crawling** card and choose **Hosts**.
2. Look at **Found, not in scope yet**. It lists the hosts of the domain that no tool requests, where each was found, and an example. Compare them with the scope of your program.
3. Click **Allow** for each host that your program covers. The menu of the row also has **Sign-in only** and **Exclude**.
4. Click **Consolidate** in **Target URL endpoints** again. What was already recorded or found on the host then joins your endpoints.

You can also allow a host in the popup of the browser extension while you record. **Undo my choice** in the menu of the row takes a decision back.

### Pages that load from other hosts

Some tools open pages in a real browser, such as domdig, pphack and the headless mode of Katana. The page then loads what it needs from its other hosts, such as the API, just as it does in your browser. That also happens while those hosts wait, because a page without its API stays empty, and an empty page would look clean. The tools do not test those hosts.

### URL targets from before this change

Earlier, a URL target covered its whole domain. Targets that you already had follow the new rule too:

- Hosts where you opened a page in an earlier recording, and hosts that you allowed, stay in scope. The other hosts of the domain wait.
- Open **Hosts** once for each URL target and allow what your program covers. Or turn on **Include the whole domain** to have it as before.
- Did you add a rule such as `=www.northwind.example` to stay on one host? You no longer need it. Remove it if you want to allow single hosts, because an allow rule replaces them.

## Steps

1. Open **Scope targets**. In the row of the target, open the menu at the end and choose **Scope rules**. For a URL target, the same rules are in the results of the **Manual crawling** card.
2. Type or paste a rule in the box. Below it you see what the rule means, and which known hosts it would add or shut out.
3. Click **Add**. A rule that lets in hosts nobody has seen yet, or that puts the target itself out of scope, is only saved after you confirm it.

To add a single host to a URL target, allow the host instead of writing a rule. See [Allow a host that waits](#allow-a-host-that-waits).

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
| `@=login.northwind.example` | Allows this host for signing in only. No tool scans it. |

A pasted address with a path becomes a rule for that path, never for the whole host. An address without a path, or with only `/`, is a rule for the host. `/admin` covers `/admin` and `/admin/users`, but not `/administrator`. Other ways to write the same path, such as `//admin`, `/x/../admin` or `/%61dmin`, count as that path.

### Which rule decides

- A deny rule always wins.
- A host that you excluded stays out, whatever a rule allows.
- Without an allow rule, the target covers its normal hosts, and deny rules take away from them.
- **The first allow rule replaces the normal hosts.** From then on, only what an allow rule names is in scope. The hosts that you opened or allowed and the whole domain no longer count. So use allow rules when you want to write down the whole scope yourself, and add one for everything you may test, also for the target.
- Rules on a Company also apply to its Wildcards and URLs, and rules on a Wildcard to its URLs. You see them in the list with the target they are set on, and change them there.

### What the rules reach

- **Every tool that sends requests to the target** leaves out what is not in scope, and the run says how many addresses that were. Crawlers also leave denied links alone.
- **Redirects:** A tool follows a redirect only on the same host. Some tools cannot be stopped from following. They do not test an address that redirects to another host, and say so.
- **Logout:** Crawlers leave out pages that sign you out, also without a rule. The check of your endpoint list leaves out addresses that delete something too.
- **The repeater** warns you before it sends a request that is out of scope. You can still send it, because you typed it.
- **Lookups in public sources**, such as Subfinder, still list names that are out of scope. No tool visits them.
- **The browser extension** records the whole domain of a URL target, so you do not have to record again when you allow a host later. No tool requests a host because it was recorded. Excluded hosts and what a deny rule names are not recorded. With an allow rule, only what the rules allow is recorded.
- **The session keeper** opens your application the way your browser does. Its page may load from the domain of the target and from the hosts for signing in. A login that you saved on the domain of the target needs no mark for that. A login on another domain does: mark its host **Sign-in only**.

## Check that it worked

- Type an address that must be left alone with a `!` in front, for example `!https://app.northwind.example/logout`. The text below the box says which rule would be made of it.
- Start a tool again. The run says how many addresses were left out of scope.

## If something goes wrong

- **A host is in the list, but no tool scans it:** It waits for you. See [Allow a host that waits](#allow-a-host-that-waits).
- **You allowed a host and it is still not in scope:** The reason stands next to it. An allow rule or a deny rule decides, on this target or on the one above it.
- **A tool says that nothing is in scope:** An allow rule replaces the normal hosts. Add an allow rule for the target itself, or remove the allow rule.
- **A rule has no remove button:** It is set on the Wildcard or Company above this target. Open **Scope rules** there.
- **The extension records nothing:** Check that the address in Chrome belongs to the domain of the target. If the target has an allow rule, it has to match that host too, and no deny rule may.
- **An address range is refused:** A rule cannot hold a range such as `192.0.2.0/24`. Add the single addresses, for example `!=192.0.2.7`.

## Related pages

- [Test only what you may](../start/test-only-what-you-may.md)
- [Record a manual crawl](./record-a-manual-crawl.md)
- [Keep a session alive](./keep-a-session-alive.md)
- [Import a scope from HackerOne or a CSV file](./import-a-scope-from-hackerone-or-a-csv-file.md)
