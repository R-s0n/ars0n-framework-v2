---
title: How workflows work
type: concept
summary: Lessons, steps, progress, and what unlocks the next one.
---

## What it is

A workflow in Ars0n Framework v2 is a tree of methodology lessons tailored to a target type (**Company**, **Wildcard**, or **URL**). Each lesson groups the steps that answer one hunting question, declares what data it needs from earlier lessons, and tracks your progress from the server so every view shows the same percentage.

## Why it matters

Bug bounty recon and web testing are not flat lists of independent tools. You cannot port-scan network ranges until you have network ranges, you cannot crawl live web servers until you have probed subdomains, and you cannot fuzz hidden parameters until you have validated endpoints. Organizing work as lessons with clear steps, progress rings, and explicit dependencies shows what is done, what comes next, and why each step matters.

## How it works in the app

### Workflow progress and lesson states

- The **server computes every percentage** so the left rail, Overview, lesson header, target chip, and nested workflow tables always agree.
- A tool step is **done** once its tool finishes for that target (`completed` or `partial`). Finding nothing counts too. Failed or cancelled runs do not count.
- A step done **by hand** (such as Google dorking, Reverse Whois, Authentication, Authorization, Threat modeling, or a custom manual step) is finished when you press **Mark as done**.
- A **skipped** step, a turned-off tool, or a step with **nothing to do** (such as a lesson whose upstream providers finished without finding the needed data, or an attack tool with zero matching vectors) does not count against your percentage.
- Every counted lesson weighs the same in the workflow percentage, so discovering hundreds of new servers cannot make your overall percentage crash.
- Percentages show `100%` only when every counted lesson is done, and `0%` only when nothing is done yet.

### Three categories: Recon, Enumeration, and Testing

Every lesson belongs to one of three categories, shown by small icons in the sidebar and grouped with per-category percentages on the Overview:

| Category | Meaning |
|---|---|
| Recon | Find what belongs to the target: networks, domains, subdomains, servers, cloud |
| Enumeration | Take one app and map it: every page, input and login |
| Testing | Attack what you mapped, and check each finding |

| Workflow | Recon | Enumeration | Testing |
|---|---|---|---|
| Company | ASN and network ranges, Live web servers (on-prem), Root domains (no API key), Root domains (API key), Consolidate root domains, Wildcard workflow, Cloud assets (DNS), Cloud assets (brute force and crawl), Full attack surface | URL workflow (and Testing) | Nuclei scanning |
| Wildcard | Active enumeration, Subdomain scraping, Consolidate and probe (rounds 1 to 3), Brute force, JavaScript and link discovery, Decision point | URL workflow (and Testing) | Nuclei scanning |
| URL | none | Starting point, HTTP request flows, Authentication, Authorization, Archive and JavaScript mining, Live target crawling, Target URL endpoints, Hidden vectors (chunking and brute force), Consolidate attack vectors | 403 and access bypass, GraphQL, Secrets and data leaks, Exposed Git directories, XSS, SQLi, CMDi and SSTI, LFI, SSRF, Web cache poisoning, Request smuggling, Miscellaneous, Threat modeling, Threat model results |

When a target reaches `100%`, the Overview switches to **Back to recon** and lists the best places to look again. See [Back to recon](./back-to-recon.md).

### Parent lessons, child lessons, and dotted numbering

![Workflows catalog showing Company, Wildcard, and URL workflows alongside custom and upcoming workflows](../images/workflows-tree.png)

- Top-level lessons are numbered `1`, `2`, `3`, and so on.
- Lessons that depend directly on a parent lesson appear nested underneath it with dotted numbers (`1.1`, `1.2`, `1.1.1`) and tree guide lines in the left rail.
- Long branches can fold in the left rail so large workflows (such as the 24-lesson URL workflow) stay easy to scan.
- Numbers are computed dynamically from the workflow tree. If you reorder or hide steps in a custom workflow, every number updates automatically everywhere in the UI and in the Help panel.

### Prerequisite locks and live unlock notices

- Each lesson checks whether the target already has the data its tools need (for example verified network ranges, consolidated root domains, live web servers, or consolidated attack vectors).
- If a prerequisite is missing, the lesson displays a **locked panel** listing what data is missing and linking to the earlier lessons that produce it.
- Locks are **fail-open** by design: if you want to inspect settings early, click **Show the tools anyway** to open the lesson for the current visit.
- When a running scan supplies missing prerequisite data, newly ready lessons unlock automatically and a banner notifies you that they are ready.

### Key metrics

The row of numbers under the target switcher shows what you have so far, on the Overview and on every lesson. On a wide screen it stays in view while you scroll.

| Workflow | Number | What it counts |
|---|---|---|
| Company | Network ranges | Address ranges the company owns |
| Company | Live web servers | Servers in those ranges that serve a web page, from the newest port scan |
| Company | Root domains | The consolidated list. After **Investigate**, the text next to it says how many are theirs |
| Company | Cloud assets | Cloud names from both cloud lessons, each counted once |
| Company | Targets picked | Wildcard and URL targets you added from this company |
| Company | Findings | What Nuclei reported |
| Wildcard | Subdomains | The consolidated list, without doubles |
| Wildcard | Live web servers | Subdomains that serve a web page, from the newest httpx run |
| Wildcard | URL targets picked | Web servers you added as URL targets, and how many of them are finished |
| Wildcard | Findings | What Nuclei reported |
| URL | Endpoints | The consolidated list from all crawlers and archives |
| URL | Request flows | The detected flows and the ones you built |
| URL | Attack vectors | Inputs that a test can use |
| URL | Threats | Threats in your threat model |
| URL | Findings | What all attack tools reported together |

- **`-` or `0`:** `-` means that nothing has run yet, or that you haven't picked a target yet. The text next to it names the lesson that fills it, such as `from lesson 4.1`. `0` means that the tool ran and found nothing.
- **Running:** While a tool works on a number, the text says so, such as `ShuffleDNS is running` or `3 tools are running`. The number of the last finished run stays until the new run is done.
- **New:** After you scan again, red text says what changed since your last scan, such as `14 new` or `2 back`. Network ranges, root domains, subdomains and live web servers have it. See [New and gone](./new-and-gone.md).
- **Red line:** The line marks the number that the open lesson adds to, and every number with a tool running. Some lessons, such as **Authentication**, add to none.
- **Click a number** to open the lesson it comes from. There's room for one text next to a number, so hover over it to read everything about it.
- **Your own workflows** show the numbers of the lessons they contain, also of lessons in a workflow inside them. If none of the numbers fit, there's no row.

### Overview, Lesson complete, and Understand it

- Every target starts on its **Overview** showing overall progress, a segmented bar, an **Up next** card, and the full list of lessons. **More results** opens the counts that are not in the key metrics row, such as IP addresses or screenshots.
- Inside any lesson, steps appear in one unified list. When the last counted step finishes, a **Lesson complete** banner summarizes what you found and points to the next open lesson.
- On the right side of a lesson, **Understand it** shows collapsible questions pulled directly from the lesson's documentation page. Reading them is optional and never changes your percentage.
- Clicking **Help** in any lesson header (or `?` in the top bar) opens the full Help panel with tool details, known problems, and methodology guides.

## Related pages

- [Back to recon](./back-to-recon.md)
- [New and gone](./new-and-gone.md)
- [A workflow inside a workflow](./a-workflow-inside-a-workflow.md)
- [Build your own workflow](./build-your-own-workflow.md)
- [Which workflow do I need?](../start/which-workflow-do-i-need.md)
- [A tour of the app](../start/a-tour-of-the-app.md)
