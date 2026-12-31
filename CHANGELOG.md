# Changelog

All notable changes to **Ars0n Framework v2** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0-beta.1] - Unreleased

The first public beta of version 2. This is what the framework will look like when it leaves beta. Please [report what breaks](https://github.com/R-s0n/ars0n-framework-v2/issues).

**Coming from beta-0.1?** Its own update script cannot install v2. Follow [Upgrade from the beta](server/docs/run/upgrade-from-the-beta.md), which keeps your data.

### Highlights
- **Key metrics on every lesson.** A row of numbers under the target switcher shows what you have so far, what is new since your last scan and which tools are running. Click a number to open the lesson it comes from.
- **Whose domain is it?** Investigate says which root domains belong to the company, and why. Old certificates, shared addresses and similar names no longer count as proof, and the scan waits for registrars that answer only a few questions a minute.
- **Back to recon and workflow categories.** Every built-in and custom workflow lesson now carries a category (**Recon**, **Enumeration**, or **Testing**), editable on manual and custom steps in both the Board and List editors (preserving version 3 workflow files and old workflows without migration). `GET /scopetarget/{id}/progress` computes per-category percentages (rolling nested workflows into every category inside their children), and `GET /scopetarget/{id}/recommendations` ranks up to three next-round recon suggestions (`merge`, `behind`, `skipped`, `age`, `sibling`, `add_parent`) when a target reaches `100%`, enforcing parent target visibility and custom workflow membership. The sidebar and Overview display category icons, per-category progress bars, grouped category lesson boxes below `100%`, the `100%` **Back to recon** loop card with actionable recommendations (never auto-starting scans), and a **Back to recon** completion banner on the last lesson.
- **Fresh scans and asset history.** Consolidated lists for network ranges, root domains, subdomains, and live web servers now reflect only what the newest finished runs found (fixing stale fallbacks when a run finds nothing, historical network range accumulation, old company port scans, lingering wildcard servers, and mixed attack-surface scans). Migration `0032_asset_history.sql` tracks snapshots and item stays across scans with a 24-hour comparison window so **New**, **Back**, and **Gone** marks stay visible during a session while retired assets stay searchable in history. Includes the unified `AssetListModal` (with 6-scan strip, timeline expansion, workflow links, and CSV/JSON export), scan-finished fresh-finds pop-ups, unread Activity counts, stale-lesson **Run again** controls, Overview new-targets cards and **What changed over time** chart, and a collapsed **Not there any more** group for gone nested targets.
- **The workflow board.** Custom workflows now include a lazy-loaded drag-and-drop board (`@xyflow/react` 13.1.0) beside the list editor (automatically falling back to List below 900px). Steps store optional `x`/`y` positions and extra incoming lines (`after`), standalone built-in scan tools can move between steps of the same workflow type while keeping their original step key and progress, **Tidy up** arranges steps by longest path without overlaps or lines behind cards, 60-step Undo/Redo and full keyboard controls work throughout, and version 3 workflow files bundle nested workflows and custom tools with a pre-import review dialog (version 1 and 2 files continue to import).
- **Bring your own steps and tools.** Admins can add any public Docker Hub, GitHub Container Registry, or Quay image through **Library > Add your own tool**, pin it to an immutable `sha256` digest, define settings with `{placeholders}`, test it on up to 3 in-scope targets before saving, share it as a YAML file, and place custom steps or tools inside custom workflows. Every run executes in an isolated container (`--user=1000:1000`, `--cap-drop=ALL`, dedicated `br-ars0n-tools` network) and feeds compatible results into shared target lists under `own:<slug>`. Controlled by `ARS0N_CUSTOM_TOOLS=1` on both `api` and `docker-broker`.
- **Workflows as lessons.** Every Company, Wildcard, URL, and custom workflow tracks progress on the server across the sidebar, Overview, lesson pages, target chip, and nested target lists. Lessons show numbered steps, red completion checks and progress rings (with neutral labels on worked statuses so done and failed stay visually distinct), **Mark as done** for manual tasks, **Skip** / **Leave out** controls, a **Lesson complete** summary panel, and collapsible **Understand it** questions backed directly by the in-app docs.
- **Any workflow inside any workflow.** Custom workflows can now include plain-text steps by hand and nest other custom workflows of the same base up to 5 levels deep (counting built-in Company -> Wildcard -> URL handoffs), with stacked workflow boxes in the sidebar, multi-segment URLs, server-side cycle and ancestor depth checks, delete protection while in use, and version 2 JSON export/import bundling nested workflows.
- **A new workspace.** The Company, Wildcard and URL workflows are trees of steps with one clear next step. A Company hands its root domains to Wildcard targets, and a Wildcard hands its live servers to URL targets. You can build your own workflows and share them as a file.
- **Activity and AI mode.** The Activity panel shows what is running and everything that ran before. AI mode is a full page view of an assistant at work: every step it takes, the scans it starts and the results coming in.
- **AI assistants.** 164 tools over MCP for Claude Code, Codex and others (including `manage_custom_tools` to list and run configured custom tools), with sign-in in the browser. Add `?tools=company`, `wildcard`, `url` or `core` to the address to load only the tools you need.
- **Help inside the app.** More than 200 pages of documentation, a Help panel that follows the step you are on, and a fix for each common error message.
- **Practice targets.** A list of public sites that invite testing, ready to add with one click.
- **Accounts and teams.** Passwords, passkeys, two-factor codes, invites, private targets, and a role per person on each target. `reset-password` on the server gets you back in when you are locked out.
- **Easier to install and update.** Signed ready-made images for Intel and ARM, ports you can change in `.env`, a doctor script, and update scripts that keep your data and never go back to an older version.

### Install and update
- `update.sh` and `update.ps1` find the newest v2 version, betas included, never go back to an older one, keep the Compose files you installed with, and move a database from another PostgreSQL version to PostgreSQL 18.
- `ARS0N_HTTP_PORT` and `ARS0N_MCP_PORT` in `.env` change the ports of the web app and the MCP server.
- Ready-made images use the tag `latest`, which is always the newest version, betas included. `ARS0N_IMAGE_TAG` in `.env` keeps you on one version.
- **Lost password:** `docker compose exec api ./main reset-password <email>`.

### Security
- Only a small broker can talk to Docker, and only with an allowlist of containers and options. It gives up root when it starts, and every install makes its own random token for it.
- Containers run without extra privileges in separate networks. A scan can never be pointed at the framework's own services or at a cloud provider's metadata address.
- API keys, webhook keys, two-factor secrets and session keeper passwords are encrypted with a key that is kept outside the database. Recorded logins and session tokens are not, because a replay needs the real values. [How secrets are stored](server/docs/security/how-secrets-are-stored.md) says what that means for you.
- Exports leave secrets out unless you ask for them, also inside recorded requests and CSV files. Stored commands no longer show logins or tokens.
- Every request is checked against the target it is about, also when the target is only named in the request body. Access tokens cannot be used to change accounts.
- What an assistant reads from a target is marked as untrusted, a member's assistant never gets saved secrets, and deleting needs the full token.
- The browser extension pairs with one click, has its own limited token and asks for fewer permissions.
- 15 scanner images use newer packages, because the old ones had known flaws.
- CSV files cannot run formulas, and an imported file cannot start traffic, overwrite saved secrets or write outside its own tables.

### Fixed
**Results you can trust**
- An attack tool now says "clean" only when it ran, finished and tested the right page. Before, a tool that crashed, was blocked, was logged out or got a page that does not exist was stored as clean.
- pphack, Upload_Bypass, LFIHunt, SSRFmap and CacheBoom did not work inside their containers. They do now, and each image is tested against a small vulnerable page when it is built.
- jwt_tool runs every attack you tick and no longer reports your own token as a finding.
- Commix tests parameters called `host` and `referer`, xssFuzz and TInjA really open the page in a browser, and the secret and Git tools work on sites with a self-signed certificate.
- A tool that cannot read your wordlist or payload file says so and names the file. Before, it sent nothing and the result was "clean".
- Attack tools send the address that was really seen (`/users/123`, not `/users/{id}`), the recorded body and the stored login.
- **Investigate no longer writes to your target.** At its default settings it used to send recorded POST, PUT, PATCH and DELETE requests many times, which could change or delete real data. It now leaves them out and lists them as not tested. Two switches in its settings turn them on.
- Investigate finds plain XSS, SQL injection and readable system files at its default depth. A page that sends you to the sign-in page, a rate limit or a target that stops answering is never called clean, and a run that stops early says why.
- A page that asks you to sign in is no longer taken for a firewall, and the WAF probe uses the session you saved. When the probe was blocked, you can now continue anyway.
- Command injection that shows nothing in the response is no longer called clean when only a callback server could have shown it.
- "Reproduce" lets you copy a command that sends the request that found the bug, with its method, headers, body and payload.

**Scans**
- Nuclei, metadata, screenshot and wordlist scans that could never start, or never ended, do both.
- A failed scan always says why, also when its tool crashed or ran out of memory.
- **Nuclei runs everything you choose.** Categories, uploaded templates and picked templates run one after the other. Before, they narrowed each other, and a scan could end without running any. The window shows how many templates a scan runs, and the scan names the ones that did not. Saved settings with both categories and picked templates now run both, so those scans take longer.
- Screenshots are complete on private networks, a page that did not load is tried once more, and pictures taken before a failure are kept.
- httpx and Nuclei ask the DNS server of your computer first, so they find internal hosts.
- **The IP and port scan finds hosts in large ranges.** Before, it checked only the first 254 addresses of each range, and it opened connections faster than Docker Desktop can pass on, so live hosts looked dead. It now checks every address of a range up to a /16, keeps to a speed the connection can take, notices when the connection drops, and repeats what it missed. Ports 443 and 80 come first, and the results list the open ports of each address. A scan of a large range takes hours instead of seconds.
- **Amass Intel and Metabigor find the ranges a company uses today.** Both work from lists that can be out of date. The framework now also asks RIPEstat which ranges the networks they found announce, and adds the missing ones with RIPEstat as their source. It sends only the network number. Run both tools again to get them for a company you scanned before.
- **Metadata of a Company's web servers includes screenshots and certificates.** The card promised both and the scan did neither. It also searches for hidden paths last now, because a slow server stopped answering the other steps after it, and a step that fails no longer throws away the rest. Run **Capture** again to get them for servers you scanned before.
- The port scan window counts an address once when it is in two ranges, and a range that two Metabigor scans found no longer says that Amass Intel found it too.
- The owner of a network range has a mark when no word in it starts with your company's name: **Check the owner**. You see it in the Metabigor results and where you remove ranges. A search by name also finds other companies.
- Cloud Enum shows each word list you uploaded and lets you remove it.
- A scan that is cut off by a time limit or by Cancel keeps what it found and says that it is incomplete.
- Scans that were running when the app restarts are closed and their tools are stopped.
- Scan cards survive a lost connection, and a slow answer for one target no longer shows up on another.
- Katana no longer drops the pages that are named in robots.txt and sitemap.xml.
- Auto scan says which steps failed, runs one session per target and shows a cancelled run as cancelled.
- After a database outage nobody is signed out, finished scans still save their results and Auto scan goes on.
- Starting a scan that is already running says so instead of running it twice.
- A server is no longer marked "Mismatched certificate" when its name is one of many on the certificate. Before, only the first 20 names were read.
- **Metadata says how many servers did not answer**, and marks what it still shows of them as older data. Before, such a run looked complete.
- **Metadata keeps all findings of a server** when one of them holds a character the database does not accept, such as in a site icon. If findings cannot be saved, the run says so.
- A Wildcard target opens quickly after a large GoSpider crawl. Its raw output can be hundreds of megabytes and now stays on the server.

**Rules of engagement**
- The header, User-Agent and rate limit you set for a target reach every tool that has an option for them. The [Custom HTTP page](server/docs/reference/custom-http.md) names the few tools that cannot send them.
- Every slider in Settings > Rate limits works. Before, most of them did nothing.

**Scope**
- **A URL target covers its own host.** Before, it covered every host of its domain. Other hosts come in when you open a page there while recording, or allow them. The rest is listed under **Hosts** in the results of **Manual crawling** and waits for you. If your program covers the whole domain, turn on **Include the whole domain**. **Targets you already have follow this too:** hosts you opened or allowed stay in scope, the others wait, so look at **Hosts** once for each URL target. [What a URL target covers](server/docs/guides/set-scope-rules.md#what-a-url-target-covers) explains it with an example.
- An AI assistant cannot allow a host, include a whole domain or add an allow rule in one step. It has to ask you first, and its steps in AI mode show what was changed.
- Look-alike domains (`dropbox.com` for `box.com`) are no longer taken for subdomains.
- **Scope rules can name a path.** `!/logout` or `!example.com/billing` keeps every tool that sends requests to your target away from it, and the run says how many addresses were left out. Before, a rule with a path shut out the whole host.
- The rules of a Company or Wildcard also apply to the targets below it. A rule that would shut out the target itself has to be confirmed.
- What a HackerOne program or a CSV file lists as out of scope becomes rules when you import it, and you see them first. A URL target gets the rules of its whole domain, so a host that is out of scope stays out when you open or allow others later. Rows that are not eligible are listed with the reason.
- Attack tools no longer follow a redirect to another host.
- The same target cannot be added twice by accident. Targets can have a port and use plain http.

**Company workflow**
- Rebuilding the attack surface keeps your saved selections and your Investigate results.
- Name servers and mail servers of a provider are no longer listed as the company's own hosts.
- A failed domain keeps its earlier results and is named in the message.
- SecurityTrails, Shodan, Censys and GitHub searches read more than the first page, say how much they read, and tell a wrong key from a plan or rate limit. A refused search no longer removes the domains you already had.
- Censys uses its new Platform API. **You need a new key for it:** a personal access token and an organization ID, which Censys gives to paid plans only. An old App ID and secret no longer work, because Censys switched that API off.
- The attack surface graph starts with one circle per asset type, so it stays readable with thousands of assets.

**Sessions**
- Two accounts on one target stay apart, and the one you switched on last is used.
- A session is called live only after a check, and a dead one stops a scan instead of testing logged out.
- Recorded logins have a Replay button that shows every step and the session that came out of it.
- Sessions that live only a few minutes are renewed in time, and auto-refresh stops after two failed logins so that the account does not get locked.
- The extension joins a login recording at once, records every redirect and keeps its queue when it has to pair again.

**Repeater, flows and exports**
- The repeater sends exactly the bytes you see. Before, opening a JSON request could change it, for example by rounding long ids. The formatted view is only a view now.
- Running a flow sends your whole edited body, and "Edit as flow" keeps your edits.
- The API populator builds correct requests from OpenAPI 3.0, 3.1 and Swagger 2 files. You pick the endpoints first, and PUT, PATCH and DELETE are not picked for you.
- An export that breaks off no longer looks like a finished one, and the import tells you when a file is incomplete.

**Settings and wording**
- The repeater, the request flows, the flow builder and the Investigate windows have the new look. Escape closes an open menu first, and then the window.
- Every threat you save is shown in the threat model. One with an unknown category was counted but shown nowhere.
- Messages appear in a strip at the bottom and no longer cover buttons. Closing a window with unsaved changes asks first.
- A session refresh that brought no new session is shown as failed, and a run that waits for a code says that it needs your input.
- Options, findings and advice are written in plain words, and tools without options no longer show an empty settings window.
- AI provider keys can be saved. An admin sees which saved keys cannot be read after the encryption key changed, and how to put the old one back.

**Large targets**
- Long scans no longer fill a container with finished processes, and container logs stop at 30 MB each.
- A target with 20,000 attack vectors opens in about a second, and a list of 500 servers loads 0.4 MB instead of 133 MB.
- Consolidating a company with 50,000 names takes about half a minute. Before, it did not finish.

### Removed
- AlienVault OTX as a source of Passive OSINT, because its API now needs an account.
- `DOCKER_SOCK_GID`. The broker finds the group of the Docker socket itself.
- Options that could not work: the screenshot option of httpx (use the Screenshots step), "Use HTTP" of TInjA, and the download and remote shell options of SSTImap.

## [beta-0.1.2] - 2026-08-01
- Prior beta release before the v2.0 hardening, migration, UI, and distribution overhaul.
