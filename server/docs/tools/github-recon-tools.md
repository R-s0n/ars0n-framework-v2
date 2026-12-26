---
title: GitHub Recon Tools
type: tool
summary: Domains mentioned in the organization's public repositories.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md) |
| Touches the target | Queries public or third-party sources (does not probe target directly) |
| Needs | github API key |
| Gives you | domains |
| Container | `ars0n-framework-v2-github-recon-1` |
| Upstream | https://github.com/gwen001/github-search |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Root domains (API key)](../workflows/company/root-domains-api-key.md).
2. On the **GitHub Recon Tools** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Emit endpoints on all domains, not only ones matching the company (`-a`) | Off. For every absolute URL found, the script re-runs the company regex against the URL's netloc and skips anything that does not match, so output is confined to the company's own hostnames. | On or off | Arguably the single most valuable flag for THIS phase. The framework is trying to discover root domains it does not already know, and the default filter can only ever return domains that already CONTAIN the company token, so by construction it cannot discover a differently-named acquisition or brand. -a lifts that filter. Warning: Untargeted. With -a the output is every URL in every file that mentioned the company, so the framework's extractor will harvest CDN hosts, package registries, documentation sites and the repository's own dependencies and store them as COMPANY ROOT DOMAINS, which then flow to consolidation and can be promoted to Wildcard scope targets. It should never be enabled without excludeDomainSuffixes, and probably never without a human reviewing the list. It also does not exist on github-subdomains.py, so it is inert when that script is selected. |
| Concurrent raw file fetches | 30, hardcoded as Pool(30) in the installed script. | 1 to 50 | Each code-search hit is followed by an UNAUTHENTICATED GET to raw.githubusercontent.com to fetch the file body. Thirty at a time against an unauthenticated endpoint is enough to get throttled. Warning: A throttled response is NOT DETECTED. The fetch helper returns the response text whatever the status, so a 429 or an abuse-detection HTML page is handed to the endpoint regexes as if it were source code. That produces junk endpoints rather than an error and the scan still exits 0. |
| Domain suffixes never stored as a company root domain | Empty. There is no exclusion list, only the file-extension filter below. | list | MEASURED NECESSITY. Replaying the runner's exact post-filter over realistic script output showed that a -s source line yields the domain github.com, and a -v diagnostic line yields docs.github.com. Without an exclusion list those are stored as the company's root domains, and the need grows enormously with allDomains on. Warning: An over-broad list silently deletes real findings, and because this runner records 'success' on an empty set, a bad list produces a clean zero. It should be a small, explicit deny list, not a heuristic. |
| Extended match: also find <anything>company<anything>.<tld> (`-e`) | Off. Without -e the search term is "<domain>.<suffix>" and the confirming regex is anchored to the exact domain. | On or off | MEASURED: `-d example.com -e -v` printed `Search: "example"` and a regex that matches example-cdn.net, myexample.io and exampleapp.co - i.e. OTHER ROOT DOMAINS containing the company token, which is precisely what a Root Domain Discovery step is looking for and what the default mode cannot find. It also fixes the searchSeedMode problem incidentally, because with -e the search term is the bare token with no trailing dot. Warning: The extended regex ends with a TLD class capped at FIVE characters, so .online, .digital, .agency, .insurance and every longer gTLD can never match, silently. It is also far noisier on a short or generic company token, and every extra match costs a raw.githubusercontent.com fetch. |
| Treat zero domains as an error | Off, and not implemented. When cmd.Run() returns nil the runner records 'success' regardless of how many domains were extracted. | On or off | MEASURED, AND THIS IS THE SILENT-NOTHING CONTROL FOR THIS TOOL. Running the installed script with a syntactically valid but invalid token produced EXIT CODE 0, ZERO BYTES on stdout AND ZERO BYTES on stderr. The runner sees err == nil, extracts zero domains and stores 'success'. A revoked, expired or wrongly-scoped GitHub PAT is indistinguishable from a company with no GitHub footprint, and an exhausted rate limit takes the identical path. Warning: None from enabling it. The stronger version is better: distinguish 'the script printed nothing' from 'the script printed lines but none were domains', because only the second is a real clean result. Note a MISSING key already fails loudly; it is only an INVALID or rate-limited key that goes quiet. |
| Line suffixes treated as filenames and discarded | A hardcoded list of 40 suffixes in githubReconUtils.go covering images, documents, web files, archives, media, text and code, applied to the whole line and again to each extracted domain. | list | MEASURED FALSE POSITIVES: the list contains .md, .py, .zip and .mov, all of which are real top-level domains. Replaying the filter showed acme.md, tienda.acme.py and files.acme.zip are all discarded as 'files'. Warning: Removing entries lets genuine filenames through, and a filename like config.json extracted from a URL will pass the domain regex and be stored as a root domain. This is a trade, not a fix; the correct fix is to test against the public suffix list rather than an extension list. |
| Pages of GitHub code-search results to process | ONE, and not by design. The script defines three sort orders and a `while True:` pagination loop, and the last statement inside the results branch is a bare exit(). Page 1 of the first sort order is processed and the script quits; both the loop and the three-pass strategy are dead code. | 1 to 10 | The search URL requests per_page=100, so the hard ceiling is 100 code results per scan out of however many GitHub has. Nothing records the ceiling: GitHub's total_count is in the response and is never read. Warning: REQUIRES PATCHING THE VENDORED SCRIPT, which is cloned unpinned at image build time, so any local patch is lost on the next rebuild. Removing the exit() also multiplies the raw.githubusercontent.com fetch volume by the page count against a pool of 30 concurrent UNAUTHENTICATED requests, which is exactly how you get throttled by raw.githubusercontent.com. |
| Timeout on each raw file fetch | 5, hardcoded in the installed script's fetch helper. | 1 to 120 seconds | Large minified bundles are exactly the files worth reading and exactly the ones that take longest to fetch. A timeout here is a per-file coverage loss. Warning: REQUIRES PATCHING THE VENDORED SCRIPT. The loss is silent: the helper prints an error line to STDOUT rather than stderr and returns False, the file is skipped, and that error line then goes through the framework's domain extractor along with everything else. |
| Reduce extracted hostnames to their registrable domain | Off. The extractor stores whatever the URL regex captured, so https://api.acme.com/v1/users is stored as api.acme.com - a subdomain, in a ROOT DOMAIN discovery step. | On or off | Measured by replaying the extractor. Every other tool in this phase either stores root domains or stores full hostnames deliberately; this one stores whatever depth the source code happened to reference, so the consolidated list ends up mixing api.acme.com, cdn.acme.com and acme.com as three separate 'root domains'. Warning: MUST BE PUBLIC-SUFFIX AWARE IF IMPLEMENTED. Do not copy shodan_company's reduction, which was MEASURED turning www.acme.co.uk into 'co.uk'. |
| Also emit relative URLs (`-r`) | Off. Every endpoint that does not start with http is dropped. | On or off | Almost nothing, for this framework. A relative URL contains no host, so it cannot yield a root domain, and the post-processor's job here is extracting domains. It would matter if the endpoints were being stored as endpoints, which they are not. Warning: No coverage risk, but it inflates the stored stdout column substantially and adds lines the domain regex will fail on, which is wasted work rather than wrong output. Also absent from github-subdomains.py, so it is inert when that script is selected. |
| Wall-clock limit on the whole scan | 120, hardcoded as context.WithTimeout around the docker exec. | 30 to 1800 seconds | The only deadline the framework itself imposes, and unlike the other four tools in this phase a timeout here IS loud: cmd.Run() returns a non-nil error and the runner stores status 'error' with the captured stderr. Warning: Killing the local `docker exec` process does NOT kill python inside the container. A timed-out scan leaves the script running, still fetching files and still spending the GitHub rate limit of a token the framework thinks is idle. Raising the value makes that window longer; lowering it makes it more frequent. |
| Which github-search script to run | github-endpoints.py, hardcoded in the exec.CommandContext argv. | github-endpoints.py, github-subdomains.py | The same container ships github-subdomains.py, whose help was read in the running image. It emits HOSTNAMES directly, which is what this step wants, instead of emitting endpoint URLs that the framework then has to regex hostnames back out of. The container also ships github-dorks.py, github-secrets.py, github-employees.py and git-history.py, none of which the framework uses. Warning: github-subdomains.py has NO -a and NO -r, so both of those switches are reported inert when it is selected rather than composed onto a command line that would reject them. Its output shape is different enough that the framework's post-filter needs reviewing rather than reusing, and it inherits the same one-token, exit-0-on-failure design. |
| Timeout on the GitHub code-search request | 5, hardcoded in the installed script's search helper. | 1 to 120 seconds | Five seconds against api.github.com under load is not generous, and the consequence of exceeding it is out of all proportion: the exception is caught, the function returns False, and the caller REMOVES THE TOKEN FROM THE POOL. With one token - which is what the framework passes - the pool empties and the script calls exit(). One slow request ends the entire scan. Warning: REQUIRES PATCHING THE VENDORED SCRIPT, and the failure is silent end to end: exit() with no argument is exit code 0, so cmd.Run() returns nil and the scan is stored as status 'success' with zero domains. |
| What is passed to -d | alphanumericStrip. The runner lowercases the company name, removes spaces, then removes every non-alphanumeric character, so 'Acme Widgets Inc.' becomes 'acmewidgetsinc' and a company scope target that IS a domain, like example.com, becomes 'examplecom'. | alphanumericStrip, companyNameVerbatim, rootDomainFromScope | MEASURED, AND IT IS THE HEADLINE DEFECT. The script feeds -d to tldextract and builds the GitHub code-search query as "<domain>.<suffix>". Reproduced in the container: `-d acmeinc -v` printed `Search: "acmeinc."` - the literal token followed by a stray full stop, because tldextract returns an empty suffix and the script joins with a dot. For comparison, `-d example.com -v` printed `Search: "example.com"`. On every real company scope target this tool asks GitHub for a string with a trailing full stop that appears in almost no source file. Warning: Whichever mode is chosen, an empty or one-character seed makes GitHub code search match effectively everything or nothing, and the script exits 0 either way. companyNameVerbatim needs the name quoted and space-safe; rootDomainFromScope needs a root domain to exist, which at this phase of the Company workflow it may not yet. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **GitHub Recon Tools** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> GitHub Recon Tools queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/github-recon/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/github-recon/status/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/github-recon` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
