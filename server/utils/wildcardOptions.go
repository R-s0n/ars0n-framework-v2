package utils

// The Wildcard workflow's option vocabulary.
//
// One file, one registry, two editors. The Settings screen generates its form from what this serves
// and the MCP tool describes and writes the same keys into the same rows. Adding an option here is
// the whole change; there is no client-side list and no MCP-side list to keep in step.
//
// Every text here is shown to the operator: say what the option does, when to change it and what it
// costs. TestCatalogueTexts guards the wording. Provenance records how an option was established:
//
//   - measured   - run against the installed image. Several tools exit 0 with no output on a bad value,
//                  so a scan that finds nothing proves nothing: subfinder -recursive, gau --fp, cewl -m
//                  above 20, a missing shuffledns wordlist.
//   - runner     - on the command line the runner already sends; other values were not tried.
//   - unverified - accepted, or read from the tool's source, but not run.
//
// Three tools have no command line: assetfinder's single flag is always set, and sublist3r and ctl are
// Go code. ctl's options carry no Flag because the runner reads them directly.
//
// httpx already has a populated, wired config store (httpx_configs) and delegates to it rather than
// growing a second vocabulary that can drift from the first. nuclei does the mirror image: its
// ENGINE flags are here, while templates, tags, severities, exclusions and targets stay with
// nuclei_configs and the existing Configure modal.

func wfNum(v float64) *float64 { return &v }

// ---------------------------------------------------------------------------------------------
// amass  (step 1)
// ---------------------------------------------------------------------------------------------

var amassWildcardGroups = []string{
	"Enumeration Mode", "Brute Forcing", "DNS Resolvers & Rate", "Scope Filters", "Runtime",
}

// amassWildcardOwned are the flags the RUNNER sets, plus the ones that must never be reachable.
// Three separate categories live here on purpose, and the reason string says which:
//
//	owned      - the runner sets it and a stored value would be silently displaced.
//	blacklist  - it works, and what it does is unacceptable (-silent, -demo).
//	broken     - it parses, exits 0, and does nothing (-exclude, -include, and their file forms).
//	blocked    - it would work but cannot, because the runner does `docker run --rm` with no volume
//	             mount, so every path inside the container is unreachable or discarded.
var amassWildcardOwned = map[string]string{
	"-d":       "Set from the scope target.",
	"-nocolor": "Always on, so the framework can read the output.",
	"-silent":  "Hides the results the framework has to read.",
	"-demo":    "Hides parts of the output, which the framework then could not read.",
	"-o":       "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-oA":      "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-dir":     "Writes to a folder in a container that is removed after the scan.",
	"-log":     "Writes to a folder in a container that is removed after the scan.",
	"-v":       "Only changes what is printed, not what is scanned.",

	"-exclude": "Has no effect in this version of Amass.",
	"-include": "Has no effect in this version of Amass.",
	"-ef":      "Needs a file inside the tool's container, which a scan does not provide.",
	"-if":      "Needs a file inside the tool's container, which a scan does not provide.",

	"-passive":         "Passive is what you get when active enumeration is off.",
	"-max-dns-queries": "Replaced by the DNS queries per second setting.",

	"-json": "This version of the tool does not have this flag.",
	"-ip":   "This version of the tool does not have this flag.",
	"-src":  "This version of the tool does not have this flag.",

	"-addr": "Starts from IP addresses. The Wildcard workflow always starts from the root domain.",
	"-asn":  "Starts from an AS number. Use the Company workflow for that.",
	"-cidr": "Starts from IP addresses. The Wildcard workflow always starts from the root domain.",
	"-df":   "The scan covers one scope target, so there is no list of domains to pass.",

	"-w":   "Needs a wordlist file inside the Amass container. Use ShuffleDNS to brute force with your own list.",
	"-aw":  "Needs a wordlist file inside the Amass container, which a scan does not provide.",
	"-wm":  "Generates far more names than a scan can check in reasonable time.",
	"-awm": "Generates far more names than a scan can check in reasonable time.",
	"-blf": "Needs a file inside the tool's container, which a scan does not provide.",
	"-nf":  "Needs a file inside the tool's container, which a scan does not provide.",
	"-rf":  "Use the list of untrusted resolvers instead.",
	"-trf": "Use the list of trusted resolvers instead.",

	"-config":  "Needs a file inside the tool's container, which a scan does not provide.",
	"-scripts": "Needs a file inside the tool's container, which a scan does not provide.",
	"-iface":   "A scan always uses the container's only network interface.",
	"-list":    "Prints information and exits without scanning.",
	"-h":       "Prints information and exits without scanning.",
	"-help":    "Prints information and exits without scanning.",
	"-version": "Prints information and exits without scanning.",
}

var amassWildcardOptions = map[string]WildcardOptionMeta{
	"activeMode": {
		Kind: "bool", Group: "Enumeration Mode", Label: "Active enumeration",
		Flag: "-active", Provenance: "measured",
		Placeholder: "On.",
		Why:         "Tries zone transfers and reads names from TLS certificates on the target's own servers. This often finds names that no public source knows.",
		Danger:      "Connects directly to the target. Turn it off on a program that allows passive work only; expect fewer results.",
	},
	"bruteForce": {
		Kind: "bool", Group: "Enumeration Mode", Label: "DNS brute force",
		Flag: "-brute", Provenance: "measured",
		Placeholder: "On.",
		Why:         "Tries the names from the built-in wordlist. It finds most on targets that public sources know little about.",
		Danger:      "This is the slowest part of the scan. Turning it off makes the scan shorter and finds less.",
	},
	"alterations": {
		Kind: "bool", Group: "Enumeration Mode", Label: "Try altered names",
		Flag: "-alts", Provenance: "measured",
		Placeholder: "On.",
		Why:         "Tries variations of names it already found, such as dev2 after dev1. Useful when the target follows a naming pattern, otherwise mostly extra DNS queries.",
	},
	"maxDepth": {
		Kind: "int", Group: "Brute Forcing", Label: "Deepest level to brute force",
		Flag: "-max-depth", Provenance: "unverified", Min: wfNum(3),
		Placeholder: "No limit.",
		Why:         "The largest number of name parts to brute force, such as 4 for a.b.example.com. Lower it to keep a large scan short.",
		Danger:      "Values below 3 are refused, because they can stop brute forcing altogether.",
	},
	"minForRecursive": {
		Kind: "int", Group: "Brute Forcing", Label: "Names needed before going one level deeper",
		Flag: "-min-for-recursive", Provenance: "measured", Min: wfNum(1), Max: wfNum(10),
		InertWhenKey: "noRecursive",
		Placeholder:  "2. Amass brute forces below a name once it has found two names there.",
		Why:          "Raise it to go deeper in fewer places and finish sooner. Lower it to 1 to go deeper everywhere.",
	},
	"noRecursive": {
		Kind: "bool", Group: "Brute Forcing", Label: "Do not brute force deeper levels",
		Flag: "-norecursive", Provenance: "measured",
		Placeholder: "Off. Deeper levels are brute forced too.",
		Why:         "Keeps very large targets manageable by checking the first level only.",
		Danger:      "Names below the first level are then only found through public sources.",
	},
	"untrustedResolvers": {
		Kind: "list", Group: "DNS Resolvers & Rate", Label: "Untrusted DNS resolvers",
		Flag: "-r", Repeatable: true, Provenance: "measured",
		Placeholder: "20 public resolvers, such as Google, Cloudflare and Quad9.",
		Why:         "These servers do the bulk of the lookups, so they decide how fast brute forcing goes. Replace them if you run your own.",
		Danger:      "If they do not answer, brute forcing finds nothing and only names from public sources remain.",
	},
	"trustedResolvers": {
		Kind: "list", Group: "DNS Resolvers & Rate", Label: "Trusted DNS resolvers",
		Flag: "-tr", Repeatable: true, Provenance: "measured",
		Placeholder: "The built-in list of Amass.",
		Why:         "These servers confirm the names that the untrusted resolvers found.",
		Danger:      "Names that a trusted resolver cannot confirm are dropped, so use servers you know work.",
	},
	"resolverQPS": {
		Kind: "int", Group: "DNS Resolvers & Rate", Label: "DNS queries per second for each untrusted resolver",
		Flag: "-rqps", Provenance: "measured", Min: wfNum(0), Max: wfNum(10000),
		ShadowedBy:  "Settings has a value for all targets. A value here wins for this target.",
		Placeholder: "The Amass rate limit from Settings, 10 by default. 0 means no limit.",
		Why:         "The main speed control. With 20 resolvers, 10 per resolver is about 200 queries per second in total. A value here wins over the one in Settings.",
	},
	"trustedResolverQPS": {
		Kind: "int", Group: "DNS Resolvers & Rate", Label: "DNS queries per second for each trusted resolver",
		Flag: "-trqps", Provenance: "measured", Min: wfNum(0), Max: wfNum(10000),
		Placeholder: "The built-in limit of Amass.",
		Why:         "Trusted resolvers confirm every name at the end of the scan. Raise it to finish a large scan sooner, lower it if they start to refuse queries.",
	},
	"dnsQPS": {
		Kind: "int", Group: "DNS Resolvers & Rate", Label: "DNS queries per second in total",
		Flag: "-dns-qps", Provenance: "measured", Min: wfNum(0), Max: wfNum(50000),
		Placeholder: "No total limit. Only the limit per resolver applies.",
		Why:         "Caps all DNS traffic of the scan together. Set it when your own connection or the program's rules limit how much you may send.",
		Danger:      "With a very low value the scan reaches its time limit before it is done.",
	},
	"blacklistNames": {
		Kind: "list", Group: "Scope Filters", Label: "Names to leave out",
		Flag: "-bl", Repeatable: true, Provenance: "measured",
		Placeholder: "Nothing is left out.",
		Why:         "Amass never looks into these names. Use it for hosts that are out of scope or belong to a noisy CDN.",
		Danger:      "Every subdomain below a name on this list is left out too. The scope target itself is refused.",
	},
	"timeoutMinutes": {
		Kind: "int", Group: "Runtime", Label: "Time limit", Unit: "minutes",
		Flag: "-timeout", Provenance: "measured", Min: wfNum(1), Max: wfNum(1440),
		Placeholder: "60 minutes.",
		Why:         "Amass stops after this time and keeps what it has found. Raise it for large targets.",
		Danger:      "With a short limit the scan can end before it is complete. If Amass does not stop by itself, the framework stops it five minutes later.",
	},
	"activePorts": {
		Kind: "list", Group: "Runtime", Label: "Ports to read certificates from",
		Flag: "-p", Provenance: "measured", RequiresKey: "activeMode",
		Placeholder: "Ports 80 and 443.",
		Why:         "Add ports such as 8443 when the target serves TLS elsewhere. Only used while active enumeration is on.",
	},
}

// ---------------------------------------------------------------------------------------------
// subfinder  (step 6)
// ---------------------------------------------------------------------------------------------

var subfinderWildcardGroups = []string{
	"Sources", "Rate limiting", "Timing", "Active resolution", "Result filtering", "Network",
}

// subfinderSources is the source list from `subfinder -ls` on v2.14.0: 50 names, of which 37 are
// marked key-required and 3 key-optional.
//
// Re-checked against the pinned v2.17.0 (`subfinder -ls`: 54 sources, 37 key-required, 5
// key-optional): all 50 names below still exist. crtname, scanmalware, shodanct and subdomaincenter
// are new in that release and are not offered here. The image is built from a pinned commit, so this
// list moves only when that pin is bumped; re-run `subfinder -ls` then. It is served from the server
// precisely so that correcting it is one commit rather than three.
var subfinderSources = []string{
	"alienvault", "anubis", "bevigil", "bufferover", "builtwith", "c99", "censys", "certspotter",
	"chaos", "chinaz", "commoncrawl", "crtsh", "digitalyama", "digitorus", "dnsdb", "dnsdumpster",
	"dnsrepo", "domainsproject", "driftnet", "fofa", "fullhunt", "github", "hackertarget",
	"hudsonrock", "intelx", "leakix", "merklemap", "netlas", "onyphe", "profundis", "pugrecon",
	"quake", "rapiddns", "reconeer", "redhuntlabs", "robtex", "rsecloud", "securitytrails",
	"shodan", "sitedossier", "submd", "thc", "threatbook", "threatcrowd", "urlscan", "virustotal",
	"waybackarchive", "whoisxmlapi", "windvane", "zoomeyeapi",
}

var subfinderWildcardOwned = map[string]string{
	"-d":      "Set from the scope target.",
	"-silent": "Would hide why a source failed. The framework leaves it off and keeps those messages with the scan.",

	"-o":          "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-oD":         "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-output":     "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-output-dir": "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-oJ":         "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-json":       "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-cs":         "Only works together with JSON output, which the framework does not use.",
	"-oI":         "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",

	"-dL":    "A scan covers one scope target, so there is no list of domains to pass.",
	"-rL":    "Use the list of resolvers instead.",
	"-up":    "Updates the tool in the middle of a scan.",
	"-duc":   "Always on. The tool never checks for updates during a scan.",
	"-stats": "Always on, so the scan log shows how many results each source gave.",

	"-config":          "Needs a file inside the tool's container, which a scan does not provide.",
	"-pc":              "Needs a file inside the tool's container, which a scan does not provide.",
	"-provider-config": "Needs a file inside the tool's container, which a scan does not provide.",

	"-version": "Prints information and exits without scanning.",
	"-ls":      "Prints information and exits without scanning.",
	"-v":       "Only changes what is printed, not what is scanned.",
	"-nc":      "Only changes what is printed, not what is scanned.",
}

var subfinderWildcardOptions = map[string]WildcardOptionMeta{
	"sources": {
		Kind: "list", Group: "Sources", Label: "Sources to use",
		Flag: "-s", Provenance: "measured", Choices: subfinderSources,
		Placeholder: "The default sources: every source that needs no key.",
		Why:         "Limits the scan to the sources you pick, for example for a quick look.",
		Danger:      "One source alone can fail or be empty, so pick several.",
	},
	"excludeSources": {
		Kind: "list", Group: "Sources", Label: "Sources to skip",
		Flag: "-es", Provenance: "measured", Choices: subfinderSources,
		Placeholder: "No source is skipped.",
		Why:         "Use it to drop one source that is slow or blocks you while the rest keep running.",
	},
	"allSources": {
		Kind: "bool", Group: "Sources", Label: "Use all sources",
		Flag: "-all", Provenance: "measured",
		Placeholder: "Off. The default sources are used.",
		Why:         "Adds the slow sources that are normally left out.",
		Danger:      "Raise the total time limit at the same time. Otherwise the slow sources use it up and you can get fewer results than before.",
	},
	"recursiveOnly": {
		Kind: "bool", Group: "Sources", Label: "Only sources that search recursively",
		Flag: "-recursive", Provenance: "measured",
		Placeholder: "Off. All default sources are used.",
		Why:         "Uses the few sources that can also search below a subdomain.",
		Danger:      "Most of these sources need an API key. Without keys the scan often finds nothing.",
	},
	"rateLimit": {
		Kind: "int", Group: "Rate limiting", Label: "Requests per second", Unit: "requests/sec",
		Flag: "-rl", Provenance: "measured", Min: wfNum(0), Max: wfNum(10000),
		ShadowedBy:  "Settings has a value for all targets. A value here wins for this target.",
		Placeholder: "The Subfinder rate limit from Settings, by default no limit.",
		Why:         "Lower it when a source starts to block you. A value here wins over the one in Settings, and 0 means no limit.",
		Danger:      "With a low value the scan can reach its time limit before all sources are done.",
	},
	"providerRateLimits": {
		Kind: "list", Group: "Rate limiting", Label: "Rate limits per source",
		Flag: "-rls", Repeatable: true, Provenance: "measured",
		Placeholder: "Subfinder's own limits for each source.",
		Why:         "Slows down one source that blocks you while the others keep their speed. Write source=count/unit, where the unit is s, m or ms, such as hackertarget=1/s.",
		Danger:      "A value written differently stops the scan with an error.",
	},
	"timeout": {
		Kind: "int", Group: "Timing", Label: "Time limit per source", Unit: "seconds",
		Flag: "-timeout", Provenance: "measured", Min: wfNum(10), Max: wfNum(600),
		Placeholder: "30 seconds.",
		Why:         "Raise it for a large domain, where slow sources need longer to answer. Lower it to finish sooner.",
		Danger:      "A source that has not answered in time is skipped.",
	},
	"maxTime": {
		Kind: "int", Group: "Timing", Label: "Total time limit", Unit: "minutes",
		Flag: "-max-time", Provenance: "measured", Min: wfNum(1), Max: wfNum(120),
		Placeholder: "10 minutes.",
		Why:         "Subfinder stops after this time and keeps what it has. Raise it when you use all sources or a low rate limit.",
		Danger:      "Sources that are still working when the time is up are cut off.",
	},
	"activeOnly": {
		Kind: "bool", Group: "Active resolution", Label: "Keep only subdomains that resolve",
		Flag: "-nW", Provenance: "measured",
		Placeholder: "Off. Every name a source reports is kept.",
		Why:         "Looks up each name in DNS and drops the ones without an answer. Use it when the sources return many old names.",
		Danger:      "The scan takes longer, and names are lost when DNS is slow or blocked. The live web server step already sorts out dead names.",
	},
	"resolvers": {
		Kind: "list", Group: "Active resolution", Label: "DNS resolvers",
		Flag: "-r", Repeatable: true, Provenance: "measured", RequiresKey: "activeOnly",
		Placeholder: "Subfinder's built-in list.",
		Why:         "The servers used to check whether names resolve. Change them if the built-in ones are slow or blocked.",
		Danger:      "If none of them answers, the scan finds nothing. A loopback address such as 127.0.0.1 is refused.",
	},
	"resolverConcurrency": {
		Kind: "int", Group: "Active resolution", Label: "DNS lookups at the same time",
		Flag: "-t", Provenance: "measured", Min: wfNum(1), Max: wfNum(500), RequiresKey: "activeOnly",
		Placeholder: "10.",
		Why:         "Raise it to check a long list of names faster. Only used while keeping only names that resolve.",
	},
	"matchSubdomains": {
		Kind: "list", Group: "Result filtering", Label: "Keep only names that match",
		Flag: "-m", Repeatable: true, Provenance: "measured",
		Placeholder: "Every name is kept.",
		Why:         "Limits the results to one part of the target, such as names below dev.example.com.",
		Danger:      "If nothing matches, the scan ends without results. You can also filter in the results window, which loses nothing.",
	},
	"filterSubdomains": {
		Kind: "list", Group: "Result filtering", Label: "Drop names that match",
		Flag: "-f", Repeatable: true, Provenance: "measured",
		Placeholder: "Nothing is dropped.",
		Why:         "Removes matching names from the results, such as a branch full of CDN hosts.",
		Danger:      "Dropped names are not stored anywhere.",
	},
	"excludeIP": {
		Kind: "bool", Group: "Result filtering", Label: "Leave out IP addresses",
		Flag: "-ei", Provenance: "measured",
		Placeholder: "Off. IP addresses that a source returns are kept.",
		Why:         "Keeps the results to host names only.",
	},
	"proxy": {
		Kind: "string", Group: "Network", Label: "HTTP proxy",
		Flag: "-proxy", Provenance: "measured",
		Placeholder: "No proxy.",
		Why:         "Sends the requests to the sources through this proxy, such as Burp or Caido.",
		Danger:      "The address is used inside the container, so 127.0.0.1 is refused. For a proxy on this computer use its network address, or host.docker.internal with Docker Desktop. If the proxy does not answer, the scan finds nothing.",
	},
}

// ---------------------------------------------------------------------------------------------
// gau  (step 4)
// ---------------------------------------------------------------------------------------------

var gauWildcardGroups = []string{"Providers", "Performance", "Filtering", "Date range"}

// Every claim below came from running gau 2.2.4 in the real sxcurity/gau:latest container against
// ginandjuice.shop and example.com and counting output lines, not from --help, which is thin and
// describes intent rather than behaviour. Four separate silent-nothing modes were reproduced.
var gauWildcardOwned = map[string]string{
	"<domain>":  "Set from the scope target.",
	"--subs":    "Always on. Without it GAU only returns URLs of the exact host.",
	"--verbose": "Always on, so the scan log shows when an archive failed.",
	"--json":    "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--o":       "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-o":        "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--config":  "Needs a file inside the tool's container, which a scan does not provide.",
	"--fp":      "Removes nearly all results in this version of GAU.",
	"--version": "Prints information and exits without scanning.",
}

var gauWildcardOptions = map[string]WildcardOptionMeta{
	"providers": {
		Kind: "list", Group: "Providers", Label: "Archives to search",
		Flag: "--providers", Provenance: "measured",
		Choices:     []string{"wayback", "commoncrawl", "otx", "urlscan"},
		Placeholder: "The Wayback Machine first. If it returns nothing, a second try also asks OTX and urlscan.io.",
		Why:         "Each archive knows different URLs, so choosing more of them finds more hosts.",
		Danger:      "Common Crawl often fails to answer, so do not use it alone.",
	},
	"threads": {
		Kind: "int", Group: "Performance", Label: "Parallel workers",
		Flag: "--threads", Provenance: "measured", Min: wfNum(1), Max: wfNum(100),
		Placeholder: "10, and 5 on the second try.",
		Why:         "How many requests run at the same time. It only matters for large domains.",
		Danger:      "With a high value an archive may start to refuse requests, and you get fewer URLs.",
	},
	"timeoutSeconds": {
		Kind: "int", Group: "Performance", Label: "Request time limit", Unit: "seconds",
		Flag: "--timeout", Provenance: "measured", Min: wfNum(5), Max: wfNum(600),
		Placeholder: "60 seconds, and 30 on the second try.",
		Why:         "How long to wait for an archive. Large domains need longer.",
		Danger:      "Results that do not arrive in time are lost.",
	},
	"retries": {
		Kind: "int", Group: "Performance", Label: "Retries",
		Flag: "--retries", Provenance: "measured", Min: wfNum(0), Max: wfNum(10),
		Placeholder: "2, and 3 on the second try.",
		Why:         "How often a failed request to an archive is repeated. Archives refuse requests often, so a few retries help.",
	},
	"proxy": {
		Kind: "string", Group: "Performance", Label: "HTTP proxy",
		Flag: "--proxy", Provenance: "measured",
		Placeholder: "No proxy.",
		Why:         "Sends the requests to the archives through this proxy, such as Burp or Caido.",
		Danger:      "The address is used inside the container, where 127.0.0.1 is the container itself. For a proxy on this computer use its network address, or host.docker.internal with Docker Desktop. If the proxy does not answer, the scan finds nothing.",
	},
	"blacklistExtensions": {
		Kind: "list", Group: "Filtering", Label: "File types to skip",
		Flag: "--blacklist", Provenance: "measured",
		Placeholder: "Every archived URL is returned, including images and stylesheets.",
		Why:         "Leaves out URLs that end in these extensions, such as png or css. They rarely lead to new hosts.",
	},
	"filterStatusCodes": {
		Kind: "list", Group: "Filtering", Label: "Status codes to drop",
		Flag: "--fc", Provenance: "measured",
		Placeholder: "Nothing is dropped.",
		Why:         "Leaves out URLs that the archive stored with these codes, such as 404.",
	},
	"filterMimeTypes": {
		Kind: "list", Group: "Filtering", Label: "Content types to drop",
		Flag: "--ft", Provenance: "measured",
		Placeholder: "Nothing is dropped.",
		Why:         "Leaves out URLs that the archive stored with these types, such as image/png. It also catches images without a file extension.",
	},
	"matchStatusCode": {
		Kind: "string", Group: "Filtering", Label: "Keep only this status code",
		Flag: "--mc", Provenance: "measured",
		Placeholder: "Every status code is kept.",
		Why:         "With 200 you only get URLs that returned a page when they were archived.",
		Danger:      "Takes a single value. With more than one the filter is not applied.",
	},
	"matchMimeType": {
		Kind: "string", Group: "Filtering", Label: "Keep only this content type",
		Flag: "--mt", Provenance: "measured",
		Placeholder: "Every type is kept.",
		Why:         "Limits the results to one type, such as text/html.",
		Danger:      "Takes a single value. With more than one the filter is not applied.",
	},
	"fromDate": {
		Kind: "string", Group: "Date range", Label: "From month (YYYYMM)",
		Flag: "--from", Provenance: "measured",
		Placeholder: "No start date.",
		Why:         "Only returns URLs archived in or after this month, such as 202401. Recent URLs more often belong to hosts that still exist.",
		Danger:      "Write the year and month without a dash. Anything else is ignored.",
	},
	"toDate": {
		Kind: "string", Group: "Date range", Label: "To month (YYYYMM)",
		Flag: "--to", Provenance: "measured",
		Placeholder: "No end date.",
		Why:         "Only returns URLs archived in or before this month. Together with the start month it gives you one period.",
		Danger:      "If the target was first archived later than this, the scan finds nothing.",
	},
}

// ---------------------------------------------------------------------------------------------
// ctl  (step 5)
// ---------------------------------------------------------------------------------------------

var ctlWildcardGroups = []string{"Sources", "Reliability", "Results"}

// ctl is Go code, so its options carry no Flag: ctlRunConfigFrom reads them.
var ctlWildcardOwned = map[string]string{
	"crt.sh query shape":      "The request always asks for every certificate below the scope target.",
	"certspotter query shape": "The request always asks for every certificate below the scope target.",
	"wildcard stripping":      "A certificate name such as *.dev.example.com is stored as dev.example.com.",
	"in-scope suffix filter":  "Names outside the scope target are always removed. Certificates often list the names of other companies.",
	"sort order":              "Results are always sorted, so two scans are easy to compare.",
	"ctl_rate_limit":          "A scan sends only a few requests, so there is no rate to limit.",
}

var ctlWildcardOptions = map[string]WildcardOptionMeta{
	"sourceMode": {
		Kind: "enum", Group: "Sources", Label: "Sources to use",
		Provenance:  "unverified",
		Choices:     []string{"crtsh_then_certspotter", "crtsh_only", "certspotter_only", "union_both"},
		Placeholder: "crt.sh first, and Cert Spotter only when crt.sh fails.",
		Why:         "union_both asks both and combines the names, which finds the most. crtsh_only and certspotter_only use a single source.",
		Danger:      "Without an API key, certspotter_only returns only a few names.",
	},
	"certspotterApiKey": {
		Kind: "string", Group: "Sources", Label: "Cert Spotter API key",
		Provenance:  "measured",
		Placeholder: "No key. Cert Spotter then only returns a small part of what it knows.",
		Why:         "Add a key from SSLMate to get full results from Cert Spotter. This matters most when crt.sh is down.",
		Danger:      "The key is stored with this target's settings and is visible to anyone who can open them.",
	},
	"retries": {
		Kind: "int", Group: "Reliability", Label: "Retries for each source",
		Provenance: "unverified", Min: wfNum(0), Max: wfNum(10),
		Placeholder: "0. Each source is asked once.",
		Why:         "Repeats a request that failed. crt.sh fails often and usually answers again within seconds, so 2 or 3 is a good choice.",
		Danger:      "Set a pause between retries too, so you do not flood a busy server.",
	},
	"retryBackoffSeconds": {
		Kind: "int", Group: "Reliability", Label: "Pause between retries", Unit: "seconds",
		Provenance: "unverified", Min: wfNum(0), Max: wfNum(60),
		Placeholder: "No pause.",
		Why:         "How long to wait before asking again. 2 to 5 seconds works well.",
	},
	"crtShTimeoutSeconds": {
		Kind: "int", Group: "Reliability", Label: "crt.sh time limit", Unit: "seconds",
		Provenance: "unverified", Min: wfNum(5), Max: wfNum(300),
		Placeholder: "45 seconds.",
		Why:         "How long to wait for an answer from crt.sh. Raise it for a large domain, which can take minutes.",
		Danger:      "When crt.sh does not answer in time, the scan falls back to Cert Spotter, which returns far fewer names without a key.",
	},
	"certspotterTimeoutSeconds": {
		Kind: "int", Group: "Reliability", Label: "Cert Spotter time limit", Unit: "seconds",
		Provenance: "unverified", Min: wfNum(5), Max: wfNum(300),
		Placeholder: "30 seconds.",
		Why:         "How long to wait for an answer from Cert Spotter. The default is enough in most cases.",
	},
	"failOnZeroResults": {
		Kind: "bool", Group: "Results", Label: "Report a scan without results as failed",
		Provenance:  "unverified",
		Placeholder: "Off. A scan that finds nothing is stored as finished.",
		Why:         "Turn it on to notice when a certificate source returned an empty answer.",
	},
	"minResultsWarnThreshold": {
		Kind: "int", Group: "Results", Label: "Warn below this many names",
		Provenance: "unverified", Min: wfNum(0), Max: wfNum(1000),
		Placeholder: "No warning.",
		Why:         "Adds a warning to the scan log when fewer names come back. A low number often means that crt.sh was down.",
	},
	"maxResults": {
		Kind: "int", Group: "Results", Label: "Most names to store",
		Provenance: "unverified", Min: wfNum(100), Max: wfNum(1000000),
		Placeholder: "No limit.",
		Why:         "Caps the results of a very large domain.",
		Danger:      "Names over the limit are not stored, and the scan log says so. Leave this empty unless a result is too large to work with.",
	},
	"includeApexDomain": {
		Kind: "bool", Group: "Results", Label: "Keep the root domain in the results",
		Provenance:  "unverified",
		Placeholder: "On.",
		Why:         "Turn it off to store subdomains only.",
	},
	"crtShUserAgent": {
		Kind: "string", Group: "Reliability", Label: "User agent sent to crt.sh",
		Provenance:  "unverified",
		Placeholder: "The user agent of a Chrome browser.",
		Why:         "Change it only if crt.sh starts to refuse requests.",
	},
	"crtShExcludeExpired": {
		Kind: "bool", Group: "Sources", Label: "Leave out expired certificates",
		Provenance:  "unverified",
		Placeholder: "Off. Names from expired certificates are included.",
		Why:         "Asks crt.sh for valid certificates only, so you get fewer old names. Names that only appear on an expired certificate are lost.",
	},
	"crtShDeduplicate": {
		Kind: "bool", Group: "Sources", Label: "Ask crt.sh for unique certificates only",
		Provenance:  "unverified",
		Placeholder: "Off. The framework removes duplicate names itself.",
		Why:         "Makes the answer smaller, which can help when crt.sh times out on a large domain. The list of names stays the same.",
	},
}

// ---------------------------------------------------------------------------------------------
// shuffledns  (step 9)
// ---------------------------------------------------------------------------------------------

var shuffleDNSWildcardGroups = []string{"Wordlist and resolvers", "Resolution", "Wildcard filtering", "Advanced"}

var shuffleDNSWildcardOwned = map[string]string{
	"-d":         "Set from the scope target.",
	"-mode":      "Switches to a different kind of input. This step always brute forces the scope target.",
	"-massdns":   "The path of the DNS program inside the container. It never changes.",
	"-silent":    "Always on, so the framework can read the output.",
	"-o":         "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-j":         "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-wo":        "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-l":         "Switches to a different kind of input. This step always brute forces the scope target.",
	"-ri":        "Switches to a different kind of input. This step always brute forces the scope target.",
	"-ad":        "Switches to a different kind of input. This step always brute forces the scope target.",
	"-directory": "The framework manages the temporary files.",
	"-up":        "Updates the tool in the middle of a scan.",
	"-duc":       "Always on. The tool never checks for updates during a scan.",
	// The former operator option for -duc. A stored value is dropped with this note, because a stored
	// false would otherwise strip the runner's -duc again.
	"disableUpdateCheck": "Always on. The tool never checks for updates during a scan.",
	"-version":           "Prints information and exits without scanning.",
	"-nc":                "Only changes what is printed, not what is scanned.",
	"-v":                 "Only changes what is printed, not what is scanned.",
}

var shuffleDNSWildcardOptions = map[string]WildcardOptionMeta{
	"wordlist": {
		Kind: "path", Group: "Wordlist and resolvers", Label: "Wordlist",
		Flag: "-w", Provenance: "measured",
		Choices:     []string{"/app/wordlists/all.txt"},
		Placeholder: "The included list of about 420,000 names.",
		Why:         "The names to try. This decides how much the scan finds and how long it takes. The run that uses the CeWL wordlist ignores this setting.",
	},
	"resolvers": {
		Kind: "path", Group: "Wordlist and resolvers", Label: "Resolver list",
		Flag: "-r", Provenance: "measured",
		Choices:     []string{"/app/wordlists/resolvers.txt"},
		Placeholder: "The included list of 117 public resolvers.",
		Why:         "The file with the DNS servers to use.",
		Danger:      "If none of the servers in the list answers, the scan finds nothing.",
	},
	"trustedResolvers": {
		Kind: "path", Group: "Wordlist and resolvers", Label: "Trusted resolver list",
		Flag: "-tr", Provenance: "measured",
		Placeholder: "The resolver list above is used for this too.",
		Why:         "The path of a file with servers you trust. They confirm every name that was found. Put the file in docker/shuffledns/wordlists and enter /app/wordlists/ plus its name.",
		Danger:      "If the file is missing or empty, the scan finds nothing.",
	},
	"concurrency": {
		Kind: "int", Group: "Resolution", Label: "DNS lookups at the same time",
		Flag: "-t", Provenance: "measured", Min: wfNum(1), Max: wfNum(50000),
		ShadowedBy:  "Settings has a value for all targets. A value here wins for this target.",
		Placeholder: "The ShuffleDNS limit from Settings, 10000 by default. The run that uses the CeWL wordlist always starts from 10000.",
		Why:         "Lower it when your connection or the resolvers cannot keep up. A value here wins over the one in Settings.",
		Danger:      "This is the number of open lookups, not queries per second. A very small number such as 10 makes the scan take many hours.",
	},
	"retries": {
		Kind: "int", Group: "Resolution", Label: "Retries",
		Flag: "-retries", Provenance: "measured", Min: wfNum(0), Max: wfNum(10),
		Placeholder: "5.",
		Why:         "How often a lookup without an answer is repeated. Lower it if you use a fast, reliable resolver.",
	},
	"strictWildcard": {
		Kind: "bool", Group: "Wildcard filtering", Label: "Strict wildcard check",
		Flag: "-sw", Provenance: "measured",
		Placeholder: "Off. Only suspicious names are checked.",
		Why:         "Checks every name against wildcard DNS. Turn it on when the target answers for any name and the results fill up with names that do not exist.",
		Danger:      "Sends more DNS queries, so the scan takes longer.",
	},
	"wildcardThreads": {
		Kind: "int", Group: "Wildcard filtering", Label: "Wildcard checks at the same time",
		Flag: "-wt", Provenance: "measured", Min: wfNum(1), Max: wfNum(1000),
		Placeholder: "250.",
		Why:         "Only worth changing together with the strict wildcard check. Lower it to send less DNS traffic.",
	},
	"massdnsArgs": {
		Kind: "string", Group: "Advanced", Label: "Extra massdns arguments",
		Flag: "-mcmd", Provenance: "measured",
		Placeholder: "None.",
		Why:         "Passes arguments to massdns, the program that does the lookups. For example, -i 1000 waits one second before it repeats a lookup.",
		Danger:      "A wrong argument can end the scan without results and without an error.",
	},
	"batchSize": {
		Kind: "int", Group: "Advanced", Label: "Names per batch",
		Flag: "-batch-size", Provenance: "measured", Min: wfNum(1000), Max: wfNum(5000000),
		Placeholder: "500000.",
		Why:         "Lower it if the container runs out of memory with a large wordlist. Higher values are a little faster.",
	},
	"retainStderr": {
		Kind: "bool", Group: "Advanced", Label: "Keep messages from massdns",
		Flag: "-retain-stderr", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Adds the messages of the DNS program to the scan log. Turn it on when a scan finds nothing and you want to know why.",
	},
}

// ---------------------------------------------------------------------------------------------
// cewl  (step 10)
// ---------------------------------------------------------------------------------------------

var cewlWildcardGroups = []string{"Crawl", "Word filtering", "URL structure capture", "Content", "Access"}

var cewlWildcardOwned = map[string]string{
	"-c":              "Always on. The framework reads the word counts to build the wordlist.",
	"--count":         "Always on. The framework reads the word counts to build the wordlist.",
	"--ua":            "Taken from the custom user agent in Settings.",
	"-u":              "Taken from the custom user agent in Settings.",
	"-w":              "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--write":         "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-n":              "Turns off the wordlist, which is what this step is for.",
	"--no-words":      "Turns off the wordlist, which is what this step is for.",
	"--debug":         "Prints page content into the wordlist.",
	"-v":              "Prints page content into the wordlist.",
	"--verbose":       "Prints page content into the wordlist.",
	"-g":              "Collects phrases of several words, which cannot be part of a host name.",
	"--groups":        "Collects phrases of several words, which cannot be part of a host name.",
	"-e":              "Collects e-mail addresses, which are no use for guessing subdomains.",
	"--email":         "Collects e-mail addresses, which are no use for guessing subdomains.",
	"--email_file":    "Collects e-mail addresses, which are no use for guessing subdomains.",
	"--meta_file":     "The framework manages the temporary files.",
	"--meta-temp-dir": "The framework manages the temporary files.",
	"-k":              "Keeps downloaded files that the framework does not use.",
	"--keep":          "Keeps downloaded files that the framework does not use.",
	"--exclude":       "Use the list of paths to skip. The framework writes the file for you.",
	"<url>":           "The live web servers that httpx found. Each one is read in turn.",
	"timeout 600":     "Each site gets 10 minutes, because CeWL has no time limit of its own.",
}

var cewlWildcardOptions = map[string]WildcardOptionMeta{
	"depth": {
		Kind: "int", Group: "Crawl", Label: "Crawl depth",
		Flag: "-d", Provenance: "runner", Min: wfNum(0), Max: wfNum(5),
		Placeholder: "2.",
		Why:         "How many links deep to go. 1 reads the front page and the pages it links to. Higher values collect more words and take longer.",
		Danger:      "With 3 or more, a large site often reaches the 10 minute limit, and only part of its words are used.",
	},
	"offsite": {
		Kind: "bool", Group: "Crawl", Label: "Follow links to other sites",
		Flag: "-o", Provenance: "unverified",
		Placeholder: "Off. Only pages on the same host are read.",
		Why:         "Also reads pages on other sites that the target links to, such as a help center.",
		Danger:      "Sends requests to sites that may be out of scope.",
	},
	"minWordLength": {
		Kind: "int", Group: "Word filtering", Label: "Minimum word length",
		Flag: "-m", Provenance: "measured", Min: wfNum(3), Max: wfNum(20),
		Placeholder: "5.",
		Why:         "Lower it to 3 to keep short names such as api, dev and cdn, which are common subdomains.",
		Danger:      "A high value leaves few or no words to try.",
	},
	"maxWordLength": {
		Kind: "int", Group: "Word filtering", Label: "Maximum word length",
		Flag: "-x", Provenance: "measured", Min: wfNum(3), Max: wfNum(20),
		Placeholder: "20. Longer words are always dropped.",
		Why:         "Lower it to keep the wordlist short.",
	},
	"withNumbers": {
		Kind: "bool", Group: "Word filtering", Label: "Keep words with numbers",
		Flag: "--with-numbers", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Keeps words such as web01 and api2. Turn it off for a wordlist of plain words.",
	},
	"lowercase": {
		Kind: "bool", Group: "Word filtering", Label: "Lowercase words",
		Flag: "--lowercase", Provenance: "unverified",
		Placeholder: "Off. The framework lowercases the finished wordlist itself.",
		Why:         "Makes CeWL count API and api as one word. The wordlist stays the same.",
	},
	"convertUmlauts": {
		Kind: "bool", Group: "Word filtering", Label: "Write out umlauts",
		Flag: "--convert-umlauts", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Turns letters such as ü into ue. Use it on German or Nordic sites, where these words would otherwise lose letters.",
	},
	"captureSubdomains": {
		Kind: "bool", Group: "URL structure capture", Label: "Add words from host names",
		Flag: "--capture-subdomains", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Adds every part of the host names the crawl sees. These are real names of the target, so they are good guesses.",
		Danger:      "Lower the minimum word length to 3 as well, or short names such as api and dev are still dropped.",
	},
	"capturePaths": {
		Kind: "bool", Group: "URL structure capture", Label: "Add words from paths",
		Flag: "--capture-paths", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Adds the parts of each URL path as words. Names such as portal or careers are often subdomains too.",
	},
	"captureDomain": {
		Kind: "bool", Group: "URL structure capture", Label: "Add the domain name",
		Flag: "--capture-domain", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Adds the site's own domain name as a word. The effect is small.",
	},
	"captureUrlStructure": {
		Kind: "bool", Group: "URL structure capture", Label: "Add words from the whole URL",
		Flag: "--capture-url-structure", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Turns on the options for domain names, host names and paths together.",
	},
	"keepJs": {
		Kind: "bool", Group: "Content", Label: "Read JavaScript",
		Flag: "--keep-js", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Also takes words from scripts. Turn it on for apps that build their pages in the browser.",
		Danger:      "Adds many meaningless words. Set a maximum word length as well.",
	},
	"keepCss": {
		Kind: "bool", Group: "Content", Label: "Read stylesheets",
		Flag: "--keep-css", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Also takes words from CSS. It rarely adds anything useful.",
	},
	"meta": {
		Kind: "bool", Group: "Content", Label: "Read document properties",
		Flag: "-a", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Also reads author and company names from documents such as PDF files. The scan takes longer.",
	},
	"allowedPattern": {
		Kind: "string", Group: "Crawl", Label: "Only follow paths that match",
		Flag: "--allowed", Provenance: "measured",
		Placeholder: "Every link on the same host is followed.",
		Why:         "A regular expression, such as ^/(about|docs), that keeps the crawl on part of a large site.",
		Danger:      "If no path matches, no words are collected and nothing is brute forced.",
	},
	"excludePaths": {
		Kind: "list", Group: "Crawl", Label: "Paths to skip",
		Provenance:  "unverified",
		Placeholder: "No path is skipped.",
		Why:         "Leaves out exactly these paths, one per entry, such as /logout.",
	},
	"authType": {
		Kind: "enum", Group: "Access", Label: "Login type",
		Flag: "--auth_type", Provenance: "unverified",
		Choices:     []string{"basic", "digest"},
		Placeholder: "No login.",
		Why:         "Lets CeWL read pages behind an HTTP login. Set the user name and password too.",
		Danger:      "For sites that use a cookie or token, add a header instead.",
	},
	"authUser": {
		Kind: "string", Group: "Access", Label: "User name",
		Flag: "--auth_user", Provenance: "unverified",
		Placeholder: "None.",
		Why:         "Used together with the login type and the password.",
	},
	"authPass": {
		Kind: "string", Group: "Access", Label: "Password",
		Flag: "--auth_pass", Provenance: "unverified",
		Placeholder: "None.",
		Why:         "Used together with the login type and the user name.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them.",
	},
	"headers": {
		Kind: "list", Group: "Access", Label: "Extra headers",
		Flag: "-H", Repeatable: true, Provenance: "unverified",
		Placeholder: "None.",
		Why:         "Sends these headers with every request, written as Name: value. Use a Cookie or Authorization header to read pages behind a login.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them.",
	},
	"proxyHost": {
		Kind: "string", Group: "Access", Label: "Proxy host",
		Flag: "--proxy_host", Provenance: "unverified",
		Placeholder: "No proxy.",
		Why:         "Sends the crawl through this proxy, such as Burp or Caido.",
		Danger:      "The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, no words are collected.",
	},
	"proxyPort": {
		Kind: "int", Group: "Access", Label: "Proxy port",
		Flag: "--proxy_port", Provenance: "unverified", Min: wfNum(1), Max: wfNum(65535),
		Placeholder: "8080 when a proxy host is set.",
		Why:         "The port of the proxy above.",
	},
}

// ---------------------------------------------------------------------------------------------
// gospider  (step 11)
// ---------------------------------------------------------------------------------------------

var gospiderWildcardGroups = []string{"Pacing", "Sources", "Scope", "Request"}

var gospiderWildcardOwned = map[string]string{
	"-s":          "The live web servers that httpx found. Each one is crawled in turn.",
	"--json":      "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--debug":     "Always on, so the scan log shows what the crawler did.",
	"-v":          "Always on, so the scan log shows what the crawler did.",
	"-q":          "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--quiet":     "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-l":          "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--length":    "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-R":          "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--raw":       "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-o":          "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--output":    "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"--burp":      "Needs a file inside the tool's container, which a scan does not provide.",
	"--version":   "Prints information and exits without scanning.",
	"-h":          "Prints information and exits without scanning.",
	"timeout 300": "Each site gets 5 minutes.",
}

var gospiderWildcardOptions = map[string]WildcardOptionMeta{
	"concurrent": {
		Kind: "int", Group: "Pacing", Label: "Requests at the same time",
		Flag: "-c", Provenance: "runner", Min: wfNum(1), Max: wfNum(100),
		Placeholder: "10.",
		Why:         "Raise it for a faster crawl, lower it for a fragile site.",
	},
	"threads": {
		Kind: "int", Group: "Pacing", Label: "Sites at the same time",
		Flag: "-t", Provenance: "runner", Min: wfNum(1), Max: wfNum(50),
		Hidden: true},
	"depth": {
		Kind: "int", Group: "Pacing", Label: "Crawl depth",
		Flag: "-d", Provenance: "runner", Min: wfNum(0), Max: wfNum(20),
		Placeholder: "3.",
		Why:         "How many links deep to go. 0 means no limit.",
		Danger:      "Each site gets 5 minutes, so a deep crawl of a large site is cut off.",
	},
	"delay": {
		Kind: "int", Group: "Pacing", Label: "Pause between requests, in seconds",
		Flag: "-k", Provenance: "runner", Min: wfNum(0), Max: wfNum(60),
		Placeholder: "1.",
		Why:         "Raise it to put less load on the target. GoSpider has no setting for requests per second.",
	},
	"randomDelay": {
		Kind: "int", Group: "Pacing", Label: "Extra random pause, in seconds",
		Flag: "-K", Provenance: "runner", Min: wfNum(0), Max: wfNum(60),
		Placeholder: "Up to 2.",
		Why:         "Adds a random pause to the fixed one, so requests are less regular.",
	},
	"timeout": {
		Kind: "int", Group: "Pacing", Label: "Request time limit, in seconds",
		Flag: "-m", Provenance: "runner", Min: wfNum(1), Max: wfNum(120),
		Placeholder: "30.",
		Why:         "How long to wait for an answer. Lower it if slow hosts use up the 5 minutes each site gets.",
	},
	"sitemap": {
		Kind: "bool", Group: "Sources", Label: "Read sitemap.xml",
		Flag: "--sitemap", Provenance: "runner", InertWhenKey: "base",
		Placeholder: "On.",
		Why:         "Costs one request and often lists most of the site.",
	},
	"robots": {
		Kind: "bool", Group: "Sources", Label: "Read robots.txt",
		Flag: "--robots", Provenance: "runner", InertWhenKey: "base",
		Placeholder: "On.",
		Why:         "Uses the paths listed there as starting points.",
	},
	"js": {
		Kind: "bool", Group: "Sources", Label: "Read JavaScript files",
		Flag: "--js", Provenance: "runner", InertWhenKey: "base",
		Placeholder: "On.",
		Why:         "Looks for links and host names inside scripts. On modern sites this finds the most.",
	},
	"otherSource": {
		Kind: "bool", Group: "Sources", Label: "Use third-party sources",
		Flag: "-a", Provenance: "runner", InertWhenKey: "base",
		Placeholder: "On.",
		Why:         "Also asks archive.org, Common Crawl, VirusTotal and AlienVault for known URLs.",
		Danger:      "These services sometimes refuse requests. The crawl then goes on without them.",
	},
	"includeSubs": {
		Kind: "bool", Group: "Sources", Label: "Ask third-party sources for all subdomains",
		Flag: "-w", Provenance: "runner", RequiresKey: "otherSource", InertWhenKey: "base",
		Placeholder: "On.",
		Why:         "Asks the archives for every subdomain instead of only the host being crawled. Needs third-party sources to be on.",
	},
	"includeOtherSource": {
		Kind: "bool", Group: "Sources", Label: "Request URLs from third-party sources",
		Flag: "-r", Provenance: "runner", RequiresKey: "otherSource", InertWhenKey: "base",
		Placeholder: "On.",
		Why:         "Also opens the URLs that the web archives return. Needs third-party sources to be on.",
		Danger:      "A large domain can have tens of thousands of archived URLs, and each one is a request to the target.",
	},
	"noRedirect": {
		Kind: "bool", Group: "Sources", Label: "Do not follow redirects",
		Flag: "--no-redirect", Provenance: "unverified",
		Placeholder: "Off. Redirects are followed.",
		Why:         "Turn it on when every host redirects to the same page.",
	},
	"subs": {
		Kind: "bool", Group: "Scope", Label: "Follow every URL that contains the host name",
		Flag: "--subs", Provenance: "measured",
		Placeholder: "Off. Only URLs on the crawled host are followed.",
		Why:         "Also follows hosts below the crawled one, such as a.www.example.com. Other subdomains found in pages are stored either way.",
		Danger:      "A URL on another site that has the host name anywhere in it is followed too.",
	},
	"base": {
		Kind: "bool", Group: "Sources", Label: "HTML only",
		Flag: "-B", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Follows the links in the HTML and nothing else. This is the fastest crawl.",
		Danger:      "Turns off JavaScript, robots.txt, sitemap.xml and all third-party sources, whatever you set for them.",
	},
	"blacklist": {
		Kind: "string", Group: "Scope", Label: "URLs to skip",
		Flag: "--blacklist", Provenance: "measured",
		Placeholder: "Images, fonts, stylesheets and icons.",
		Why:         "A regular expression for URLs that are not requested. Your value replaces the default one. Add /logout to stay signed in.",
		Danger:      "If the expression is not valid it is ignored, and the scan log says so.",
	},
	"whitelist": {
		Kind: "string", Group: "Scope", Label: "Only follow URLs that match",
		Flag: "--whitelist", Provenance: "measured",
		Placeholder: "Only URLs on the crawled host are followed.",
		Why:         "A regular expression that keeps the crawl on part of a large site.",
		Danger:      "This replaces the limit to the crawled host. A broad expression leaves the target, and one that matches nothing gives an empty result.",
	},
	"whitelistDomain": {
		Kind: "string", Group: "Scope", Label: "Only follow this domain",
		Flag: "--whitelist-domain", Provenance: "unverified",
		Placeholder: "Only URLs on the crawled host are followed.",
		Why:         "Keeps the crawl on the domain you enter. If you also set an expression above, this one wins.",
		Danger:      "This replaces the limit to the crawled host, so check that the domain is in scope.",
	},
	"filterLength": {
		Kind: "string", Group: "Scope", Label: "Page sizes to ignore",
		Flag: "-L", Provenance: "measured",
		Placeholder: "No page is ignored.",
		Why:         "Ignores pages of exactly this many bytes. Use it when the target answers every wrong URL with the same page. Separate several sizes with commas.",
		Danger:      "Real pages of the same size are ignored too.",
	},
	"userAgent": {
		Kind: "string", Group: "Request", Label: "User agent",
		Flag: "-u", Provenance: "runner",
		ShadowedBy:  "Settings has a value for all targets. A value here wins for this target.",
		Placeholder: "The custom user agent from Settings, otherwise a random desktop browser.",
		Why:         "Enter web for a random desktop browser, mobi for a random phone, or any text. A value here replaces the one from Settings.",
	},
	"cookie": {
		Kind: "string", Group: "Request", Label: "Cookie",
		Flag: "--cookie", Provenance: "unverified",
		Placeholder: "None.",
		Why:         "Sent with every request, written as name=value; name2=value2. With a session cookie the crawl also reaches pages behind the login.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them.",
	},
	"headers": {
		Kind: "list", Group: "Request", Label: "Extra headers",
		Flag: "-H", Repeatable: true, Provenance: "runner",
		ShadowedBy:  "Settings has a value for all targets. A value here wins for this target.",
		Placeholder: "The custom header from Settings, if there is one.",
		Why:         "Sends these headers with every request, written as Name: value. The one from Settings is sent as well, unless a header here has the same name.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them.",
	},
	"proxy": {
		Kind: "string", Group: "Request", Label: "HTTP proxy",
		Flag: "-p", Provenance: "unverified",
		Placeholder: "No proxy.",
		Why:         "Sends the crawl through this proxy, such as Burp or Caido.",
		Danger:      "The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, the scan finds nothing.",
	},
}

// ---------------------------------------------------------------------------------------------
// subdomainizer  (step 12)
// ---------------------------------------------------------------------------------------------

var subdomainizerWildcardGroups = []string{"Scope", "GitHub", "Findings", "Request"}

var subdomainizerWildcardOwned = map[string]string{
	"-u":          "The live web servers that httpx found. Each one is read in turn.",
	"-o":          "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-l":          "Switches to a different kind of input. This step always reads the live web servers.",
	"--listfile":  "Switches to a different kind of input. This step always reads the live web servers.",
	"-f":          "Switches to a different kind of input. This step always reads the live web servers.",
	"--folder":    "Switches to a different kind of input. This step always reads the live web servers.",
	"-sop":        "The framework manages this file. Use the switches in this window instead.",
	"-cop":        "The framework manages this file. Use the switches in this window instead.",
	"-gop":        "The framework manages this file. Use the switches in this window instead.",
	"timeout 300": "Each site gets 5 minutes.",
}

var subdomainizerWildcardOptions = map[string]WildcardOptionMeta{
	"extraDomains": {
		Kind: "string", Group: "Scope", Label: "More root domains to look for",
		Flag: "-d", Provenance: "measured",
		Placeholder: "Only the domain being scanned.",
		Why:         "Also looks for the target's other domains in the same pages, such as example.com,example.org.",
		Danger:      "Separate them with commas and no spaces. The list of subdomains still only keeps names below the scope target; the others appear in the scan output.",
	},
	"sanMode": {
		Kind: "enum", Group: "Scope", Label: "Follow certificate names",
		Flag: "-san", Provenance: "measured",
		Choices:     []string{"same", "all"},
		Placeholder: "Off.",
		Why:         "Reads the names on the TLS certificate of every host found. same stays on the target's domain, all follows every name.",
		Danger:      "all connects to hosts that share a certificate with the target and may be out of scope.",
	},
	"gitScan": {
		Kind: "bool", Group: "GitHub", Label: "Search GitHub too",
		Flag: "-g", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Searches public code on GitHub for the domain and looks for host names and secrets in it.",
		Danger:      "Needs a GitHub token. Without one the search is skipped.",
	},
	"gitToken": {
		Kind: "string", Group: "GitHub", Label: "GitHub token",
		Flag: "-gt", Provenance: "measured", RequiresKey: "gitScan",
		Placeholder: "None.",
		Why:         "Used for the GitHub search. A token without any special rights is enough.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them.",
	},
	"collectGithubSecrets": {
		Kind: "bool", Group: "Findings", Label: "Keep secrets found on GitHub",
		Provenance: "unverified", RequiresKey: "gitScan",
		Placeholder: "Off.",
		Why:         "Adds the keys and tokens found on GitHub to the scan output. Needs the GitHub search to be on.",
	},
	"collectCloudAssets": {
		Kind: "bool", Group: "Findings", Label: "Keep cloud addresses",
		Provenance:  "unverified",
		Placeholder: "Off.",
		Why:         "Adds the cloud storage and cloud service addresses found in pages and scripts to the scan output.",
	},
	"collectSecrets": {
		Kind: "bool", Group: "Findings", Label: "Keep secrets found in pages and scripts",
		Provenance:  "measured",
		Placeholder: "They are not shown.",
		Why:         "Adds the keys and tokens found in pages and scripts to the scan output.",
	},
	"cookie": {
		Kind: "string", Group: "Request", Label: "Cookie",
		Flag: "-c", Provenance: "unverified",
		Placeholder: "None.",
		Why:         "Sent with every request. With a session cookie the scan also reads scripts that only load after login.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them.",
	},
	"verifyTls": {
		Kind: "bool", Group: "Request", Label: "Check TLS certificates",
		Flag: "-k", Provenance: "measured",
		Placeholder: "Off. Hosts with an invalid certificate are scanned too.",
		Why:         "Turn it on to skip hosts whose certificate is not valid.",
		Danger:      "Many hosts below a wildcard have such a certificate, so you can lose most of the results.",
	},
}

// ---------------------------------------------------------------------------------------------
// nuclei  (vulnerability scan, ENGINE FLAGS ONLY)
// ---------------------------------------------------------------------------------------------

// WHAT IS DELIBERATELY NOT HERE, AND WHY THIS SECTION IS THE DANGEROUS ONE.
//
// Templates, tags, severities, exclusions, protocol types, template conditions, author filters and
// target selection are ALL absent. nuclei_configs already owns every one of them in first-class
// columns (targets, templates, severities, template_ids, exclude_ids, exclude_tags) driven by the
// existing Configure modal, and they are listed under OwnedFlags with that reason. Two screens that
// both set templates is exactly how a configuration comes to contradict itself, and the measured
// consequences of getting template selection wrong are severe: `-ept http` cut a 1478-template scan
// to 45 templates and still exited 0, and -dast cut the same scan to 5.
//
// This vocabulary is ENGINE FLAGS: pacing, concurrency, timeouts, error handling, HTTP behaviour,
// network safety, OAST, engine strategy, headless and result handling.
var nucleiWildcardGroups = []string{
	"Rate & Concurrency", "Timeouts & Error Handling", "HTTP Behaviour", "Network & Scope Safety",
	"OAST / Interactsh", "Engine Strategy", "Headless Browser", "Result Handling",
}

var nucleiWildcardOwned = map[string]string{
	"-list":               "Targets are chosen in the scan settings.",
	"-u":                  "Targets are chosen in the scan settings.",
	"-target":             "Targets are chosen in the scan settings.",
	"-o":                  "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-jsonl":              "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-j":                  "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-nh":                 "Always on. The targets were already checked by httpx.",
	"-t":                  "Chosen in the scan settings, together with the other template filters.",
	"-tags":               "Chosen in the scan settings, together with the other template filters.",
	"-id":                 "Chosen in the scan settings, together with the other template filters.",
	"-template-id":        "Chosen in the scan settings, together with the other template filters.",
	"-eid":                "Chosen in the scan settings, together with the other template filters.",
	"-exclude-id":         "Chosen in the scan settings, together with the other template filters.",
	"-etags":              "Chosen in the scan settings, together with the other template filters.",
	"-exclude-tags":       "Chosen in the scan settings, together with the other template filters.",
	"-severity":           "Chosen in the scan settings, together with the other template filters.",
	"-s":                  "Chosen in the scan settings, together with the other template filters.",
	"-es":                 "Chosen in the scan settings, together with the other template filters.",
	"-exclude-severity":   "Chosen in the scan settings, together with the other template filters.",
	"-pt":                 "Chosen in the scan settings, together with the other template filters.",
	"-type":               "Chosen in the scan settings, together with the other template filters.",
	"-ept":                "Chosen in the scan settings, together with the other template filters.",
	"-exclude-type":       "Chosen in the scan settings, together with the other template filters.",
	"-tc":                 "Chosen in the scan settings, together with the other template filters.",
	"-template-condition": "Chosen in the scan settings, together with the other template filters.",
	"-a":                  "Chosen in the scan settings, together with the other template filters.",
	"-author":             "Chosen in the scan settings, together with the other template filters.",
	"-dast":               "Replaces the normal templates with fuzzing templates. The Attack vectors steps use those.",
	"-fuzz":               "Replaces the normal templates with fuzzing templates. The Attack vectors steps use those.",
	"-et":                 "Chosen in the scan settings, together with the other template filters.",
	"-it":                 "Chosen in the scan settings, together with the other template filters.",
	"-turl":               "Chosen in the scan settings, together with the other template filters.",
	"-w":                  "Chosen in the scan settings, together with the other template filters.",
	"-wurl":               "Chosen in the scan settings, together with the other template filters.",
	"-nt":                 "Chosen in the scan settings, together with the other template filters.",
	"-ntv":                "Chosen in the scan settings, together with the other template filters.",
	"-as":                 "Chosen in the scan settings, together with the other template filters.",
	"-me":                 "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-se":                 "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-je":                 "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-jle":                "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-srd":                "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-sresp":              "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-or":                 "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-ot":                 "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-irr":                "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-silent":             "Only changes what is printed, not what is scanned.",
	"-nc":                 "Only changes what is printed, not what is scanned.",
	"-v":                  "Only changes what is printed, not what is scanned.",
	"-vv":                 "Only changes what is printed, not what is scanned.",
	"-stats":              "Only changes what is printed, not what is scanned.",
	"-sj":                 "Only changes what is printed, not what is scanned.",
	"-si":                 "Only changes what is printed, not what is scanned.",
	"-duc":                "The tool never checks for updates during a scan.",
	"-resume":             "Controls the program itself, not the scan.",
	"-reset":              "Controls the program itself, not the scan.",
	"-up":                 "Updates the tool or its templates in the middle of a scan.",
	"-ut":                 "Updates the tool or its templates in the middle of a scan.",
	"-ud":                 "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-auth":               "Uploads results to an outside service.",
	"-pd":                 "Uploads results to an outside service.",
	"-cup":                "Uploads results to an outside service.",
	"-tid":                "Uploads results to an outside service.",
	"-sid":                "Uploads results to an outside service.",
	"-sname":              "Uploads results to an outside service.",
	"-pdu":                "Uploads results to an outside service.",
	"-passive":            "Reads saved responses instead of scanning.",
	"-sb":                 "Needs a screen, which the container does not have.",
	"-show-browser":       "Needs a screen, which the container does not have.",
	"-lha":                "Needs a screen, which the container does not have.",
	"-eh":                 "Targets are chosen in the scan settings.",
	"-exclude-hosts":      "Targets are chosen in the scan settings.",
	"-r":                  "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-resolvers":          "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-cc":                 "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-ck":                 "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-ca":                 "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-sf":                 "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-config":             "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-tp":                 "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-rdb":                "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-rc":                 "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-tlog":               "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-elog":               "Needs a file inside the Nuclei container, which a scan does not provide.",
	"-project-path":       "Needs a file inside the Nuclei container, which a scan does not provide.",
}

var nucleiWildcardOptions = map[string]WildcardOptionMeta{
	"rateLimit": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Rate limit", Unit: "requests/sec",
		Flag: "-rl", Provenance: "runner", Min: wfNum(1), Max: wfNum(10000),
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "The rate of the target, then the one from Settings, 150 by default.",
		Why:         "The most requests per second for the whole scan. Lower it for a fragile target, or when a firewall starts to block you.",
		Danger:      "With a very low value a large scan takes many hours.",
	},
	"rateLimitDuration": {
		Kind: "string", Group: "Rate & Concurrency", Label: "Rate limit period",
		Flag: "-rld", Provenance: "unverified",
		Placeholder: "1s, so the rate limit counts per second.",
		Why:         "Enter 60s to make the rate limit count per minute.",
		Danger:      "Needs a unit, such as 1s or 1m. A plain number stops the scan with an error.",
	},
	"bulkSize": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Hosts per template",
		Flag: "-bs", Provenance: "runner", Min: wfNum(1), Max: wfNum(1000),
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "25.",
		Why:         "How many hosts one template checks at the same time. Lower it to put less load on your own connection.",
	},
	"concurrency": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Templates at the same time",
		Flag: "-c", Provenance: "runner", Min: wfNum(1), Max: wfNum(1000),
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "25.",
		Why:         "Raise it for a faster scan, lower it if the computer runs out of memory.",
	},
	"payloadConcurrency": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Payloads at the same time per template",
		Flag: "-pc", Provenance: "unverified", Min: wfNum(1), Max: wfNum(1000),
		Placeholder: "25.",
		Why:         "Lower it for a fragile target. It matters for templates that try many values.",
	},
	"probeConcurrency": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Checks for live hosts at the same time",
		Flag: "-prc", Provenance: "unverified", Min: wfNum(1), Max: wfNum(1000),
		Placeholder: "50.",
		Hidden:      true},
	"jsConcurrency": {
		Kind: "int", Group: "Rate & Concurrency", Label: "JavaScript templates at the same time",
		Flag: "-jsc", Provenance: "unverified", Min: wfNum(1), Max: wfNum(1000),
		Placeholder: "120.",
		Why:         "Lower it if the scan runs out of memory. These templates use the most.",
	},
	"timeout": {
		Kind: "int", Group: "Timeouts & Error Handling", Label: "Request time limit", Unit: "seconds",
		Flag: "-timeout", Provenance: "runner", Min: wfNum(1), Max: wfNum(600),
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "10 seconds.",
		Why:         "How long to wait for an answer. Raise it for slow servers, lower it to finish a large scan sooner.",
		Danger:      "Slow hosts count as errors and can be skipped when the value is too low.",
	},
	"retries": {
		Kind: "int", Group: "Timeouts & Error Handling", Label: "Retries",
		Flag: "-retries", Provenance: "runner", Min: wfNum(0), Max: wfNum(10),
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "1.",
		Why:         "How often a failed request is sent again. Raise it for an unreliable target.",
		Danger:      "Sends more requests to a target that may already be struggling.",
	},
	"maxHostError": {
		Kind: "int", Group: "Timeouts & Error Handling", Label: "Errors before a host is skipped",
		Flag: "-mhe", Provenance: "runner", Min: wfNum(1), Max: wfNum(1000),
		InertWhenKey: "noMaxHostError",
		ShadowedBy:   "The scan settings have this option too. A value here wins.",
		Placeholder:  "30.",
		Why:          "Stops the scan from wasting time on a host that does not answer.",
		Danger:       "A skipped host is not reported. With a value below 10, a firewall or a short time limit can cause most of the scan to be skipped.",
	},
	"noMaxHostError": {
		Kind: "bool", Group: "Timeouts & Error Handling", Label: "Never skip a host",
		Flag: "-nmhe", Provenance: "unverified",
		Placeholder: "Off. Hosts with too many errors are skipped.",
		Why:         "Makes sure every host is tested completely.",
		Danger:      "The scan can take much longer when some hosts do not answer.",
	},
	"followRedirects": {
		Kind: "bool", Group: "HTTP Behaviour", Label: "Follow redirects",
		Flag: "-fr", Provenance: "runner",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "Off. Templates look at the redirect itself.",
		Why:         "Turn it on when the target sends http to https, or the bare domain to www. Otherwise the scan finds little there.",
		Danger:      "A redirect can lead to a host that is out of scope. Use only one of the three redirect options.",
	},
	"followHostRedirects": {
		Kind: "bool", Group: "HTTP Behaviour", Label: "Follow redirects on the same host",
		Flag: "-fhr", Provenance: "runner",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "Off.",
		Why:         "Follows a redirect only when it stays on the same host. This is the safe choice when other hosts are out of scope.",
		Danger:      "Use only one of the three redirect options.",
	},
	"maxRedirects": {
		Kind: "int", Group: "HTTP Behaviour", Label: "Most redirects to follow",
		Flag: "-mr", Provenance: "runner", Min: wfNum(1), Max: wfNum(100),
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "10.",
		Why:         "Only used when one of the options that follow redirects is on.",
	},
	"disableRedirects": {
		Kind: "bool", Group: "HTTP Behaviour", Label: "Never follow redirects",
		Flag: "-dr", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Keeps the scan on exactly the URLs you selected, also when a template asks to follow a redirect.",
		Danger:      "Use only one of the three redirect options.",
	},
	"customHeaders": {
		Kind: "list", Group: "HTTP Behaviour", Label: "Extra headers",
		Flag: "-H", Repeatable: true, Provenance: "runner",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "None.",
		Why:         "Sends these headers with every request, written as Name: value. Use it for a session cookie, or for a header the program asks for.",
		Danger:      "Findings store the full request, so a cookie or token here ends up in them. List its name under the header names to hide.",
	},
	"forceHttp2": {
		Kind: "bool", Group: "HTTP Behaviour", Label: "Use HTTP/2 only",
		Flag: "-fh2", Provenance: "unverified",
		Placeholder: "Off. The server decides.",
		Why:         "Some problems only show up over HTTP/2.",
	},
	"sni": {
		Kind: "string", Group: "HTTP Behaviour", Label: "TLS server name",
		Flag: "-sni", Provenance: "unverified",
		Placeholder: "The host name of the target.",
		Why:         "Set the host name here when you scan an IP address whose server expects one.",
	},
	"responseSizeRead": {
		Kind: "int", Group: "HTTP Behaviour", Label: "Most of a response to read, in bytes",
		Flag: "-rsr", Provenance: "unverified", Min: wfNum(65536), Max: wfNum(104857600),
		Placeholder: "Nuclei's own limit.",
		Why:         "Lower it if the target sends very large responses and memory runs out.",
		Danger:      "Anything after the limit is not checked, so problems there are missed.",
	},
	"responseSizeSave": {
		Kind: "int", Group: "HTTP Behaviour", Label: "Most of a response to store, in bytes",
		Flag: "-rss", Provenance: "unverified", Min: wfNum(1024), Max: wfNum(104857600),
		Placeholder: "1048576, which is 1 MB.",
		Why:         "Lower it to keep findings small. It does not change what is found.",
	},
	"proxy": {
		Kind: "string", Group: "Network & Scope Safety", Label: "Proxy",
		Flag: "-proxy", Provenance: "measured",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "No proxy.",
		Why:         "Sends the scan through an HTTP or SOCKS5 proxy, such as Burp or Caido.",
		Danger:      "The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, the scan stops with an error.",
	},
	"proxyInternal": {
		Kind: "bool", Group: "Network & Scope Safety", Label: "Send internal requests through the proxy too",
		Flag: "-pi", Provenance: "unverified",
		Placeholder: "Off. Only template requests use the proxy.",
		Why:         "Turn it on to see every request Nuclei makes in your proxy.",
	},
	"restrictLocalNetworkAccess": {
		Kind: "bool", Group: "Network & Scope Safety", Label: "Block private network addresses",
		Flag: "-lna", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Stops the scan from reaching addresses on your own network when a target's DNS name points there.",
		Danger:      "Do not use it when your targets are on a private network. The scan then finds nothing.",
	},
	"systemResolvers": {
		Kind: "bool", Group: "Network & Scope Safety", Label: "Use the computer's DNS as well",
		Flag: "-sr", Provenance: "runner",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "Off. Nuclei uses its own list of DNS servers.",
		Why:         "Turn it on when names only resolve on your own network.",
	},
	"scanAllIps": {
		Kind: "bool", Group: "Network & Scope Safety", Label: "Scan every address of a host",
		Flag: "-sa", Provenance: "unverified",
		Placeholder: "Off. One address per host is scanned.",
		Why:         "Finds a problem on a single server behind a shared name.",
		Danger:      "Multiplies the number of requests and can reach addresses that are out of scope.",
	},
	"ipVersion": {
		Kind: "enum", Group: "Network & Scope Safety", Label: "IP version",
		Flag: "-iv", Provenance: "measured",
		Choices:     []string{"4", "6", "4,6"},
		Placeholder: "IPv4.",
		Why:         "Choose 6 or 4,6 to reach servers that only answer on IPv6.",
		Danger:      "With 6 alone, a computer without IPv6 finds nothing.",
	},
	"leaveDefaultPorts": {
		Kind: "bool", Group: "Network & Scope Safety", Label: "Keep :80 and :443 in URLs",
		Flag: "-ldp", Provenance: "runner",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "Off. Default ports are removed from the URL.",
		Why:         "Turn it on for the rare server that answers differently when the port is part of the address.",
	},
	"noInteractsh": {
		Kind: "bool", Group: "OAST / Interactsh", Label: "No callback server",
		Flag: "-ni", Provenance: "measured",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "Off. Templates use a public server to notice blind vulnerabilities.",
		Why:         "Turn it on when the program does not allow callbacks to outside servers.",
		Danger:      "Blind SSRF, blind command injection and similar problems are then not tested.",
	},
	"interactshServer": {
		Kind: "string", Group: "OAST / Interactsh", Label: "Your own callback server",
		Flag: "-iserver", Provenance: "runner", InertWhenKey: "noInteractsh",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "The public Interactsh servers.",
		Why:         "The address of your own Interactsh server. It keeps callback data private and works when the target blocks the public servers.",
		Danger:      "If the address is wrong, blind vulnerabilities are not found and the scan gives no error.",
	},
	"interactshToken": {
		Kind: "string", Group: "OAST / Interactsh", Label: "Callback server token",
		Flag: "-itoken", Provenance: "runner", InertWhenKey: "noInteractsh",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "None.",
		Why:         "The token for your own Interactsh server, if it needs one.",
		Danger:      "Stored with this target's settings and visible to anyone who can open them.",
	},
	"scanStrategy": {
		Kind: "enum", Group: "Engine Strategy", Label: "Scan order",
		Flag: "-ss", Provenance: "measured",
		Choices:     []string{"auto", "host-spray", "template-spray"},
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "auto.",
		Why:         "host-spray finishes one host before the next. template-spray runs one template on all hosts, which spreads the load.",
	},
	"stopAtFirstMatch": {
		Kind: "bool", Group: "Engine Strategy", Label: "Stop after the first finding",
		Flag: "-spm", Provenance: "runner",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "Off.",
		Why:         "Stops testing a host as soon as one template matches. Use it for a quick look.",
		Danger:      "Other problems on the same host are not reported.",
	},
	"disableClustering": {
		Kind: "bool", Group: "Engine Strategy", Label: "Send every request separately",
		Flag: "-dc", Provenance: "unverified",
		Placeholder: "Off. Templates that need the same request share one.",
		Why:         "Turn it on when a template that should match does not.",
		Danger:      "Sends many more requests.",
	},
	"useProject": {
		Kind: "bool", Group: "Engine Strategy", Label: "Do not repeat identical requests",
		Flag: "-project", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Remembers answers, so the same request is sent only once.",
		Danger:      "Answers are kept between scans. Leave it off when you scan again to see whether something changed.",
	},
	"stream": {
		Kind: "bool", Group: "Engine Strategy", Label: "Start before all targets are read",
		Flag: "-stream", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Shows the first findings sooner on a very long target list.",
		Danger:      "Sends more requests in total.",
	},
	"headless": {
		Kind: "bool", Group: "Headless Browser", Label: "Run browser templates",
		Flag: "-headless", Provenance: "measured",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "Off.",
		Why:         "Also runs the templates that need a browser, such as those for DOM XSS.",
		Danger:      "Takes much more time and memory.",
	},
	"systemChrome": {
		Kind: "bool", Group: "Headless Browser", Label: "Use the installed browser",
		Flag: "-sc", Provenance: "measured", RequiresKey: "headless",
		Placeholder: "On when you turn on browser templates here.",
		Why:         "Uses the browser that is part of the container. If you turn it off, Nuclei may download one during the scan.",
	},
	"headlessBulkSize": {
		Kind: "int", Group: "Headless Browser", Label: "Browser hosts at the same time",
		Flag: "-hbs", Provenance: "runner", Min: wfNum(1), Max: wfNum(100), RequiresKey: "headless",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "10.",
		Why:         "Lower it if the scan runs out of memory. Together with the templates in the browser, at most 20 pages are open at once.",
	},
	"headlessConcurrency": {
		Kind: "int", Group: "Headless Browser", Label: "Browser templates at the same time",
		Flag: "-headc", Provenance: "runner", Min: wfNum(1), Max: wfNum(100), RequiresKey: "headless",
		ShadowedBy:  "The scan settings have this option too. A value here wins.",
		Placeholder: "10.",
		Why:         "Every template opens a browser tab. Lower it if the scan runs out of memory.",
	},
	"pageTimeout": {
		Kind: "int", Group: "Headless Browser", Label: "Browser page time limit", Unit: "seconds",
		Flag: "-page-timeout", Provenance: "unverified", Min: wfNum(1), Max: wfNum(300), RequiresKey: "headless",
		Placeholder: "20 seconds.",
		Why:         "How long a page may load. Raise it for large web apps.",
		Danger:      "With a short limit, templates look at a page that is not finished and find nothing.",
	},
	"headlessOptions": {
		Kind: "list", Group: "Headless Browser", Label: "Browser start options",
		Flag: "-ho", Repeatable: true, Provenance: "measured", RequiresKey: "headless",
		Placeholder: "None.",
		Why:         "Extra options for the browser, such as --disable-dev-shm-usage.",
	},
	"redactKeys": {
		Kind: "list", Group: "Result Handling", Label: "Header names to hide in findings",
		Flag: "-rd", Repeatable: true, Provenance: "unverified",
		Placeholder: "Nothing is hidden.",
		Why:         "Replaces the value of these headers, parameters or fields in stored findings. Add Authorization and Cookie when you send your own headers.",
		Danger:      "The values are still sent to the target.",
	},
	"customVars": {
		Kind: "list", Group: "Result Handling", Label: "Template variables",
		Flag: "-V", Repeatable: true, Provenance: "unverified",
		Placeholder: "None.",
		Why:         "Values that your own templates ask for, written as name=value.",
		Danger:      "A template whose variable is missing finds nothing and gives no error. The values are visible to anyone who can open these settings.",
	},
}

// ---------------------------------------------------------------------------------------------
// nuclei-screenshot  (step 13)
// ---------------------------------------------------------------------------------------------

var screenshotWildcardGroups = []string{"Performance", "Headless Browser"}

var screenshotWildcardOwned = map[string]string{
	"-t":        "This step always runs the screenshot template.",
	"-list":     "The live web servers that httpx found.",
	"-headless": "Always on. Screenshots need a browser.",
	"-H":        "Taken from the custom header and user agent in Settings.",
	"-o":        "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-silent":   "Always the same, so the framework can read the output.",
	"-sb":       "Needs a screen, which the container does not have.",
	"-lha":      "Needs a screen, which the container does not have.",
}

var screenshotWildcardOptions = map[string]WildcardOptionMeta{
	"concurrency": {
		Kind: "int", Group: "Performance", Label: "Pages at the same time",
		Flag: "-hbs", Provenance: "measured", Min: wfNum(1), Max: wfNum(maxHeadlessPages),
		ShadowedBy:  "Settings has a value for all targets. A value here wins for this target.",
		Placeholder: "The value from Settings > Rate limits, 5 by default.",
		Why:         "Each open page needs about 120 MB of memory. More pages rarely make the scan faster.",
		Danger:      "On a computer with little memory, a high number makes pages fail, and those sites have no screenshot.",
	},
	"rateLimit": {
		Kind: "int", Group: "Performance", Label: "Rate limit", Unit: "requests/sec",
		Flag: "-rl", Provenance: "measured", Min: wfNum(1), Max: wfNum(1000),
		Hidden: true},
	"timeout": {
		Kind: "int", Group: "Performance", Label: "Page time limit", Unit: "seconds",
		Flag: "-timeout", Provenance: "runner", Min: wfNum(1), Max: wfNum(120),
		Placeholder: "10 seconds.",
		Why:         "How long to wait for a page. Raise it for slow sites; a large scan then takes longer.",
	},
	"retries": {
		Kind: "int", Group: "Performance", Label: "Retries",
		Flag: "-retries", Provenance: "runner", Min: wfNum(0), Max: wfNum(5),
		Placeholder: "1.",
		Why:         "How often a page that failed to load is tried again.",
	},
	"systemChrome": {
		Kind: "bool", Group: "Headless Browser", Label: "Use the installed browser",
		Flag: "-sc", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Uses the browser that is part of the container. Turn it on if screenshots fail because the scan tries to download a browser.",
	},
}

// ---------------------------------------------------------------------------------------------
// metadata  (step 14)
// ---------------------------------------------------------------------------------------------

var metadataWildcardGroups = []string{"Steps", "Katana"}

var metadataWildcardOwned = map[string]string{
	"-u":  "The live web servers that httpx found. Each one is read in turn.",
	"-j":  "Always on, so the framework can read the output.",
	"-jc": "Always on. Reading scripts is the reason Katana is part of this step.",
	"-v":  "Always on, so the framework can read the output.",
}

var metadataWildcardOptions = map[string]WildcardOptionMeta{
	"runScreenshots": {
		Kind: "bool", Group: "Steps", Label: "Take screenshots",
		Provenance:  "runner",
		Placeholder: "On.",
		Why:         "Takes a screenshot of each live web server.",
	},
	"runKatana": {
		Kind: "bool", Group: "Steps", Label: "Crawl with Katana",
		Provenance:  "runner",
		Placeholder: "Off.",
		Why:         "Crawls each live web server and stores the links it finds.",
	},
	"runFfuf": {
		Kind: "bool", Group: "Steps", Label: "Search for hidden paths with ffuf",
		Provenance:  "runner",
		Placeholder: "Off.",
		Why:         "Finds pages that no link points to. This is the slowest step and sends the most requests: every path of the ffuf wordlist to every live web server.",
	},
	"runTech": {
		Kind: "bool", Group: "Steps", Label: "Detect technologies",
		Provenance:  "runner",
		Placeholder: "On.",
		Why:         "Runs the Nuclei technology templates against each live web server.",
	},
	"runSSL": {
		Kind: "bool", Group: "Steps", Label: "Read TLS certificates",
		Provenance:  "runner",
		Placeholder: "On.",
		Why:         "Stores the certificate details of each live web server.",
	},
	"skipUrls": {
		Kind: "list", Group: "Steps", Label: "Web servers to leave out",
		Provenance:  "runner",
		Placeholder: "None. Every live web server is read.",
		Why:         "The full address of each web server this step must not contact, as httpx reports it.",
	},
	"katanaDepth": {
		Kind: "int", Group: "Katana", Label: "Katana crawl depth",
		Flag: "-d", Provenance: "runner", Min: wfNum(1), Max: wfNum(10),
		RequiresKey: "runKatana",
		Placeholder: "2.",
		Why:         "How many links deep Katana goes. Higher values take much longer.",
	},
	"katanaTimeout": {
		Kind: "int", Group: "Katana", Label: "Katana request time limit", Unit: "seconds",
		Flag: "-timeout", Provenance: "runner", Min: wfNum(1), Max: wfNum(300),
		RequiresKey: "runKatana",
		Placeholder: "30 seconds.",
		Why:         "How long to wait for a page. Raise it for slow sites.",
	},
	"katanaConcurrency": {
		Kind: "int", Group: "Katana", Label: "Katana requests at the same time",
		Flag: "-c", Provenance: "runner", Min: wfNum(1), Max: wfNum(100),
		RequiresKey: "runKatana",
		Placeholder: "15.",
		Why:         "Raise it for a faster crawl, lower it for a fragile site.",
	},
}

// ---------------------------------------------------------------------------------------------

func init() {
	registerWildcardTools(
		WildcardTool{
			Key: "amass", Name: "Amass", Step: 1, Phase: "Subdomain discovery",
			Image: amassImage, Binary: "amass enum", Version: "v4.2.0",
			Invocation: "ExecuteAndParseAmassScan",
			Groups:     amassWildcardGroups, Options: amassWildcardOptions, OwnedFlags: amassWildcardOwned,
		},
		WildcardTool{
			Key: "sublist3r", Name: "Passive OSINT", Step: 2, Phase: "Subdomain discovery",
			Invocation: "ExecuteAndParseSublist3rScan",
			Groups:     []string{}, Options: map[string]WildcardOptionMeta{}, OwnedFlags: map[string]string{},
			Limitation: "Collects known subdomains from RapidDNS, urlscan.io and HackerTarget. It needs no key and has no options.",
		},
		WildcardTool{
			Key: "assetfinder", Name: "Assetfinder", Step: 3, Phase: "Subdomain discovery",
			Container: "ars0n-framework-v2-assetfinder-1", Binary: "assetfinder", Version: "v0.1.1",
			Invocation: "ExecuteAndParseAssetfinderScan",
			Groups:     []string{}, Options: map[string]WildcardOptionMeta{},
			OwnedFlags: map[string]string{
				"-subs-only": "Always on. Without it Assetfinder also returns domains outside the scope target.",
				"<domain>":   "Set from the scope target.",
			},
			Limitation: "Assetfinder has no options. It always returns subdomains of the scope target only.",
		},
		WildcardTool{
			Key: "gau", Name: "GAU", Step: 4, Phase: "Subdomain discovery",
			Container: "ars0n-framework-v2-gau-1", Binary: "gau",
			Invocation: "ExecuteAndParseGauScan",
			Version:    "2.2.4",
			Groups:     gauWildcardGroups, Options: gauWildcardOptions, OwnedFlags: gauWildcardOwned,
		},
		WildcardTool{
			Key: "ctl", Name: "Certificate Transparency", Step: 5, Phase: "Subdomain discovery",
			Invocation: "ExecuteAndParseCTLScan",
			Groups:     ctlWildcardGroups, Options: ctlWildcardOptions, OwnedFlags: ctlWildcardOwned,
			Limitation: "Reads public certificate logs from crt.sh and Cert Spotter. The target itself is not contacted.",
		},
		WildcardTool{
			Key: "subfinder", Name: "Subfinder", Step: 6, Phase: "Subdomain discovery",
			// The option vocabulary below was MEASURED ON v2.14.0; the image now builds v2.17.0 from source
			// at c97f2580 (docker/subfinder/Dockerfile asserts the commit). subfinderSources was re-checked
			// with `subfinder -ls` on v2.17.0: every listed source still exists (see its comment).
			Container: "ars0n-framework-v2-subfinder-1", Binary: "subfinder", Version: "v2.17.0",
			Invocation: "ExecuteAndParseSubfinderScan",
			Groups:     subfinderWildcardGroups, Options: subfinderWildcardOptions, OwnedFlags: subfinderWildcardOwned,
			Notes: "Sources that need an API key are skipped, because no keys are set up for Subfinder.",
		},
		WildcardTool{
			Key: "httpx", Name: "httpx", Step: 8, Phase: "Live web servers",
			Container: "ars0n-framework-v2-httpx-1", Binary: "httpx",
			Invocation: "ExecuteAndParseHttpxScan",
			Groups:     []string{}, Options: map[string]WildcardOptionMeta{}, OwnedFlags: map[string]string{},
			DelegatesTo: "httpx_configs",
			Limitation:  "httpx has its own settings window for ports, speed, filters and headers.",
		},
		WildcardTool{
			Key: "shuffledns", Name: "ShuffleDNS", Step: 9, Phase: "DNS brute force",
			Container: "ars0n-framework-v2-shuffledns-1", Binary: "shuffledns", Version: "v1.2.1",
			Invocation: "ExecuteAndParseShuffleDNSScan",
			Groups:     shuffleDNSWildcardGroups, Options: shuffleDNSWildcardOptions, OwnedFlags: shuffleDNSWildcardOwned,
		},
		WildcardTool{
			Key: "cewl", Name: "CeWL", Step: 10, Phase: "DNS brute force",
			Container: "ars0n-framework-v2-cewl-1", Binary: "ruby /app/cewl.rb", Version: "6.3.1",
			Invocation: "ExecuteAndParseCeWLScan",
			Groups:     cewlWildcardGroups, Options: cewlWildcardOptions, OwnedFlags: cewlWildcardOwned,
			Notes: "Only words of 3 to 20 letters and digits are used, because other words cannot be part of a host name.",
		},
		WildcardTool{
			Key: "gospider", Name: "GoSpider", Step: 11, Phase: "JavaScript and link discovery",
			Container: "ars0n-framework-v2-gospider-1", Binary: "gospider", Version: "v1.1.6",
			Invocation: "executeAndParseGoSpiderScan",
			Groups:     gospiderWildcardGroups, Options: gospiderWildcardOptions, OwnedFlags: gospiderWildcardOwned,
			Notes: "These settings belong to the Wildcard workflow. The URL workflow has its own GoSpider settings.",
		},
		WildcardTool{
			Key: "subdomainizer", Name: "SubDomainizer", Step: 12, Phase: "JavaScript and link discovery",
			Container: "ars0n-framework-v2-subdomainizer-1", Binary: "python3 SubDomainizer.py",
			Version:    "2.1",
			Invocation: "executeAndParseSubdomainizerScan",
			Groups:     subdomainizerWildcardGroups, Options: subdomainizerWildcardOptions, OwnedFlags: subdomainizerWildcardOwned,
		},
		WildcardTool{
			Key: "nuclei-screenshot", Name: "Nuclei Screenshot", Step: 13, Phase: "Evidence capture",
			Container: "ars0n-framework-v2-nuclei-1", Binary: "nuclei -headless", Version: "v3.11.1",
			Invocation: "ExecuteAndParseNucleiScreenshotScan",
			Groups:     screenshotWildcardGroups, Options: screenshotWildcardOptions, OwnedFlags: screenshotWildcardOwned,
		},
		WildcardTool{
			Key: "metadata", Name: "Metadata", Step: 14, Phase: "Evidence capture",
			Container: "ars0n-framework-v2-nuclei-1 and ars0n-framework-v2-katana-1", Binary: "nuclei, katana",
			Invocation: "ExecuteAndParseMetaDataScan",
			Groups:     metadataWildcardGroups, Options: metadataWildcardOptions, OwnedFlags: metadataWildcardOwned,
		},
		WildcardTool{
			Key: "nuclei", Name: "Nuclei", Step: 15, Phase: "Vulnerability scanning",
			Container: "ars0n-framework-v2-nuclei-1", Binary: "nuclei", Version: "v3.11.1",
			Invocation: "executeNucleiScan",
			Groups:     nucleiWildcardGroups, Options: nucleiWildcardOptions, OwnedFlags: nucleiWildcardOwned,
			Limitation: "Speed, time limits, network and browser settings. Templates, severities and targets are chosen in the scan settings.",
		},
	)
}
