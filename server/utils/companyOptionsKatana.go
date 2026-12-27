package utils

// The Company workflow's option vocabulary, part 4 of 4: katana, the cloud-asset crawl.
//
// WORDING IS DELIBERATELY REUSED FROM THE URL WORKFLOW so an operator never meets two names for one
// flag. Eighteen keys are taken verbatim from katana_url_configs / buildKatanaCommand: rateLimit,
// concurrency, depth, timeout, retry, crawlDurationSeconds, maxResponseSize, jsCrawl, jsluice,
// knownFiles, fieldScope, extensionFilter, ignoreQueryParams, automaticFormFill, headless,
// xhrExtraction, proxy and headers. Where this workflow needed something the URL workflow has no
// counterpart for, the key is new and says so.
//
// FOUR SILENT SCAN-KILLERS WERE REPRODUCED ON THIS CONTAINER, all exit 0 with zero output:
// `-s bogus`, `-fs notafield`, `-cs nomatchxyz` and `-e ".*"`. ExecuteKatanaCompanyScan counts
// a crawl that loaded no page as a failed domain, but the operator still gets no assets. That is why
// strategy, fieldScope, excludeHosts and pageLoadStrategy are FIXED SELECTS and why every regex and DSL
// scope flag is framework-owned. Do not widen any of them to free text.

var katanaCompanyGroups = []string{
	"Crawl Scope & Depth", "Rate & Concurrency", "Timeouts & Retries", "Crawl Sources",
	"Output Filters", "HTTP Behaviour", "Headless Browser",
}

var katanaCompanyOwned = map[string]string{
	"-u":    "The scan covers the domains you selected for this step.",
	"-list": "The scan covers the domains you selected for this step.",
	"-p":    "Each domain is crawled on its own, so there is nothing to run side by side.",

	"-j":         "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-jsonl":     "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-v":         "Only changes what is printed, not what is scanned.",
	"-ob":        "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-omit-body": "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",

	"-o":               "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-ncb":             "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-f":               "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-store-field":     "Writes files inside the container that the framework does not read.",
	"-ot":              "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-output-template": "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-lof":             "Changes the output format or sends the output to a file. The framework reads the normal output, so this stays fixed.",
	"-eof":             "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-sr":              "Writes files inside the container that the framework does not read.",
	"-srd":             "Writes files inside the container that the framework does not read.",
	"-sfd":             "Writes files inside the container that the framework does not read.",

	"-silent": "Only changes what is printed, not what is scanned.",
	"-nc":     "Only changes what is printed, not what is scanned.",
	"-debug":  "Only changes what is printed, not what is scanned.",

	"-cs":              "Use the scope setting instead. A pattern that matches nothing would end the crawl without any page.",
	"-crawl-scope":     "Use the scope setting instead. A pattern that matches nothing would end the crawl without any page.",
	"-cos":             "Use the scope setting instead. A pattern that matches nothing would end the crawl without any page.",
	"-crawl-out-scope": "Use the scope setting instead. A pattern that matches nothing would end the crawl without any page.",
	"-mr":              "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-fr":              "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-mdc":             "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-fdc":             "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-fpt":             "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-pcs":             "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-sdd":             "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-pcsm":            "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-pcsd":            "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-pcst":            "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-pcsn":            "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-em":              "Can hide pages the framework has to read. Use the crawl scope settings instead.",
	"-ns":              "Removes the scope, so the crawl could follow links to any site.",

	"-duc":          "Always on. The tool never checks for updates during a scan.",
	"-up":           "Updates the tool in the middle of a scan.",
	"-resume":       "Needs a file inside the tool's container, which a scan does not provide.",
	"-config":       "Needs a file inside the tool's container, which a scan does not provide.",
	"-fc":           "Needs a file inside the tool's container, which a scan does not provide.",
	"-flc":          "Needs a file inside the tool's container, which a scan does not provide.",
	"-cdd":          "Needs a file inside the tool's container, which a scan does not provide.",
	"-elog":         "Needs a file inside the tool's container, which a scan does not provide.",
	"-hc":           "Prints information and exits without scanning.",
	"-pprof-server": "A tool for the developers of Katana.",
	"-version":      "Prints information and exits without scanning.",
	"-ed":           "Only changes what is printed, not what is scanned.",

	"-sc":            "Use the browser setting instead.",
	"-system-chrome": "Use the browser setting instead.",
	"-cwu":           "The scan always uses the browser in its own container.",
	"-sb":            "The container has no screen to show a browser on.",
	"-show-browser":  "The container has no screen to show a browser on.",
	"-al":            "Signs in with a user name and password. Add a session header under custom headers instead.",
	"-csp":           "Needs an account for a paid service.",
	"-csk":           "Needs an account for a paid service.",

	"-kb":                  "The framework does not store this kind of answer.",
	"-kb-secrets":          "The framework does not store this kind of answer.",
	"-kb-endpoints":        "The framework does not store this kind of answer.",
	"-kb-validate-secrets": "Sends the secrets it finds to other companies to test them.",
}

var katanaCompanyOptions = map[string]CompanyOptionMeta{
	// ----- Crawl Scope & Depth -----
	"depth": {
		Kind: "int", Group: "Crawl Scope & Depth", Label: "Crawl depth",
		Flag: "-d", Provenance: "runner", Min: cfNum(1), Max: cfNum(10),
		Placeholder: "3.",
		Why:         "How many links deep the crawl goes from the first page. Raise it to reach more pages.",
		Danger:      "Every extra level can multiply the number of requests. Known files such as sitemap.xml need a depth of at least 3.",
	},
	"fieldScope": {
		Kind: "enum", Group: "Crawl Scope & Depth", Label: "Crawl scope",
		Choices: []string{"dn", "rdn", "fqdn"}, Flag: "-fs", Provenance: "measured",
		Placeholder: "rdn, everything below the root domain.",
		Why:         "fqdn stays on the exact host you selected. dn follows every host that contains the domain's name.",
	},
	"maxDomainPages": {
		Kind: "int", Group: "Crawl Scope & Depth", Label: "Most pages for each domain",
		Flag: "-mdp", Provenance: "measured", Min: cfNum(1), Max: cfNum(100000),
		Placeholder: "No limit.",
		Why:         "Stops a very large site from using up the whole time.",
		Danger:      "Pages beyond this number are not read.",
	},
	"displayOutOfScope": {
		Kind: "bool", Group: "Crawl Scope & Depth", Label: "List links to other sites",
		Flag: "-do", Provenance: "measured",
		Placeholder: "Off.",
		Why:         "Links to storage buckets, CDNs and other services are outside the crawl, but they are often what this step looks for. The crawl lists them and does not visit them.",
	},
	"excludeHosts": {
		Kind: "list", Group: "Crawl Scope & Depth", Label: "Hosts to leave out",
		Choices: []string{"cdn", "private-ips"}, Flag: "-e", Repeatable: true, Provenance: "measured",
		Placeholder: "Nothing is left out.",
		Why:         "private-ips skips internal addresses that a public name can point to. cdn skips hosts that belong to a CDN.",
	},
	"knownFiles": {
		Kind: "enum", Group: "Crawl Scope & Depth", Label: "Known files",
		Choices: []string{"all", "robotstxt", "sitemapxml"}, Flag: "-kf", Provenance: "unverified",
		Placeholder: "Not crawled.",
		Why:         "Also reads robots.txt and sitemap.xml, which often list pages that no link points to.",
		Danger:      "Needs a crawl depth of at least 3.",
	},
	"pathClimb": {
		Kind: "bool", Group: "Crawl Scope & Depth", Label: "Try parent folders",
		Flag: "-pc", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "For /a/b/c.js it also requests /a/b/ and /a/, where a file listing may be open.",
		Danger:      "Sends several times as many requests.",
	},

	// ----- Rate & Concurrency -----
	"rateLimit": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Rate limit", Unit: "requests/sec",
		Flag: "-rl", Provenance: "runner", Min: cfNum(1), Max: cfNum(1000),
		Placeholder: "10.",
		Why:         "The most requests per second. Lower it for a fragile site.",
		Danger:      "The pause between requests is 1 second by default and slows the crawl down further. Change both to go faster.",
	},
	"rateLimitMinute": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Rate limit per minute", Unit: "requests/min",
		Flag: "-rlm", Provenance: "unverified", Min: cfNum(1), Max: cfNum(60000),
		Placeholder: "No separate limit.",
		Why:         "Use it when a site counts requests per minute.",
	},
	"hostRateLimit": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Rate limit for each host", Unit: "requests/sec",
		Flag: "-hrl", Provenance: "unverified", Min: cfNum(1), Max: cfNum(1000),
		Placeholder: "No separate limit.",
		Why:         "Protects a single server when many names of the company point to it.",
	},
	"hostRateLimitMinute": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Rate limit for each host per minute", Unit: "requests/min",
		Flag: "-hrlm", Provenance: "unverified", Min: cfNum(1), Max: cfNum(60000),
		Placeholder: "No separate limit.",
		Why:         "Use it when a site counts requests per minute.",
	},
	"concurrency": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Pages fetched at the same time",
		Flag: "-c", Provenance: "runner", Min: cfNum(1), Max: cfNum(200),
		Placeholder: "20.",
		Why:         "Raise it for a faster crawl of a strong server. Lower it to be gentle.",
	},
	"delay": {
		Kind: "int", Group: "Rate & Concurrency", Label: "Pause between requests", Unit: "seconds",
		Flag: "-rd", Provenance: "runner", Min: cfNum(0), Max: cfNum(60),
		Placeholder: "1 second.",
		Why:         "Set it to 0 to let the rate limit decide the speed.",
		Danger:      "With a pause of 1 second the crawl sends about one request per second, even when the rate limit is higher.",
	},

	// ----- Timeouts & Retries -----
	"timeout": {
		Kind: "int", Group: "Timeouts & Retries", Label: "Request time limit", Unit: "seconds",
		Flag: "-timeout", Provenance: "runner", Min: cfNum(1), Max: cfNum(600),
		Placeholder: "15 seconds.",
		Why:         "Raise it for slow sites.",
		Danger:      "Katana also waits this long at the end of each domain, so a higher value makes every domain take longer.",
	},
	"retry": {
		Kind: "int", Group: "Timeouts & Retries", Label: "Retries",
		Flag: "-retry", Provenance: "runner", Min: cfNum(0), Max: cfNum(10),
		Placeholder: "3.",
		Why:         "How often a failed request is repeated.",
		Danger:      "Repeating requests puts more load on a site that already limits you.",
	},
	"crawlDurationSeconds": {
		Kind: "int", Group: "Timeouts & Retries", Label: "Time limit for each domain", Unit: "seconds",
		Flag: "-ct", Provenance: "runner", Min: cfNum(10), Max: cfNum(86400),
		Placeholder: "540. Every domain is stopped after 10 minutes, so 600 and more have no use.",
		Why:         "Lower it to spend less time on each domain. A domain that reaches the limit is reported as incomplete, and what was found is added to its earlier results.",
	},
	"timeStable": {
		Kind: "int", Group: "Timeouts & Retries", Label: "Wait until a page is stable", Unit: "seconds",
		Flag: "-time-stable", Provenance: "unverified", Min: cfNum(0), Max: cfNum(60),
		Placeholder: "1 second.",
		Why:         "Raise it for pages that keep loading content. It only matters with the headless browser.",
	},

	// ----- Crawl Sources -----
	"jsCrawl": {
		Kind: "bool", Group: "Crawl Sources", Label: "Read JavaScript files",
		Flag: "-jc", Provenance: "runner",
		Placeholder: "On.",
		Why:         "Looks for addresses in script files. This is where most cloud addresses are found.",
		Danger:      "Turning it off makes the crawl shorter and finds much less.",
	},
	"jsluice": {
		Kind: "bool", Group: "Crawl Sources", Label: "Read JavaScript more thoroughly",
		Flag: "-jsl", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Finds addresses in large, compressed scripts that the normal reader misses.",
		Danger:      "Uses much more memory.",
	},
	"automaticFormFill": {
		Kind: "bool", Group: "Crawl Sources", Label: "Fill in forms",
		Flag: "-aff", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Fills in and submits forms to reach the pages behind them.",
		Danger:      "Submits forms on live sites. That can create records, send mail or place orders.",
	},
	"formExtraction": {
		Kind: "bool", Group: "Crawl Sources", Label: "Forms and fields",
		Flag: "-fx", Provenance: "unverified",

		Why:    "Adds the forms of each page to the output of Katana. This step stores cloud addresses only.",
		Hidden: true},
	"techDetect": {
		Kind: "bool", Group: "Crawl Sources", Label: "Technologies",
		Flag: "-td", Provenance: "unverified",

		Why:    "Adds the technologies of each site to the output of Katana. This step stores cloud addresses only.",
		Hidden: true},
	"xhrExtraction": {
		Kind: "bool", Group: "Crawl Sources", Label: "Background requests",
		Flag: "-xhr", Provenance: "unverified", RequiresKey: "headless",

		Why:    "Adds the requests that a page makes in the background to the output of Katana. This step stores cloud addresses only.",
		Hidden: true},

	// ----- Output Filters -----
	"extensionFilter": {
		Kind: "list", Group: "Output Filters", Label: "File types to leave out",
		Flag: "-ef", Provenance: "measured",
		Placeholder: "The built-in list of Katana.",
		Why:         "Leaves out further file types, such as woff or mp4.",
		Danger:      "Do not add js. Scripts hold many of the cloud addresses this step looks for.",
	},
	"noDefaultExtFilter": {
		Kind: "bool", Group: "Output Filters", Label: "Keep all file types",
		Flag: "-ndef", Provenance: "measured",
		Placeholder: "Off. Katana leaves out common files such as images and fonts.",
		Why:         "Turn it on to see every file, which can double what the crawl finds.",
		Danger:      "Uses more memory. Use it together with leaving out the raw answers.",
	},
	"ignoreQueryParams": {
		Kind: "bool", Group: "Output Filters", Label: "Ignore different parameter values",
		Flag: "-iqp", Provenance: "unverified",
		Placeholder: "Off. /page?id=1 and /page?id=2 are both crawled.",
		Why:         "Crawls a page once for all values of its parameters. Useful on shops and catalogs.",
	},
	"filterSimilar": {
		Kind: "bool", Group: "Output Filters", Label: "Skip similar addresses",
		Flag: "-fsu", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Treats pages such as /users/123 and /users/456 as the same. Useful on sites with very many pages of one kind.",
		Danger:      "Skipped pages are not read.",
	},
	"filterSimilarThreshold": {
		Kind: "int", Group: "Output Filters", Label: "Similar addresses before skipping starts",
		Flag: "-fst", Provenance: "unverified", Min: cfNum(2), Max: cfNum(1000), RequiresKey: "filterSimilar",
		Placeholder: "10.",
		Why:         "Lower it to skip sooner. Only used while similar addresses are skipped.",
	},
	"disableUniqueFilter": {
		Kind: "bool", Group: "Output Filters", Label: "Keep pages with the same content",
		Flag: "-duf", Provenance: "unverified",
		Placeholder: "Off. A page with the same content as an earlier one is left out.",
		Why:         "Turn it on to see every address, even when the pages are the same.",
		Danger:      "Can make the results much longer.",
	},
	"maxResponseSize": {
		Kind: "int", Group: "Output Filters", Label: "Largest page to read", Unit: "bytes",
		Flag: "-mrs", Provenance: "measured", Min: cfNum(65536), Max: cfNum(104857600),
		Placeholder: "4,194,304 bytes (4 MB).",
		Why:         "Raise it for sites with very large scripts. Lower it to use less memory.",
		Danger:      "The rest of a larger file is not read, so cloud addresses in it are missed.",
	},
	"omitRaw": {
		Kind: "bool", Group: "Output Filters", Label: "Leave out the raw answers",
		Flag: "-or", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Uses about half the memory. The results are the same.",
	},

	// ----- HTTP Behaviour -----
	"proxy": {
		Kind: "string", Group: "HTTP Behaviour", Label: "Proxy",
		Flag: "-proxy", Provenance: "unverified",
		Placeholder: "No proxy.",
		Why:         "Sends the crawl through an HTTP or SOCKS5 proxy, such as one that records the traffic.",
		Danger:      "The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, the scan finds nothing.",
	},
	"headers": {
		Kind: "list", Group: "HTTP Behaviour", Label: "Custom headers",
		Flag: "-H", Repeatable: true, Provenance: "runner",
		Placeholder: "None.",
		Why:         "Sent with every request, one per line, such as \"Authorization: Bearer token\". Use it to crawl as a signed in user or to add the header a program asks for.",
		Danger:      "Every selected domain receives these headers, also one that belongs to somebody else. They are stored with this target's settings and visible to anyone who can open them.",
	},
	"disableRedirects": {
		Kind: "bool", Group: "HTTP Behaviour", Label: "Do not follow redirects",
		Flag: "-dr", Provenance: "unverified",
		Placeholder: "Off. Redirects are followed.",
		Why:         "Turn it on to stay on the domain you selected when many of them redirect elsewhere.",
	},
	"strategy": {
		Kind: "enum", Group: "HTTP Behaviour", Label: "Crawl order",
		Choices: []string{"depth-first", "breadth-first"}, Flag: "-s", Provenance: "measured",
		Placeholder: "depth-first.",
		Why:         "breadth-first covers many parts of a large site quickly. depth-first follows one branch to its end first.",
	},
	"tlsImpersonate": {
		Kind: "bool", Group: "HTTP Behaviour", Label: "Change the TLS fingerprint",
		Flag: "-tlsi", Provenance: "unverified",
		Placeholder: "Off.",
		Why:         "Some firewalls recognize a crawler by the way it starts a connection. Try it when a site returns almost nothing.",
	},
	"resolvers": {
		Kind: "list", Group: "HTTP Behaviour", Label: "DNS resolvers",
		Flag: "-r", Provenance: "unverified",
		Placeholder: "The DNS of the container.",
		Why:         "Set your own servers when names resolve differently inside the company's network.",
		Danger:      "If these servers do not answer, the scan finds nothing and still finishes. File names and 127.0.0.1 are refused.",
	},

	// ----- Headless Browser -----
	"headless": {
		Kind: "bool", Group: "Headless Browser", Label: "Headless browser",
		Flag: "-hl", Provenance: "measured",
		Placeholder: "Off. Pages are read without a browser.",
		Why:         "Opens each page in a real browser. Needed for sites that build their pages with JavaScript.",
		Danger:      "Slower and uses much more memory.",
	},
	"hybrid": {
		Kind: "bool", Group: "Headless Browser", Label: "Crawl with and without a browser",
		Flag: "-hh", Provenance: "unverified", RequiresKey: "headless",
		Placeholder: "Off.",
		Why:         "Reads each page both ways, which finds more on sites that use JavaScript only in part. Only used while the headless browser is on.",
		Danger:      "Sends about twice as many requests.",
	},
	"systemChromePath": {
		Kind: "enum", Group: "Headless Browser", Label: "Browser",
		Choices: []string{"/usr/bin/chromium", "/usr/bin/chromium-browser"},
		Flag:    "-scp", Provenance: "measured", RequiresKey: "headless",
		Placeholder: "The browser that Katana picks.",
		Why:         "Both choices start the Chromium that comes with the container. Choose one if the headless browser does not start. Only used while the headless browser is on.",
	},
	"noSandbox": {
		Kind: "bool", Group: "Headless Browser", Label: "Start the browser without a sandbox",
		Flag: "-nos", Provenance: "unverified", RequiresKey: "headless",
		Placeholder: "Off.",
		Why:         "Turn it on if the browser does not start inside the container. Only used while the headless browser is on.",
		Danger:      "The browser is then less protected against harmful pages.",
	},
	"headlessOptions": {
		Kind: "list", Group: "Headless Browser", Label: "Browser start options",
		Flag: "-ho", Repeatable: true, Provenance: "unverified", RequiresKey: "headless",
		Placeholder: "None.",
		Why:         "Extra options for Chromium, such as --disable-dev-shm-usage. Only used while the headless browser is on.",
	},
	"pageLoadStrategy": {
		Kind: "enum", Group: "Headless Browser", Label: "When a page counts as loaded",
		Choices: []string{"heuristic", "load", "domcontentloaded", "networkidle", "none"},
		Flag:    "-pls", Provenance: "unverified", RequiresKey: "headless",
		Placeholder: "heuristic.",
		Why:         "networkidle waits until the page has stopped loading data and finds the most. none does not wait at all. Only used while the headless browser is on.",
	},
	"domWaitTime": {
		Kind: "int", Group: "Headless Browser", Label: "Wait after a page has loaded", Unit: "seconds",
		Flag: "-dwt", Provenance: "unverified", Min: cfNum(0), Max: cfNum(120), RequiresKey: "headless",
		Placeholder: "5 seconds.",
		Why:         "Raise it for sites that build their pages slowly. Only used with the headless browser and the domcontentloaded setting.",
	},
	"noIncognito": {
		Kind: "bool", Group: "Headless Browser", Label: "Keep the browser profile between pages",
		Flag: "-noi", Provenance: "unverified", RequiresKey: "headless",
		Placeholder: "Off. Every page starts with a clean profile.",
		Why:         "Turn it on when a site only works with cookies from an earlier page. Only used while the headless browser is on.",
	},
	"maxFailureCount": {
		Kind: "int", Group: "Headless Browser", Label: "Failed browser actions before stopping",
		Flag: "-mfc", Provenance: "unverified", Min: cfNum(1), Max: cfNum(1000), RequiresKey: "headless",
		Placeholder: "10.",
		Why:         "The crawl ends after this many failures in a row. Only used while the headless browser is on.",
	},
}
