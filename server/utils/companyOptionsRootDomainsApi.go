package utils

// The Company workflow's option vocabulary, part 2b of 4: the three remaining Root Domain Discovery
// tools that take an API key - github_recon, shodan_company and censys_company.
//
// github_recon is the ONLY tool in this phase with a real command line, and its real flags are worth
// exposing. The other two are single HTTP requests, and both of them were MEASURED returning HTTP
// 400 with an empty body for any company name containing a space, because neither percent-encodes
// the query string. That is not a setting, it is a defect, and it is recorded in owned_flags so that
// nobody tries to configure their way around it.

// ---------------------------------------------------------------------------------------------
// github_recon  (step 6)  -  gwen001/github-search
// ---------------------------------------------------------------------------------------------

var githubReconCompanyGroups = []string{"Search Seed", "Result Breadth", "Output Shape", "Runtime"}

var githubReconCompanyOwned = map[string]string{
	"-d":                                   "The company name or root domain. Choose which one with the search term setting.",
	"-t":                                   "The token comes from Settings, under API keys.",
	"-s":                                   "Adds lines to the output that the framework would mistake for results.",
	"-v":                                   "Adds lines to the output that the framework would mistake for results.",
	"-h":                                   "Prints information and exits without scanning.",
	"docker exec target container name":    "The scan always runs in the GitHub Recon container.",
	"python3 -u":                           "Fixed, so that the framework receives every line of output.",
	"the argv form of exec.CommandContext": "The company name is always passed as it is, so names with spaces and symbols work.",
}

var githubReconCompanyOptions = map[string]CompanyOptionMeta{
	"searchSeedMode": {
		Kind: "enum", Group: "Search Seed", Label: "Search term",
		Choices: []string{"alphanumericStrip", "companyNameVerbatim", "rootDomainFromScope"}, Provenance: "measured",
		Placeholder: "alphanumericStrip, the company name in lower case with only letters and digits.",
		Why:         "rootDomainFromScope searches for a root domain you already found, which usually gives the best results. companyNameVerbatim uses the name exactly as you entered it.",
		Danger:      "rootDomainFromScope needs at least one consolidated root domain. Without one the scan uses the company name.",
	},
	"extendedNameMatch": {
		Kind: "bool", Group: "Result Breadth", Label: "Also match longer names",
		Flag: "-e", Provenance: "measured",
		Placeholder: "Off. The search looks for the exact name.",
		Why:         "Also finds domains with text before or after the company name, such as example-cdn.net for the name example.",
		Danger:      "A short or common name matches many unrelated domains. Endings with more than five letters are not found this way.",
	},
	"allDomains": {
		Kind: "bool", Group: "Result Breadth", Label: "Collect every domain in matching files",
		Flag: "-a", Provenance: "unverified",
		InertWhenKey: "script", InertWhenValues: []string{"github-subdomains.py"},
		Placeholder: "Off. Only domains that contain the company name are kept.",
		Why:         "Finds related brands and domains with a different name. Use it together with a list of domains to leave out.",
		Danger:      "Also returns many domains that belong to others, such as CDNs and package registries. Check the list before you scan it.",
	},
	"relativeUrls": {
		Kind: "bool", Group: "Result Breadth", Label: "Include relative URLs",
		Flag: "-r", Provenance: "unverified",
		InertWhenKey: "script", InertWhenValues: []string{"github-subdomains.py"},

		Why:    "A relative URL contains no domain, so this does not change the results.",
		Hidden: true},
	"script": {
		Kind: "enum", Group: "Search Seed", Label: "Search script",
		Choices: []string{"github-endpoints.py", "github-subdomains.py"}, Provenance: "measured",
		Placeholder: "github-endpoints.py.",
		Why:         "github-endpoints.py collects URLs from code. github-subdomains.py collects host names only.",
	},
	"maxSearchPages": {
		Kind: "int", Group: "Runtime", Label: "Pages of search results",
		Provenance: "unverified", Min: cfNum(1), Max: cfNum(10),

		Why:    "The search script always reads the first page, which holds up to 100 files.",
		Hidden: true},
	"concurrentFetches": {
		Kind: "int", Group: "Runtime", Label: "Files downloaded at the same time",
		Provenance: "unverified", Min: cfNum(1), Max: cfNum(50),

		Why:    "The search script always downloads 30 files at a time.",
		Hidden: true},
	"searchApiTimeoutSeconds": {
		Kind: "int", Group: "Runtime", Label: "Search time limit", Unit: "seconds",
		Provenance: "unverified", Min: cfNum(1), Max: cfNum(120),

		Why:    "The search script always waits up to 5 seconds for GitHub.",
		Hidden: true},
	"rawFetchTimeoutSeconds": {
		Kind: "int", Group: "Runtime", Label: "Download time limit", Unit: "seconds",
		Provenance: "unverified", Min: cfNum(1), Max: cfNum(120),

		Why:    "The search script always waits up to 5 seconds for a file.",
		Hidden: true},
	"scanTimeoutSeconds": {
		Kind: "int", Group: "Runtime", Label: "Time limit", Unit: "seconds",
		Provenance: "runner", Min: cfNum(30), Max: cfNum(1800),
		Placeholder: "120 seconds.",
		Why:         "The scan is stopped after this time and stores no domains. Raise it for a company with a lot of public code.",
	},
	"excludeDomainSuffixes": {
		Kind: "list", Group: "Output Shape", Label: "Domains to leave out",
		Provenance:  "measured",
		Placeholder: "Nothing is left out.",
		Why:         "Domains that end with one of these entries are not stored. Add names such as github.com that show up in every search.",
	},
	"fileExtensionFilter": {
		Kind: "list", Group: "Output Shape", Label: "Endings that count as file names",
		Provenance:  "measured",
		Placeholder: "About 40 common file endings, such as .js, .md and .zip.",
		Why:         "Entries with these endings are treated as files and not as domains. Remove an ending such as .md or .zip if the company uses it for a domain.",
		Danger:      "A shorter list lets file names into the results.",
	},
	"reduceToRegistrableDomain": {
		Kind: "bool", Group: "Output Shape", Label: "Store root domains only",
		Provenance:  "measured",
		Placeholder: "Off. Names are stored as they appear in the code.",
		Why:         "Stores example.com instead of www.example.com and api.example.com, which keeps the list of root domains short.",
	},
	"failOnZeroDomains": {
		Kind: "bool", Group: "Output Shape", Label: "Report an empty result as an error",
		Provenance:  "measured",
		Placeholder: "Off.",
		Why:         "Shows the scan as failed when it finds no domain. GitHub sometimes limits searches, and the result is then empty.",
		Danger:      "A small company can really have no results. The scan then shows as failed although nothing went wrong.",
	},
}

// ---------------------------------------------------------------------------------------------
// shodan_company  (step 7)
// ---------------------------------------------------------------------------------------------

var shodanCompanyGroups = []string{"Queries", "Pagination & Volume", "Reliability", "Result Handling"}

var shodanCompanyOwned = map[string]string{
	"query= parameter value (the company name)":                "Set from the scope target.",
	"query string percent-encoding":                            "The company name is always encoded, so names with spaces and symbols work.",
	"key= in the query string":                                 "The key comes from Settings, under API keys.",
	"minify=true":                                              "Removes the certificate and page details that the scan reads.",
	"facets=":                                                  "Adds statistics to the answer that the framework does not use.",
	"https://api.shodan.io/shodan/host/search":                 "Fixed, because the framework reads the answer of this address.",
	"the extractRootDomain / isValidDomain hostname validator": "Every result is checked, and entries that are not a valid host name are left out.",
	"shodan_rate_limit / any global Shodan setting":            "The pause between queries is the only speed setting.",
}

var shodanCompanyOptions = map[string]CompanyOptionMeta{
	"enabledQueries": {
		Kind: "list", Group: "Queries", Label: "Searches to run",
		Choices:    []string{"ssl.cert.subject.O", "http.title", "http.html", "org"},
		Provenance: "runner", MinItems: cfNum(1),
		Placeholder: "All four.",
		Why:         "ssl.cert.subject.O is the most precise, because the name comes from a certificate. org finds the owner of the network, which can be a hosting company. http.title and http.html search page text and match many unrelated sites.",
		Danger:      "Every search uses one query credit for each page.",
	},
	"customQueries": {
		Kind: "list", Group: "Queries", Label: "Extra searches",
		Provenance:  "unverified",
		Placeholder: "None.",
		Why:         "Adds your own Shodan searches, such as ssl.cert.subject.CN:\"example.com\" or net:192.0.2.0/24.",
		Danger:      "Every search uses at least one query credit of your monthly allowance.",
	},
	"maxPages": {
		Kind: "int", Group: "Pagination & Volume", Label: "Pages for each search",
		Provenance: "runner", Min: cfNum(1), Max: cfNum(20),
		Placeholder: "1. A page holds up to 100 results.",
		Why:         "Raise it for a large company.",
		Danger:      "Every page of every search uses one query credit of your monthly allowance.",
	},
	"perQueryDelaySeconds": {
		Kind: "float", Group: "Reliability", Label: "Pause between requests", Unit: "seconds",
		Provenance: "runner", Min: cfNum(0), Max: cfNum(60),
		Placeholder: "1 second.",
		Why:         "Shodan allows one request per second. Raise it if you scan several companies at the same time.",
		Danger:      "A shorter pause can end the scan with a rate limit error.",
	},
	"requestTimeoutSeconds": {
		Kind: "int", Group: "Reliability", Label: "Request time limit", Unit: "seconds",
		Provenance: "runner", Min: cfNum(5), Max: cfNum(600),
		Placeholder: "60 seconds.",
		Why:         "Raise it on a slow connection.",
	},
	"retries": {
		Kind: "int", Group: "Reliability", Label: "Retries",
		Provenance: "unverified", Min: cfNum(0), Max: cfNum(10),
		Placeholder: "0.",
		Why:         "How often a search is repeated after a connection or server error. A rate limit error is not repeated.",
	},
	"failWhenAllQueriesFail": {
		Kind: "bool", Group: "Result Handling", Label: "Report an error when every search fails",
		Provenance:  "measured",
		Placeholder: "On.",
		Why:         "Turn it off to store an empty result instead.",
		Danger:      "With it off, a scan that could not reach Shodan looks like a company without results.",
	},
	"treatRateLimitAsError": {
		Kind: "bool", Group: "Result Handling", Label: "Report a rate limit as an error",
		Provenance:  "runner",
		Placeholder: "On.",
		Why:         "When Shodan refuses further requests, the scan ends as failed. Turn it off to store what was found until then.",
		Danger:      "With it off, a partial result looks like a complete one.",
	},
	"publicSuffixAwareRootDomain": {
		Kind: "bool", Group: "Result Handling", Label: "Recognize endings such as co.uk",
		Provenance:  "measured",
		Placeholder: "On.",
		Why:         "Turns www.example.co.uk into example.co.uk.",
		Danger:      "With it off, the result would be co.uk, which is not a domain of the company.",
	},
	"keepFullHostnames": {
		Kind: "bool", Group: "Result Handling", Label: "Store full host names too",
		Provenance:  "runner",
		Placeholder: "Off. Only the root domain is stored.",
		Why:         "Keeps names such as vpn.example.com next to example.com.",
		Danger:      "The list of root domains then also contains subdomains.",
	},
	"excludeHostingSuffixes": {
		Kind: "list", Group: "Result Handling", Label: "Domains to leave out",
		Provenance:  "runner",
		Placeholder: "Nothing is left out.",
		Why:         "Domains that end with one of these entries are not stored. Add hosting names such as amazonaws.com or cloudfront.net.",
	},
	"sourceFields": {
		Kind: "list", Group: "Result Handling", Label: "Where to read names from",
		Choices:    []string{"ssl.cert.subject.CN", "ssl.cert.names", "hostnames", "http.host"},
		Provenance: "runner", MinItems: cfNum(1),
		Placeholder: "All four.",
		Why:         "The two certificate fields are the most reliable. hostnames often holds the name of the hosting company, and http.host the name from a web request.",
	},
}

// ---------------------------------------------------------------------------------------------
// censys_company  (step 8)
// ---------------------------------------------------------------------------------------------

var censysCompanyGroups = []string{"Query", "Pagination & Volume", "Reliability", "Result Handling"}

var censysCompanyOwned = map[string]string{
	"q= parameter value":                                  "Set from the scope target.",
	"query string percent-encoding":                       "The company name is always encoded, so names with spaces and symbols work.",
	"Basic auth app_id / app_secret":                      "The key comes from Settings, under API keys.",
	"Accept: application/json":                            "Fixed, because the framework reads this format.",
	"https://search.censys.io/api/v2/certificates/search": "Fixed, because the framework reads the answer of this address.",
	"per_page above 100":                                  "Censys returns at most 100 results for each page.",
}

var censysCompanyOptions = map[string]CompanyOptionMeta{
	"searchField": {
		Kind: "enum", Group: "Query", Label: "Certificate field to search",
		Choices: []string{
			"parsed.subject.organization", "parsed.subject.organizational_unit",
			"parsed.subject_dn", "parsed.issuer.organization", "names",
		},
		Provenance:  "unverified",
		Placeholder: "parsed.subject.organization, the organization name in the certificate.",
		Why:         "Many companies use free certificates that carry no organization name. If you get no results, try parsed.subject_dn or names.",
		Danger:      "The wider fields can also match other companies.",
	},
	"extraQueryTerms": {
		Kind: "string", Group: "Query", Label: "Extra search terms",
		Provenance:  "unverified",
		Placeholder: "None.",
		Why:         "Added to the search with \"and\". Use it to limit the results, for example to certificates that are still valid.",
		Danger:      "A mistake in the search can give an empty result.",
	},
	"perPage": {
		Kind: "int", Group: "Pagination & Volume", Label: "Results for each page",
		Provenance: "runner", Min: cfNum(1), Max: cfNum(100),
		Placeholder: "100, the most that Censys allows.",
		Why:         "Lower it only for a quick test.",
		Danger:      "Fewer results for each page means that the scan finds less, unless you also read more pages.",
	},
	"maxPages": {
		Kind: "int", Group: "Pagination & Volume", Label: "Pages to read",
		Provenance: "runner", Min: cfNum(1), Max: cfNum(100),
		Placeholder: "1. A page holds up to 100 certificates.",
		Why:         "Raise it for a large company.",
		Danger:      "Every page uses one query of your monthly allowance.",
	},
	"requestTimeoutSeconds": {
		Kind: "int", Group: "Reliability", Label: "Request time limit", Unit: "seconds",
		Provenance: "runner", Min: cfNum(5), Max: cfNum(600),
		Placeholder: "60 seconds for each page.",
		Why:         "Raise it if the scan ends with a time limit error.",
	},
	"retries": {
		Kind: "int", Group: "Reliability", Label: "Retries",
		Provenance: "unverified", Min: cfNum(0), Max: cfNum(10),
		Placeholder: "0.",
		Why:         "How often a request is repeated after a rate limit or server error.",
		Danger:      "Repeated requests can count against your monthly allowance.",
	},
	"retryBackoffSeconds": {
		Kind: "int", Group: "Reliability", Label: "Pause between retries", Unit: "seconds",
		Provenance: "unverified", Min: cfNum(0), Max: cfNum(300), RequiresKey: "retries",
		Placeholder: "No pause.",
		Why:         "Raise it when retries fail with a rate limit error.",
	},
	"rateLimitPerSecond": {
		Kind: "float", Group: "Reliability", Label: "Requests per second",
		Provenance: "unverified", Min: cfNum(0.1), Max: cfNum(10), RequiresKey: "maxPages",
		Placeholder: "No limit.",
		Why:         "Only used when more than one page is read. Lower it if Censys refuses requests.",
	},
	"namesFieldPath": {
		Kind: "enum", Group: "Result Handling", Label: "Where to read names from",
		Choices: []string{"parsed.names", "names", "both"}, Provenance: "unverified",
		Placeholder: "both.",
		Why:         "Censys can return the names in two places. Reading both finds all of them, so there is rarely a reason to change this.",
	},
	"includeSubjectCommonName": {
		Kind: "bool", Group: "Result Handling", Label: "Read the main name of the certificate too",
		Provenance:  "unverified",
		Placeholder: "Off. Only the list of names is read.",
		Why:         "Finds extra names in older certificates.",
	},
	"reduceToRegistrableDomain": {
		Kind: "bool", Group: "Result Handling", Label: "Store root domains only",
		Provenance:  "runner",
		Placeholder: "Off. Names are stored as they appear in the certificate.",
		Why:         "Stores example.com instead of www.example.com and api.example.com, which keeps the list of root domains short.",
	},
	"restrictToScopeSuffixes": {
		Kind: "list", Group: "Result Handling", Label: "Keep only these domains",
		Provenance:  "runner",
		Placeholder: "Everything is kept.",
		Why:         "Stores only names that end with one of these entries. Useful because certificates on shared hosting also list the names of other companies.",
		Danger:      "Names with any other ending are not stored.",
	},
	"failOnZeroDomains": {
		Kind: "bool", Group: "Result Handling", Label: "Report an empty result as an error",
		Provenance:  "unverified",
		Placeholder: "Off.",
		Why:         "Shows the scan as failed when it finds no domain, so that you notice it.",
		Danger:      "A small company can really have no results. The scan then shows as failed although nothing went wrong.",
	},
}
