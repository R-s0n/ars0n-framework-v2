package utils

// The Company workflow's option vocabulary, part 2 of 4: Root Domain Discovery.
//
// crt.sh, SecurityTrails, GitHub Recon, Shodan and Censys. FOUR OF THE FIVE HAVE NO COMMAND LINE:
// they are single HTTP requests made from Go inside the api container, so their options carry no
// Flag and compose no arguments. That is stated on each tool's Limitation rather than left to be
// inferred, because a settings screen that promises a command line it cannot build is worse than one
// that says plainly it is editing runner behaviour.
//
// WHAT THIS PHASE PRODUCES IS PROMOTED TO WILDCARD SCOPE TARGETS. That is why so many options here
// are about precision rather than throughput: a name that reaches the consolidated root-domain list
// can be turned into a subdomain enumeration against somebody else's estate. The measured examples
// are not hypothetical - shodan's two-label reduction turns www.acme.co.uk into "co.uk", and
// github-recon's own diagnostic output yields docs.github.com as a company root domain.

// ---------------------------------------------------------------------------------------------
// ctl_company  (step 4)  -  crt.sh certificate transparency, no API key
// ---------------------------------------------------------------------------------------------

var ctlCompanyGroups = []string{"Query Shape", "Reliability", "Result Filtering", "Results"}

var ctlCompanyOwned = map[string]string{
	"O= parameter value":                      "Set from the scope target.",
	"output=json":                             "Fixed, because the framework reads this format.",
	"url.QueryEscape on the company name":     "The company name is always encoded, so names with spaces and symbols work.",
	"wildcard stripping":                      "A certificate name such as *.example.com is stored as example.com.",
	"lowercasing every name":                  "Names are always stored in lower case, so the same name is never listed twice.",
	"space and comma rejection":               "A certificate name with a space or a comma is not a host name and is left out.",
	"sort.Strings on the result":              "Results are always sorted, so two scans are easy to compare.",
	"the crt.sh error-page string matcher":    "An error page from crt.sh is recognized and reported as a failed scan.",
	"the per-status-code error message block": "Each error from crt.sh is explained in the scan's error text.",
	"ctl_rate_limit":                          "A scan sends only a few requests, so there is no rate to limit.",
	"API key":                                 "crt.sh needs no key.",
}

var ctlCompanyOptions = map[string]CompanyOptionMeta{
	"requestTimeoutSeconds": {
		Kind: "int", Group: "Reliability", Label: "Request time limit", Unit: "seconds",
		Provenance: "runner", Min: cfNum(5), Max: cfNum(600),
		Placeholder: "60 seconds.",
		Why:         "crt.sh is slow for large companies. Raise it if the scan ends with a time limit error.",
	},
	"retries": {
		Kind: "int", Group: "Reliability", Label: "Retries",
		Provenance: "runner", Min: cfNum(0), Max: cfNum(10),
		Placeholder: "2.",
		Why:         "How often a request is repeated when crt.sh is overloaded. Raise it if scans often fail with a server error.",
	},
	"retryBackoffSeconds": {
		Kind: "int", Group: "Reliability", Label: "Pause between retries", Unit: "seconds",
		Provenance: "runner", Min: cfNum(0), Max: cfNum(120), RequiresKey: "retries",
		Placeholder: "3 seconds.",
		Why:         "Gives crt.sh time to recover. A longer pause makes the scan take longer when crt.sh is down.",
	},
	"sendExplicitAcceptEncoding": {
		Kind: "bool", Group: "Reliability", Label: "Ask for a compressed answer",
		Provenance:  "measured",
		Placeholder: "Off.",
		Why:         "Sends the same Accept-Encoding header as a browser. Turn it on only if crt.sh refuses the normal request.",
		Danger:      "The scan can fail to read a compressed answer.",
	},
	"userAgent": {
		Kind: "string", Group: "Reliability", Label: "User-Agent",
		Provenance:  "runner",
		Placeholder: "A Chrome browser.",
		Why:         "Change it if crt.sh starts to refuse the scan.",
	},
	"queryField": {
		Kind: "enum", Group: "Query Shape", Label: "Certificate field to search",
		Choices: []string{"O", "q", "CN", "OU", "identity"}, Provenance: "unverified",
		Placeholder: "O, the organization name in the certificate.",
		Why:         "Many companies use free certificates that carry no organization name. If you get no results, try q, which searches all names.",
		Danger:      "q and identity can also match other companies.",
	},
	"matchMode": {
		Kind: "enum", Group: "Query Shape", Label: "How the company name is compared",
		Choices: []string{"default", "=", "ILIKE", "LIKE", "single", "any"}, Provenance: "unverified",
		Placeholder: "The standard of crt.sh.",
		Why:         "= finds the exact name only. LIKE and ILIKE accept % as a placeholder, and ILIKE also ignores upper and lower case. single and any are further crt.sh modes.",
		Danger:      "A loose comparison finds certificates of other companies too. An exact one misses spellings such as \"Example, Inc.\".",
	},
	"excludeExpired": {
		Kind: "bool", Group: "Query Shape", Label: "Leave out expired certificates",
		Provenance:  "unverified",
		Placeholder: "Off. Expired certificates are included.",
		Why:         "Keeps the results to names that are likely still in use.",
		Danger:      "Expired certificates often name forgotten hosts, which you then do not see.",
	},
	"deduplicate": {
		Kind: "bool", Group: "Query Shape", Label: "Ask crt.sh to remove duplicates",
		Provenance:  "unverified",
		Placeholder: "Off. The framework removes duplicates itself.",
		Why:         "Makes the answer from crt.sh smaller, which can help when a large company runs into the time limit.",
	},
	"includeSanNames": {
		Kind: "bool", Group: "Result Filtering", Label: "Read all names in a certificate",
		Provenance:  "runner",
		Placeholder: "Off. Only the main name of each certificate is read.",
		Why:         "Most certificates list further host names. Turn it on to find many more.",
		Danger:      "Certificates on shared hosting also list the names of other companies. Check the results before you scan them.",
	},
	"dropNamesContainingInc": {
		Kind: "bool", Group: "Result Filtering", Label: "Leave out names that contain \"inc\"",
		Provenance:  "measured",
		Placeholder: "Off.",
		Why:         "Removes entries such as \"Example Inc\" that are company names and not domains. Names with a space or a comma are left out in any case.",
		Danger:      "Also removes real domains that contain these letters, such as province.example.com.",
	},
	"maxTldLength": {
		Kind: "int", Group: "Result Filtering", Label: "Longest top level domain",
		Provenance: "measured", Min: cfNum(2), Max: cfNum(24),
		Placeholder: "24 characters.",
		Why:         "Names with a longer ending are left out. Lower it to remove entries that are not real domains.",
		Danger:      "With a low value such as 6, endings like .technology are lost.",
	},
	"restrictToCompanyTlds": {
		Kind: "list", Group: "Result Filtering", Label: "Top level domains to keep",
		Provenance:  "unverified",
		Placeholder: "Every top level domain is kept.",
		Why:         "Keeps only names with these endings, such as com or de. Useful when other companies have a similar name.",
		Danger:      "Names with any other ending are not stored.",
	},
	"failOnZeroDomains": {
		Kind: "bool", Group: "Results", Label: "Report an empty result as an error",
		Provenance:  "unverified",
		Placeholder: "Off.",
		Why:         "Shows the scan as failed when it finds no domain, so that you notice it.",
		Danger:      "A small company can really have no results. The scan then shows as failed although nothing went wrong.",
	},
	"minResultsWarnThreshold": {
		Kind: "int", Group: "Results", Label: "Warn below this number of domains",
		Provenance: "unverified", Min: cfNum(0), Max: cfNum(1000),
		Placeholder: "No warning.",
		Why:         "Adds a note to the scan when it finds fewer domains than this. The scan still counts as successful.",
	},
	"maxResults": {
		Kind: "int", Group: "Results", Label: "Most domains to store",
		Provenance: "runner", Min: cfNum(100), Max: cfNum(1000000),
		Placeholder: "No limit.",
		Why:         "Set it for a very large company whose results are too long to work with.",
		Danger:      "Domains beyond this number are not stored. The scan notes how many were left out.",
	},
}

// ---------------------------------------------------------------------------------------------
// securitytrails_company  (step 5)
// ---------------------------------------------------------------------------------------------

var securityTrailsCompanyGroups = []string{"Query", "Pagination & Volume", "Reliability", "Result Handling"}

var securityTrailsCompanyOwned = map[string]string{
	"whois_organization= parameter value":            "Set from the scope target.",
	"url.QueryEscape on the company name":            "The company name is always encoded, so names with spaces and symbols work.",
	"APIKEY header":                                  "The key comes from Settings, under API keys.",
	"Accept: application/json":                       "Fixed, because the framework reads this format.",
	"https://api.securitytrails.com/v1/domains/list": "Fixed, because the framework reads the answer of this address.",
	"the FlexibleString decoder on mail_provider":    "The mail provider is read whether SecurityTrails sends one or several.",
	"the epoch-milliseconds to RFC3339 conversion":   "WHOIS dates are always shown as readable dates.",
}

var securityTrailsCompanyOptions = map[string]CompanyOptionMeta{
	"requestMethod": {
		Kind: "enum", Group: "Query", Label: "Request method",
		Choices: []string{"GET", "POST"}, Provenance: "unverified",
		Placeholder: "GET.",
		Why:         "Change it to POST if the results do not match the company.",
	},
	"filterField": {
		Kind: "enum", Group: "Query", Label: "Field to search",
		Choices: []string{"whois_organization", "whois_email", "keyword", "tld", "apex_domain"}, Provenance: "unverified",
		Placeholder: "whois_organization, the organization in the domain's WHOIS record.",
		Why:         "WHOIS records often hide the organization. Try keyword to find the company name in the domain itself.",
		Danger:      "keyword can also match other companies.",
	},
	"includeIps": {
		Kind: "bool", Group: "Query", Label: "Ask for IP addresses",
		Provenance:  "unverified",
		Placeholder: "Off.",
		Why:         "Asks SecurityTrails to add IP addresses to its answer. The framework stores the domains only, so the results do not change.",
		Hidden:      true},
	"fetchAllPages": {
		Kind: "bool", Group: "Pagination & Volume", Label: "Read more than one page",
		Provenance:  "runner",
		Placeholder: "Off. Only the first page is read.",
		Why:         "Turn it on for a company with many domains, and set the highest number of pages below.",
		Danger:      "Every page uses one query of your monthly allowance.",
	},
	"maxPages": {
		Kind: "int", Group: "Pagination & Volume", Label: "Most pages to read",
		Provenance: "unverified", Min: cfNum(1), Max: cfNum(200), RequiresKey: "fetchAllPages",
		Placeholder: "1.",
		Why:         "Only used when reading more than one page is on. Raise it until all domains are covered.",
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
	"storeDomainsAsStrings": {
		Kind: "bool", Group: "Result Handling", Label: "Store domain names only",
		Provenance:  "measured",
		Placeholder: "Off. The provider and WHOIS details are stored too.",
		Why:         "Keeps the stored result small. The results window then shows no provider or WHOIS details.",
	},
	"failOnZeroRecords": {
		Kind: "bool", Group: "Result Handling", Label: "Report an empty result as an error",
		Provenance:  "unverified",
		Placeholder: "Off.",
		Why:         "Shows the scan as failed when it finds no domain, so that you notice it.",
		Danger:      "A small company can really have no results. The scan then shows as failed although nothing went wrong.",
	},
	"minResultsWarnThreshold": {
		Kind: "int", Group: "Result Handling", Label: "Warn below this number of domains",
		Provenance: "unverified", Min: cfNum(0), Max: cfNum(1000),
		Placeholder: "No warning.",
		Why:         "Adds a note to the scan when it finds fewer domains than this. The scan still counts as successful.",
	},
	"requireWhoisMatch": {
		Kind: "bool", Group: "Result Handling", Label: "Keep only domains whose WHOIS names the company",
		Provenance:  "unverified",
		Placeholder: "Off. Every domain that SecurityTrails returns is kept.",
		Why:         "Removes domains of other companies with a similar name.",
		Danger:      "Domains with a hidden WHOIS record are removed too. If no domain has WHOIS data, all of them are kept.",
	},
}
