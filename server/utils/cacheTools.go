package utils

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// The web cache poisoning and deception scanners.
//
// THESE TWO WORK DIFFERENTLY FROM EVERY OTHER SECTION, and the difference is the whole design here.
//
// dalfox and sqlmap test the input a vector names: you hand them a parameter and they attack it. The
// cache tools do not take a parameter at all. They take a URL, and then discover for themselves
// which inputs the cache does not key on, from their own wordlists (WCVS ships 2917 headers and 6452
// parameters). The vulnerability is not "this parameter is injectable", it is "this URL's cache
// serves one user's response to another".
//
// So the unit of work is a URL, not a vector. Seventy-one vectors sit on far fewer distinct URLs,
// and running a multi-thousand-request cache scan once per vector would repeat the same scan over
// the same URL many times over. DedupeKey collapses them, one scan runs per URL, and the findings
// are attributed back to every vector that shares it. The card reports both numbers, because
// "34 URLs from 71 vectors" is the honest description of what a run will do.
//
// WHAT THE OPERATOR MUST BE TOLD, and the reason cacheDetected is stored per URL: WCVS's entire scan
// is gated on finding a cache first. Measured across repeated runs against a lab whose poisoning is
// real, a run where cachebuster detection failed reported cacheBusterFound=false, an empty cache
// indicator, and NO findings, while succeeding runs found two or three techniques on the same URL. A
// scan that never found a cache is not evidence that the URL is safe, and presenting it as "0
// findings" would say exactly that.

// ---------------------------------------------------------------------------------------------
// Web Cache Vulnerability Scanner
// ---------------------------------------------------------------------------------------------

var wcvsGroups = []string{"Tests", "Detection", "Request", "Wordlists", "Crawling", "Pacing", "Output"}

var wcvsOwned = map[string]string{
	"--url":               "Taken from the attack vector.",
	"-u":                  "Taken from the attack vector.",
	"--generatereport":    "Always on, because the framework reads the findings from it.",
	"-gr":                 "Always on, because the framework reads the findings from it.",
	"--generatepath":      "Each URL gets its own report file.",
	"-gp":                 "Each URL gets its own report file.",
	"--nocolor":           "Always on, so the stored output stays readable.",
	"-nc":                 "Always on, so the stored output stays readable.",
	"--nostatusline":      "Always on, so the stored output stays readable.",
	"-ns":                 "Always on, so the stored output stays readable.",
	"--generatecompleted": "The framework keeps track of the finished URLs.",
	"--generatelog":       "The framework stores the output itself.",
}

var wcvsOptions = map[string]VectorOptionMeta{
	// Tests
	"onlytest": {Kind: "csv", Group: "Tests", Label: "Run only these tests", Flag: "--onlytest",
		Choices: []string{"deception", "cookies", "css", "forwarding", "smuggling", "dos", "headers",
			"parameters", "fatget", "cloaking", "splitting", "pollution", "encoding"},
		Placeholder: "all"},
	"skiptest": {Kind: "csv", Group: "Tests", Label: "Leave out these tests", Flag: "--skiptest",
		Choices: []string{"deception", "cookies", "css", "forwarding", "smuggling", "dos", "headers",
			"parameters", "fatget", "cloaking", "splitting", "pollution", "encoding"},
		Placeholder: "none", Help: "The tests dos and smuggling can disturb a cache or a web server. Leave them out for a fragile target."},

	// Detection
	"force": {Kind: "bool", Group: "Detection", Label: "Test without a cache too", Flag: "--force",
		Placeholder: "off", Help: "Otherwise a URL is skipped if no cache is found."},
	"cacheheader":             {Kind: "string", Group: "Detection", Label: "Cache header", Flag: "--cacheheader", Placeholder: "found automatically", Help: "The response header that shows a cache hit."},
	"cachebuster":             {Kind: "string", Group: "Detection", Label: "Name of the cachebuster parameter", Flag: "--cachebuster", Placeholder: "cbwcvs", Help: "The parameter that keeps a test away from other visitors."},
	"reasontypes":             {Kind: "csv", Group: "Detection", Label: "What counts as poisoned", Flag: "--reasontypes", Choices: []string{"body", "header", "status", "length"}, Placeholder: "body,header,status,length", Help: "Leave out status if the target is slow or limits requests. An error answer is otherwise reported as a finding."},
	"ignorestatus":            {Kind: "string", Group: "Detection", Label: "Ignore this status code", Flag: "--ignorestatus"},
	"contentlengthdifference": {Kind: "int", Group: "Detection", Label: "Change in page size that counts", Flag: "--contentlengthdifference", Placeholder: "5000 bytes", Help: "0 turns this check off. A low value gives more false results."},
	"hitmissdifference":       {Kind: "int", Group: "Detection", Label: "Time between cache hit and miss", Flag: "--hitmissdifference", Placeholder: "30 milliseconds", Help: "A smaller difference counts as no cache."},
	"skiptimebased":           {Kind: "bool", Group: "Detection", Label: "Do not use time to find a cache", Flag: "--skiptimebased", Placeholder: "off"},
	"skipwordlistcachbuster":  {Kind: "bool", Group: "Detection", Label: "Try only the standard cachebuster", Flag: "--skipwordlistcachbuster", Placeholder: "off", Help: "Faster, but a cache can be missed."},

	// Request
	"setheaders":         {Kind: "string", Group: "Request", Label: "Headers", Flag: "--setheaders", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request."},
	"setcookies":         {Kind: "string", Group: "Request", Label: "Cookies", Flag: "--setcookies", Repeatable: true, Placeholder: "name=value", Help: "Sent with every request."},
	"setparameters":      {Kind: "string", Group: "Request", Label: "Query parameters", Flag: "--setparameters", Repeatable: true, Placeholder: "name=value", Help: "Sent with every request."},
	"setbody":            {Kind: "string", Group: "Request", Label: "Body", Flag: "--setbody"},
	"post":               {Kind: "bool", Group: "Request", Label: "Use POST", Flag: "--post", Placeholder: "from the vector"},
	"contenttype":        {Kind: "string", Group: "Request", Label: "Content type", Flag: "--contenttype", Placeholder: "application/x-www-form-urlencoded"},
	"declineCookies":     {Kind: "bool", Group: "Request", Label: "Ignore cookies from the target", Flag: "--declineCookies"},
	"usehttp":            {Kind: "bool", Group: "Request", Label: "Use HTTP for URLs without a protocol", Flag: "--usehttp"},
	"useragentchrome":    {Kind: "bool", Group: "Request", Label: "Use the Chrome user agent", Flag: "--useragentchrome", Placeholder: "off", Help: "The own user agent of the scanner is blocked by some web application firewalls."},
	"parameterseparator": {Kind: "string", Group: "Request", Label: "Character between parameters", Flag: "--parameterseparator", Placeholder: "&"},
	"useproxy":           {Kind: "bool", Group: "Request", Label: "Use the proxy", Flag: "--useproxy", Placeholder: "off"},
	"proxyurl":           {Kind: "string", Group: "Request", Label: "Proxy", Flag: "--proxyurl", Placeholder: "http://127.0.0.1:8080", Help: "Used if \"Use the proxy\" is on. Use an address the scanner container can reach."},

	// Wordlists
	"headerwordlist":    {Kind: "path", Group: "Wordlists", Label: "Header word list", Flag: "--headerwordlist", Placeholder: "the built-in list", Help: "Custom headers seen on this target are added. " + wordlistFolderHelp},
	"parameterwordlist": {Kind: "path", Group: "Wordlists", Label: "Parameter word list", Flag: "--parameterwordlist", Placeholder: "the built-in list", Help: "Parameters found on this target are added. " + wordlistFolderHelp},

	// Crawling
	"recursivity": {Kind: "int", Group: "Crawling", Label: "Depth for following links", Flag: "--recursivity", Placeholder: "0", Help: "0 tests only the known URLs, which the crawlers have already found."},
	"reclimit":    {Kind: "int", Group: "Crawling", Label: "Most links to follow", Flag: "--reclimit", Placeholder: "no limit"},
	"recinclude":  {Kind: "string", Group: "Crawling", Label: "Follow only links with", Flag: "--recinclude", Placeholder: ".js .css"},
	"recdomains":  {Kind: "string", Group: "Crawling", Label: "Other domains to follow", Flag: "--recdomains"},

	// Pacing
	"threads": {Kind: "int", Group: "Pacing", Label: "Requests at the same time", Flag: "--threads", Placeholder: "20"},
	"reqrate": {Kind: "float", Group: "Pacing", Label: "Requests per second", Flag: "--reqrate", Placeholder: "no limit"},
	"timeout": {Kind: "int", Group: "Pacing", Label: "Request timeout", Flag: "--timeout", Placeholder: "15 seconds"},

	// Output
	"verbosity":  {Kind: "enum", Group: "Output", Label: "Detail of the output", Flag: "--verbosity", Choices: []string{"0", "1", "2"}, Placeholder: "1"},
	"escapejson": {Kind: "bool", Group: "Output", Label: "Escape HTML in the report", Flag: "--escapejson"},
}

// ---------------------------------------------------------------------------------------------
// CacheBoom
// ---------------------------------------------------------------------------------------------

var cacheBoomGroups = []string{"Scan", "Request"}

var cacheBoomOwned = map[string]string{
	"-u":            "Taken from the attack vector.",
	"--url":         "Taken from the attack vector.",
	"-l":            "Each run tests one URL.",
	"--list":        "Each run tests one URL.",
	"-r":            "Taken from the attack vector.",
	"--raw_request": "Taken from the attack vector.",
	"-m":            "Both modes run for every URL.",
	"--mode":        "Both modes run for every URL.",
	"-o":            "Each URL gets its own report file.",
	"--output":      "Each URL gets its own report file.",
	"-s":            "Always on, so the stored output stays readable.",
	"--silent":      "Always on, so the stored output stays readable.",
}

var cacheBoomOptions = map[string]VectorOptionMeta{
	"thread": {Kind: "int", Group: "Scan", Label: "Requests at the same time", Flag: "-t", Placeholder: "10", Help: "A lower value also makes the scan pause longer between requests."},
	"cookie": {Kind: "string", Group: "Request", Label: "Cookies", Flag: "-c", Placeholder: "name=value; name2=value2", Help: "Sent with every request."},
}

// ---------------------------------------------------------------------------------------------

func init() {
	registerVectorTools(
		VectorTool{
			Key: "wcvs", Name: "Web Cache Vulnerability Scanner", Category: "cache",
			Binary: "wcvs", Container: "ars0n-framework-v2-wcvs-1",
			Groups: wcvsGroups, Options: wcvsOptions, OwnedFlags: wcvsOwned,
			// Every vector sits on a URL, and a URL is what a cache scan takes, so nothing is skipped
			// for being the wrong insertion point. What varies is how many DISTINCT scans result.
			InsertionPoints: VectorHTTPInsertionPoints,
			UsesReportFile:  true,
			DedupeKey:       VectorInput.templatedBaseURL,
			Compose:         ComposeWCVS,
			Parse:           parseWCVSReport,
			Incomplete:      wcvsIncomplete,
			Timeout:         45 * time.Minute,
			// No blinding map. skiptest narrows which techniques run, which is a legitimate choice and
			// is already visible as the setting itself; it does not silently remove an insertion point
			// the way dalfox's skipReflectionPath does. The thing that DOES make a WCVS run report
			// nothing is failing to find a cache, and that is recorded per URL rather than guessed at
			// from settings.
			Limitation: "The scanner tests each URL once, also when several vectors share it.",
		},
		VectorTool{
			Key: "cacheboom", Name: "CacheBoom", Category: "cache",
			Binary: "python", Container: "ars0n-framework-v2-cacheboom-1",
			Groups: cacheBoomGroups, Options: cacheBoomOptions, OwnedFlags: cacheBoomOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			DedupeKey:       VectorInput.templatedBaseURL,
			// -m is required and takes one mode, so covering deception and poisoning means two runs.
			Runs:    []string{"cd", "cp"},
			Compose: ComposeCacheBoom,
			Parse:   parseCacheBoomOutput,
			// What it proved before a time limit counts. A run that printed no conclusion does not.
			Incomplete: cacheBoomIncomplete,
			// Three minutes, not thirty. CacheBoom's work is BOUNDED: about 120 probes for deception and
			// 17 headers for poisoning, paced at one request per 1/threads of a second.
			Timeout:    3 * time.Minute,
			Limitation: "CacheBoom tests 17 headers and web cache deception. A header finding means that the value shows up on the page, so check by hand that it is really stored in the cache. Host names without a dot are not tested.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}{"cache", "Web Cache Poisoning & Deception"})
}

// cacheURLKey is the URL both cache tools are given: scheme, host and path. Vectors are grouped into
// one scan by the same three with the path as stored, so /users/{id} is one scan whichever id was
// observed.
//
// The query string is deliberately EXCLUDED. /search?q=a and /search?q=b are one endpoint behind one
// cache, and both tools append their own cachebuster anyway, so keying on the query would run the
// same scan once per recorded parameter value and multiply a thousand-request scan by however many
// times the crawler happened to see that page.
func cacheURLKey(v VectorInput) string {
	parsed, err := url.Parse(v.TargetURL())
	if err != nil {
		return v.TargetURL()
	}
	path := parsed.Path
	if path == "" {
		path = "/"
	}
	return parsed.Scheme + "://" + parsed.Host + path
}

// cacheCredentials is the session a cache scan carries: the stored one, or the tool's own Cookies
// setting alone when that is filled in, so a scan never mixes two sessions. Both tools have their own
// names for these settings, which is why they are passed in.
func cacheCredentials(tool string, v VectorInput, settings map[string]any, cookieSetting, headerSetting string) (cmdiCredentials, []string) {
	if strings.TrimSpace(strings.Join(settingValues(settings[cookieSetting]), "")) != "" {
		own := cmdiCredentials{Sources: []string{"your Cookies setting"}}
		return own, cmdiCredentialWarnings(tool, own)
	}
	creds := cmdiCredentialsFor(v, map[string]any{"headers": settings[headerSetting]}, "")
	// Neither tool reads an asterisk as a marker.
	creds.Marked = nil
	return creds, cmdiCredentialWarnings(tool, creds)
}

// ComposeWCVS builds the WCVS argv for one URL.
func ComposeWCVS(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("wcvs")
	var warnings []string

	args := []string{"-u", cacheURLKey(v)}

	// A POST-only endpoint is scanned as POST, or every request 405s and the scan reports no cache.
	if strings.EqualFold(v.Method, "POST") {
		args = append(args, "--post")
		if v.Body != "" {
			args = append(args, "--setbody", v.Body)
		}
		if v.ContentType != "" {
			args = append(args, "--contenttype", v.ContentType)
		}
	}

	args = append(args, composeVectorSettings(tool, settings, "", nil, &warnings)...)

	creds, said := cacheCredentials(tool.Name, v, settings, "setcookies", "setheaders")
	warnings = append(warnings, said...)
	for _, cookie := range creds.Cookies {
		args = append(args, "--setcookies", cookie)
	}
	for _, header := range creds.Headers {
		args = append(args, "--setheaders", header)
	}

	// The combined wordlists, but only where the operator has not named one of their own. A wordlist
	// they chose deliberately must not be silently swapped for ours.
	if stringifySetting(settings["headerwordlist"]) == "" {
		args = append(args, "--headerwordlist", wcvsCombinedHeaderPath)
	}
	if stringifySetting(settings["parameterwordlist"]) == "" {
		args = append(args, "--parameterwordlist", wcvsCombinedParamPath)
	}

	// Framework owned, appended last so a stored setting cannot displace them.
	args = append(args,
		"--generatereport",
		"--generatepath", reportPath,
		"--nocolor",
		"--nostatusline",
	)
	return args, warnings
}

// wcvsLists moves repeated headers, cookies and parameters to files. WCVS keeps only the last one when a
// flag comes more than once. files holds the content by path.
func wcvsLists(args []string, reportPath string) (out []string, files map[string]string) {
	files = map[string]string{}
	for _, flag := range []string{"--setheaders", "--setcookies", "--setparameters"} {
		var values, rest []string
		for i := 0; i < len(args); i++ {
			if args[i] == flag && i+1 < len(args) {
				values = append(values, args[i+1])
				i++
			} else {
				rest = append(rest, args[i])
			}
		}
		if len(values) < 2 {
			continue
		}
		path := reportPath + "." + strings.TrimPrefix(flag, "--")
		files[path] = strings.Join(values, "\n") + "\n"
		args = append(rest, flag, "file:"+path)
	}
	return args, files
}

func writeWCVSLists(ctx context.Context, container string, args []string, reportPath string) ([]string, error) {
	args, files := wcvsLists(args, reportPath)
	for path, content := range files {
		if err := writeContainerFile(ctx, container, path, content); err != nil {
			return nil, fmt.Errorf("its headers could not be written: %w", err)
		}
	}
	return args, nil
}

// ComposeCacheBoom builds the CacheBoom argv for one URL and one mode.
func ComposeCacheBoom(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("cacheboom")
	var warnings []string

	mode := v.Run
	if mode == "" {
		mode = "cp"
	}

	// -u UNBUFFERED, and this is load bearing rather than tidiness.
	//
	// Python block-buffers stdout when it is a pipe rather than a terminal, and a run stopped at its
	// time limit never flushes, so everything it printed dies in the buffer. Measured on a target with
	// a real deception bug: 0 bytes captured buffered, 1570 bytes and five findings with -u. Its
	// findings only exist on stdout.
	args := []string{"-u", "/opt/CacheBoom/cacheboom.py", "-u", cacheURLKey(v), "-m", mode}
	args = append(args, composeVectorSettings(tool, settings, "", nil, &warnings)...)
	creds, said := cacheCredentials(tool.Name, v, settings, "cookie", "")
	if len(creds.Cookies) > 0 {
		args = append(args, "-c", strings.Join(creds.Cookies, "; "))
	}
	if len(creds.Headers) > 0 {
		if len(creds.Cookies) == 0 {
			said = nil
		}
		said = append(said, "CacheBoom can only send cookies, so the stored credential headers were not "+
			"sent. Use the Web Cache Vulnerability Scanner for pages that need them.")
	}
	warnings = append(warnings, said...)
	args = append(args, "-s")

	// -o is only wired up for the poisoning mode: scanner.py calls scan_cd WITHOUT the output
	// argument, so a deception run writes no file and its findings exist only on stdout. Passing it
	// anyway for cd would create an empty file and make an empty report look like a completed one.
	if mode == "cp" {
		args = append(args, "-o", reportPath)
	}
	return args, warnings
}

// TargetCacheWordlists returns the header and parameter names this target was actually seen using.
//
// WCVS ships 2917 generic header names and 6452 parameter names, and a real application's own
// inputs are not in either list. On the reference target the vectors name x-sd-sessid, tp_host and
// loaderVer; none of those appears in a generic wordlist, and an unkeyed input the scanner never
// sends is an unkeyed input the scanner never finds.
//
// The framework's names are APPENDED to the tool's own list rather than replacing it, because the
// generic list is what catches the infrastructure headers (x-forwarded-host and friends) that cause
// most real poisoning, and the discovered names are what catch the application-specific ones.
func TargetCacheWordlists(vectors []vectorRow) (headers, parameters []string) {
	seenHeader, seenParam := map[string]bool{}, map[string]bool{}
	for _, v := range vectors {
		for _, name := range v.Parameters {
			name = strings.TrimSpace(name)
			if name == "" || strings.Contains(name, "{") {
				continue
			}
			switch v.InsertionPoint {
			case "header":
				if key := strings.ToLower(name); !seenHeader[key] {
					seenHeader[key] = true
					headers = append(headers, key)
				}
			case "query", "body":
				if !seenParam[name] {
					seenParam[name] = true
					parameters = append(parameters, name)
				}
			}
		}
	}
	sort.Strings(headers)
	sort.Strings(parameters)
	return headers, parameters
}

// Where the discovered wordlists are written inside the WCVS container. Fixed paths rather than per
// scan: they are rewritten at the start of every run, and a stale file from a previous target would
// be worse than none.
const (
	wcvsHeaderWordlistPath = "/tmp/wcvs-discovered-headers.txt"
	wcvsParamWordlistPath  = "/tmp/wcvs-discovered-parameters.txt"
	// WCVS's own lists, as installed by its Dockerfile.
	wcvsShippedHeaderPath = "/opt/wcvs/wordlists/headers"
	wcvsShippedParamPath  = "/opt/wcvs/wordlists/parameters"
	// The two concatenated and de-duplicated. This is what a scan is actually given.
	wcvsCombinedHeaderPath = "/tmp/wcvs-headers.txt"
	wcvsCombinedParamPath  = "/tmp/wcvs-parameters.txt"
)
