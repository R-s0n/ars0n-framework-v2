package utils

import (
	"time"
)

// The 403 and access control bypass section: nomore403 and Forbidden.
//
// Its targets are not attack vectors. Every other section injects a payload into a named input; a
// 403 bypass has no input to inject into. What is being tested is whether the access control
// decision can be avoided at all, so the targets are the URLs that already answered 401 or 403 to
// something an earlier tool sent, consolidated by bypassTargets.go.
//
// The defining risk here is not silence, it is NOISE. Both tools try dozens of request variations
// per URL and report the ones whose response differs from a baseline, and the commonest difference
// on a real site is not a bypass: it is a WAF, a redirect, or a denial page served with status 200.
// Measured against a decoy that answers 200 to every variation with an "Access Denied" body,
// nomore403 with calibration disabled reported three separate bypasses of it.

var nomore403Groups = []string{"Targets", "Safety", "Techniques", "Request", "Calibration", "Output"}

// bypassWriteOption is the state-changing switch, offered identically by both tools.
//
// It is a bool with a label that says what it does in words rather than in jargon, because the
// consequence of it is rows appearing in the operator's own application. It is off unless it is
// explicitly turned on, and nothing else can turn writing on in its place: bypassCompose.go filters
// the technique switches, the test switches, the forced HTTP method and the operator's own extra
// headers against it.
var bypassWriteOption = VectorOptionMeta{
	Kind: "bool", Group: "Safety",
	Label: bypassWriteWarningLabel, Placeholder: "off",
	Help: "Lets this tool send POST, PUT, PATCH and DELETE requests. They can create, change and " +
		"delete data in the application. Turn it on only if you have permission for that.",
}

// The 23 techniques nomore403 ships, taken from the default list in its own --help. Each is a switch
// so the framework can only ever emit a name the binary accepts.
var nomore403Techniques = []struct {
	Key   string
	Flag  string
	Label string
	Help  string
}{
	{"verbs", "verbs", "HTTP methods", ""},
	{"verbsCase", "verbs-case", "HTTP methods in mixed case", ""},
	{"headers", "headers", "Header injection", "Adds headers such as X-Forwarded-For and X-Original-URL."},
	{"endpaths", "endpaths", "Text after the path", "Adds text such as /. to the end of the path."},
	{"midpaths", "midpaths", "Text inside the path", "Adds text such as /./ in the middle of the path."},
	{"doubleEncoding", "double-encoding", "Double URL encoding", ""},
	{"unicode", "unicode", "Unicode in the path", ""},
	{"httpVersions", "http-versions", "Other HTTP versions", ""},
	{"httpParser", "http-parser", "Unusual request lines", ""},
	{"pathCase", "path-case", "Upper and lower case in the path", ""},
	{"hopByHop", "hop-by-hop", "Hop-by-hop headers", "Asks a proxy to remove headers before the application sees them."},
	{"absoluteUri", "absolute-uri", "Full URL in the request line", ""},
	{"methodOverride", "method-override", "Method override headers", ""},
	{"pathNormalization", "path-normalization", "Path normalization", "Writes the same path in ways that proxies and applications read differently."},
	{"suffixTricks", "suffix-tricks", "Path suffixes", "Adds endings such as .json to the path."},
	{"headerConfusion", "header-confusion", "Path headers", "Names the protected path in headers such as X-Original-URL."},
	{"hostOverride", "host-override", "Host headers", "Sends another host name in headers."},
	{"forwardedTrust", "forwarded-trust", "Forwarded headers", "Sends headers that a trusted proxy would add."},
	{"protoConfusion", "proto-confusion", "Protocol headers", "Tells the application that the request used another protocol."},
	{"ipEncoding", "ip-encoding", "IP address formats", "Writes the trusted address in other formats."},
	{"rawDuplicates", "raw-duplicates", "Repeated headers", ""},
	{"rawAuthority", "raw-authority", "Unusual host values", ""},
	{"rawDesync", "raw-desync", "Request framing", ""},
}

var nomore403Options = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Targets", Label: "URLs to test",
		Placeholder: "https://example.com/admin", Help: "One per line. Only these URLs are tested."},
	"bypassIp":   {Kind: "string", Group: "Request", Label: "IP address in headers", Flag: "-i", Placeholder: "127.0.0.1", Help: "The address the target should believe the request comes from."},
	"httpMethod": {Kind: "string", Group: "Request", Label: "HTTP method", Flag: "-t", Placeholder: "GET", Help: "GET, HEAD, OPTIONS or TRACE. Other methods need state-changing requests to be allowed."},

	// Named extraHeaders, NOT headers, and the rename is load bearing.
	//
	// "headers" is also the key of the Header injection TECHNIQUE, and nomore403OptionsWithTechniques
	// merges the technique switches over this map, so the technique won and this option did not exist.
	// The Config modal therefore had no extra header field for this tool at all, and a session token
	// typed into a stored "headers" setting was read as a bool, found not to be the string "true", and
	// dropped without a word. Every bypass scan this section has ever run was anonymous.
	"extraHeaders": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request."},

	"userAgent":     {Kind: "string", Group: "Request", Label: "User agent", Flag: "-a", Placeholder: "nomore403"},
	"randomAgent":   {Kind: "bool", Group: "Request", Label: "Random user agent", Flag: "--random-agent"},
	"proxy":         {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-x", Placeholder: "http://127.0.0.1:8080", Help: "Use an address the nomore403 container can reach."},
	"delay":         {Kind: "int", Group: "Request", Label: "Pause between requests", Flag: "-d", Placeholder: "0 milliseconds"},
	"hostDelay":     {Kind: "int", Group: "Request", Label: "Shortest pause for each host", Flag: "--host-delay", Help: "In milliseconds."},
	"maxGoroutines": {Kind: "int", Group: "Request", Label: "Requests at the same time", Flag: "-m", Placeholder: "50", Help: "Lower it for a fragile target."},
	"timeout":       {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "--timeout", Placeholder: "6000 milliseconds"},
	"rateLimit":     {Kind: "bool", Group: "Request", Label: "Stop at status code 429", Flag: "-l", Help: "The target answers 429 when it gets too many requests."},
	"retryCount":    {Kind: "int", Group: "Request", Label: "Retries", Flag: "--retry-count", Placeholder: "2"},
	"retryBackoff":  {Kind: "int", Group: "Request", Label: "Pause before a retry", Flag: "--retry-backoff-ms", Placeholder: "500 milliseconds"},

	// The false positive controls, and the reason this section is usable at all.
	"noCalibrate": {Kind: "bool", Group: "Calibration", Label: "Turn off the comparison", Flag: "--no-calibrate", Placeholder: "off",
		Help: "The scan compares each answer with a normal denial to leave out false results. Turn this on only if a bypass you know of is not reported."},
	"strictCalibrate": {Kind: "bool", Group: "Calibration", Label: "Strict comparison", Flag: "--strict-calibrate", Placeholder: "off",
		Help: "Also compares the page content and important headers with the normal denial. Reports less."},
	"statusFilter":      {Kind: "string", Group: "Output", Label: "Only these status codes", Flag: "--status", Placeholder: "200,301"},
	"unique":            {Kind: "bool", Group: "Output", Label: "Report each result once", Flag: "--unique", Placeholder: "off"},
	"topScoreMin":       {Hidden: true, Kind: "int", Group: "Output", Label: "Lowest score for top results", Flag: "--top-score-min", Placeholder: "55"},
	"variationScoreMin": {Hidden: true, Kind: "int", Group: "Output", Label: "Lowest score for other results", Flag: "--variation-score-min", Placeholder: "25"},
	"verbose":           {Kind: "bool", Group: "Output", Label: "Detailed output", Flag: "-v"},
}

var nomore403Owned = map[string]string{
	"-r":         "Not available, because a redirect can lead out of scope.",
	"--redirect": "Not available, because a redirect can lead out of scope.",
	// Verified in the source rather than taken from --help: rawHTTP is declared once and read once,
	// where it appends the string "raw-http" to a list of flag names printed in verbose mode. It
	// gates no technique. raw-duplicates, raw-authority and raw-desync are in the default -k set and
	// run with or without it, so offering this would tell an operator they had enabled something.
	"--raw-http":         "Has no effect in nomore403.",
	"-u":                 "Taken from the list of URLs to test.",
	"--uri":              "Taken from the list of URLs to test.",
	"-o":                 "Each URL gets its own report file.",
	"--output":           "Each URL gets its own report file.",
	"--jsonl":            "The framework reads this format.",
	"--json":             "The framework reads this format.",
	"--no-banner":        "Always on, so the stored output stays readable.",
	"-k":                 "Use the technique switches instead.",
	"--technique":        "Use the technique switches instead.",
	"-f":                 "Points to the payload lists of nomore403.",
	"--folder":           "Points to the payload lists of nomore403.",
	"--request-file":     "Only for request files, which the framework does not use.",
	"--http":             "Only for request files, which the framework does not use.",
	"-p":                 "The framework tests the whole URL.",
	"--payload-position": "The framework tests the whole URL.",
	"--top":              "Only changes the summary on a terminal.",
	"--version":          "Only prints the version.",
}

var forbiddenGroups = []string{"Targets", "Safety", "Tests", "Request", "False positives", "Output"}

// Forbidden's test modes, from its own --help. Switches for the same reason nomore403's are.
var forbiddenTests = []struct {
	Key   string
	Flag  string
	Label string
	Help  string
}{
	{"protocols", "protocols", "HTTP and HTTPS", "Asks for the same page over the other protocol."},
	{"methods", "methods", "HTTP methods", ""},
	{"methodOverrides", "method-overrides", "Method override headers", ""},
	{"schemeOverrides", "scheme-overrides", "Scheme headers", "Tells the application that the request used HTTP or HTTPS."},
	{"portOverrides", "port-overrides", "Port headers", "Tells the application that the request used another port."},
	{"hostOverrides", "host-overrides", "Host headers", "Sends another host name in headers."},
	{"pathOverrides", "path-overrides", "Path headers", "Asks for an open page and names the protected path in headers such as X-Original-URL."},
	{"headers", "headers", "Header injection", "Adds client address headers with IP addresses, host names and URLs."},
	{"ipValues", "ip-values", "IP addresses in headers", ""},
	{"hostValues", "host-values", "Host names in headers", ""},
	{"urlValues", "url-values", "URLs in headers", ""},
	{"paths", "paths", "Path changes", "Adds text before and after the path in every combination. Sends many requests."},
	{"pathsRam", "paths-ram", "Path changes, short list", "Adds the same text before and after the path."},
	{"encodings", "encodings", "URL encoding", "Encodes the host name and the path in different ways."},
	{"basicAuths", "basic-auths", "Basic login", "Tries common user names and passwords. This can lock accounts."},
	{"bearerAuths", "bearer-auths", "Bearer tokens", "Tries empty and invalid tokens."},
	{"redirects", "redirects", "Redirects", "Checks if the application redirects to your callback URL."},
	{"parsers", "parsers", "URL parsing", "Checks if parts of the application read the same URL differently."},
	{"uploads", "uploads", "File uploads", ""},
}

var forbiddenOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Targets", Label: "URLs to test",
		Placeholder: "https://example.com/admin", Help: "One per line. Only these URLs are tested."},
	"force": {Kind: "string", Group: "Request", Label: "HTTP method", Flag: "-f", Placeholder: "GET", Help: "GET, HEAD, OPTIONS or TRACE. Other methods need state-changing requests to be allowed."},

	// extraHeaders rather than headers, for the same reason as nomore403's: "headers" is the key of
	// the Header injection TEST, the test switches are merged over this map, and the option was being
	// clobbered. Forbidden has never carried an operator's session token either.
	"extraHeaders": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true,
		Placeholder: "Name: value", Help: "Sent with every request."},

	"cookies": {Kind: "string", Group: "Request", Label: "Cookies", Flag: "-b", Repeatable: true, Placeholder: "name=value",
		Help: "Sent with every request."},
	"userAgent": {Kind: "string", Group: "Request", Label: "User agent", Flag: "-a", Placeholder: "Forbidden/13.4"},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-x", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the Forbidden container can reach."},
	"requestTimeout":   {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "-rt", Placeholder: "60 seconds"},
	"threads":          {Kind: "int", Group: "Request", Label: "Requests at the same time", Flag: "-th", Placeholder: "5"},
	"sleep":            {Kind: "int", Group: "Request", Label: "Pause before each request", Flag: "-s", Help: "In milliseconds."},
	"ignoreParameters": {Kind: "bool", Group: "Request", Label: "Leave out the query string", Flag: "-ip"},
	"ignoreRequests":   {Kind: "bool", Group: "Request", Label: "Use PycURL", Flag: "-ir", Help: "Sends unusual requests exactly as they are written."},
	"values":           {Kind: "string", Group: "Request", Label: "Header values to test", Flag: "-v", Help: "One value, or a file inside the Forbidden container."},

	// What this setting is FOR, since it produced 28 false findings by being misunderstood.
	//
	// Two of Forbidden's three path override record sets request a URL that is NOT the endpoint under
	// test: one requests this path, and one requests the site root, both carrying X-Original-URL and
	// its siblings pointed at the endpoint. That is the correct shape for the attack. What makes the
	// result meaningful is comparing it against the ordinary response of the URL that was requested,
	// which is what -l path does, and -l path only covers THIS path. Left unset the framework pins it
	// to the site root so that one filter covers both record sets.
	"path": {Kind: "string", Group: "Request", Label: "Page that everyone can open",
		Flag: "-p", Placeholder: "/", Help: "The path override tests ask for this page. It must answer with a 2xx status."},

	"evil": {Kind: "string", Group: "Request", Label: "Callback URL", Flag: "-e", Placeholder: "https://github.com", Help: "Used in the header, host, redirect and bearer tests. Set a URL you control to see callbacks."},

	// Forbidden's answer to the soft-403 problem, and it is better than most: a regex and a set of
	// content lengths, either of which removes a 200 that is really a denial.
	"ignore": {Kind: "string", Group: "False positives", Label: "Leave out pages that match", Flag: "-i", Placeholder: "Access Denied", Help: "A regex for pages that deny access but answer 200."},
	"contentLengths": {Kind: "string", Group: "False positives", Label: "Leave out these page sizes",
		Flag: "-l", Placeholder: "1934", Help: "In bytes, with commas between them. The size of the normal denial and of the open page are always left out."},
	"statusCodes": {Kind: "string", Group: "False positives", Label: "Status codes to report", Flag: "-sc", Placeholder: "2xx,3xx"},

	"debug": {Kind: "bool", Group: "Output", Label: "Detailed output", Flag: "-dbg"},
}

var forbiddenOwned = map[string]string{
	"-u":           "Taken from the list of URLs to test.",
	"--url":        "Taken from the list of URLs to test.",
	"-t":           "Use the test switches instead.",
	"--tests":      "Use the test switches instead.",
	"-o":           "Each URL gets its own report file.",
	"--out":        "Each URL gets its own report file.",
	"-st":          "The framework reads another format.",
	"--show-table": "The framework reads another format.",
	"-dmp":         "Only lists the tests without running them.",
	"--dump":       "Only lists the tests without running them.",
}

func init() {
	registerVectorTools(
		VectorTool{
			Key: "nomore403", Name: "nomore403", Category: "access-bypass",
			Binary: "nomore403", Container: "ars0n-framework-v2-nomore403-1",
			Groups: nomore403Groups, Options: nomore403OptionsWithTechniques(), OwnedFlags: nomore403Owned,
			InsertionPoints: VectorHTTPInsertionPoints,
			UsesReportFile:  true,
			RowSource:       graphqlRowSource("nomore403"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "URL",
			Compose:         ComposeNomore403,
			Parse:           parseNomore403Report,
			// Measured at eight to eleven seconds for one URL with the default 22 techniques and fifty
			// goroutines, so a few hundred targets is an hour rather than a minute.
			Timeout:    15 * time.Minute,
			Limitation: "nomore403 tries many ways around a 401 or 403 answer and reports the ones that change it. The techniques that can change data are off. Check by hand that a result really shows protected content.",
		},
		VectorTool{
			Key: "forbidden", Name: "Forbidden", Category: "access-bypass",
			Binary: "forbidden", Container: "ars0n-framework-v2-forbidden-1",
			Groups: forbiddenGroups, Options: forbiddenOptionsWithTests(), OwnedFlags: forbiddenOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			UsesReportFile:  true,
			RowSource:       graphqlRowSource("forbidden"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "URL",
			Compose:         ComposeForbidden,
			Parse:           parseForbiddenReport,
			Incomplete:      forbiddenIncomplete,
			Timeout:         20 * time.Minute,
			Limitation:      "Forbidden tries the test groups you choose on each URL. The groups that can change data are off. Check by hand that a result really shows protected content.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}{"access-bypass", "403 & Access Control Bypass"})
}

// The technique and test switches are merged OVER the option map, so any option sharing a key with
// one of them is silently replaced. That is not hypothetical: both tools' "headers" extra-header
// option was lost that way, which is why they are called extraHeaders now, and why
// TestBypassOptionKeysDoNotCollideWithTechniqueKeys exists.
func nomore403OptionsWithTechniques() map[string]VectorOptionMeta {
	out := make(map[string]VectorOptionMeta, len(nomore403Options)+len(nomore403Techniques)+1)
	for key, meta := range nomore403Options {
		out[key] = meta
	}
	for _, technique := range nomore403Techniques {
		help := technique.Help
		if reason := nomore403WritingTechniques[technique.Flag]; reason != "" {
			help = bypassWritesHelp(reason)
		}
		out[technique.Key] = VectorOptionMeta{Kind: "bool", Group: "Techniques",
			Label: technique.Label, Help: help}
	}
	out[bypassWriteSetting] = bypassWriteOption
	return out
}

// bypassWritesHelp explains a technique that can change data on the target.
func bypassWritesHelp(reason string) string {
	return "This can change data on the target: it " + reason + ". It runs only if state-changing " +
		"requests are allowed."
}

func forbiddenOptionsWithTests() map[string]VectorOptionMeta {
	out := make(map[string]VectorOptionMeta, len(forbiddenOptions)+len(forbiddenTests)+1)
	for key, meta := range forbiddenOptions {
		out[key] = meta
	}
	for _, test := range forbiddenTests {
		help := test.Help
		if reason := forbiddenWritingTests[test.Flag]; reason != "" {
			help = bypassWritesHelp(reason)
		}
		out[test.Key] = VectorOptionMeta{Kind: "bool", Group: "Tests", Label: test.Label, Help: help}
	}
	out[bypassWriteSetting] = bypassWriteOption
	return out
}
