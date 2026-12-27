package utils

import (
	"strings"
	"time"
)

// The request smuggling and desync section: smugglex and http2smugl.
//
// This section differs from every other one in what it tests. XSS, SQL injection and file inclusion
// all put a payload into a NAMED INPUT: a query parameter, a cookie, a header value. Request
// smuggling is not in any input. It is a disagreement between the front-end and the back-end about
// where one request ends and the next begins, so the thing under test is the URL and the server
// chain behind it, not a parameter.
//
// That is why both tools take a URL and neither takes a parameter name, and why every vector on a
// given URL collapses to a single scan. It is also why the eligibility report for this section reads
// differently: a vector is not refused for its insertion point, it is folded into the URL scan.

var smugglexGroups = []string{"Checks", "Request", "TLS", "Detection", "Exploitation", "Output"}

// The seven checks, each its own switch rather than a free-text list.
//
// Measured, and the reason this is not a string field: an unrecognised name in -c makes smugglex
// scan NOTHING and exit 0 reporting "smuggling found 0 vulnerabilities" in 0.000 seconds. So does an
// empty -c. A typo would therefore read as a clean result for a target that was never probed. With
// one switch per check the framework can only ever emit names it has verified exist.
var smugglexChecks = []struct {
	Key   string
	Flag  string
	Label string
	Help  string
}{
	{"clTe", "cl-te", "CL.TE", "The front end reads Content-Length and the back end Transfer-Encoding."},
	{"teCl", "te-cl", "TE.CL", "The front end reads Transfer-Encoding and the back end Content-Length."},
	{"teTe", "te-te", "TE.TE", "Unusual Transfer-Encoding headers that only one of the two accepts."},
	{"clEdge", "cl-edge", "Unusual Content-Length", "Repeated, padded and invalid Content-Length headers."},
	{"h2", "h2", "HTTP/2", ""},
	{"h2c", "h2c", "Upgrade to HTTP/2 without TLS (h2c)", ""},
	{"h2Downgrade", "h2-downgrade", "HTTP/2 to HTTP/1.1", "Only for HTTPS sites."},
}

// The five exploitation modules, switches for the same reason the checks are.
var smugglexExploits = []struct {
	Key  string
	Flag string
}{
	{"exploitLocalhost", "localhost-access"},
	{"exploitPathFuzz", "path-fuzz"},
	{"exploitSmuggle", "smuggle"},
	{"exploitCapture", "capture"},
	{"exploitReveal", "reveal"},
}

var smugglexOptions = map[string]VectorOptionMeta{
	"method":  {Kind: "string", Group: "Request", Label: "Method", Flag: "-m", Placeholder: "POST"},
	"timeout": {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "-t", Placeholder: "10 seconds", Help: "Many checks wait for a timeout, so a higher value makes the scan much slower."},
	"headers": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request."},
	"vhost":   {Kind: "string", Group: "Request", Label: "Host header", Flag: "--vhost", Placeholder: "from the URL"},
	"cookies": {Kind: "bool", Group: "Request", Label: "Use cookies from the target", Flag: "--cookies", Placeholder: "off",
		Help: "Asks for the page once and sends the cookies it sets with each test."},
	"delay":       {Kind: "int", Group: "Request", Label: "Pause between requests", Flag: "-d", Placeholder: "0 milliseconds"},
	"concurrency": {Kind: "int", Group: "Request", Label: "URLs at the same time", Flag: "-j", Placeholder: "1"},
	"proxy":       {Kind: "string", Group: "Request", Label: "HTTP proxy URL", Flag: "-x", Placeholder: "http://127.0.0.1:8080", Help: "Use an address the smugglex container can reach."},

	"exitFirst":   {Kind: "bool", Group: "Detection", Label: "Stop at the first finding", Flag: "-1", Placeholder: "off"},
	"fingerprint": {Kind: "bool", Group: "Detection", Label: "Identify the proxy first", Flag: "--fingerprint", Placeholder: "off"},
	"fuzz": {Kind: "bool", Group: "Detection", Label: "Also try changed payloads", Flag: "--fuzz", Placeholder: "off",
		Help: "Sends more requests."},
	"fuzzSeed":      {Kind: "int", Group: "Detection", Label: "Start number for changed payloads", Flag: "--fuzz-seed", Placeholder: "42", Help: "The same number gives the same payloads."},
	"maxPayloads":   {Kind: "int", Group: "Detection", Label: "Most payloads for each check", Flag: "--max-payloads", Placeholder: "no limit"},
	"baselineCount": {Kind: "int", Group: "Detection", Label: "Normal requests for comparison", Flag: "--baseline-count", Placeholder: "3", Help: "More makes the time comparison more reliable."},

	"exploitLocalhost": {Kind: "bool", Group: "Exploitation", Label: "Reach internal ports", Help: "Sends hidden requests to ports on the server itself."},
	"exploitPathFuzz":  {Kind: "bool", Group: "Exploitation", Label: "Look for hidden paths", Help: "Sends hidden requests to paths behind the front end."},
	"exploitSmuggle":   {Kind: "bool", Group: "Exploitation", Label: "Send your own hidden request", Help: "Set \"Hidden request\" too."},
	"exploitCapture":   {Kind: "bool", Group: "Exploitation", Label: "Read the answer to a hidden request", Help: "On a live site this can be the answer to another visitor, and it is stored in the results. Turn it on only if you have permission."},
	"exploitReveal":    {Kind: "bool", Group: "Exploitation", Label: "Show a hidden request", Help: "Makes the target show the hidden request in a page that repeats its input."},
	"exploitPorts":     {Kind: "string", Group: "Exploitation", Label: "Internal ports", Flag: "--exploit-ports", Placeholder: "22,80,443,8080,3306"},
	"exploitWordlist":  {Kind: "path", Group: "Exploitation", Label: "List of paths", Flag: "--exploit-wordlist", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},
	"revealEndpoint":   {Kind: "string", Group: "Exploitation", Label: "Page that repeats its input", Flag: "--reveal-endpoint", Placeholder: "the scanned path"},
	"revealParam":      {Kind: "string", Group: "Exploitation", Label: "Parameter that is repeated", Flag: "--reveal-param", Placeholder: "q"},
	"smuggleRequest":   {Kind: "string", Group: "Exploitation", Label: "Hidden request", Flag: "--smuggle-request", Placeholder: "GET /admin HTTP/1.1"},

	// Present only in the git build. A bug bounty target behind an interception proxy, or one whose
	// certificate is simply broken, is otherwise unscannable: without these the TLS handshake fails
	// and every check errors.
	"insecure": {Kind: "bool", Group: "TLS", Label: "Accept invalid certificates", Flag: "-k", Placeholder: "off"},
	"cacert":   {Kind: "path", Group: "TLS", Label: "Own CA certificate", Flag: "--cacert", Placeholder: "/app/wordlists/...", Help: "A PEM file. " + wordlistFolderHelp},

	"verbose": {Kind: "bool", Group: "Output", Label: "Detailed output", Flag: "-V"},
}

var smugglexOwned = map[string]string{
	"-o":                  "Each URL gets its own report file.",
	"--output":            "Each URL gets its own report file.",
	"-f":                  "The framework reads this format.",
	"--format":            "The framework reads this format.",
	"--json":              "The framework reads this format.",
	"--no-color":          "Always on, so the stored output stays readable.",
	"-c":                  "Use the switches instead.",
	"--checks":            "Use the switches instead.",
	"--raw-request":       "Taken from the attack vector.",
	"--raw-request-proto": "Taken from the attack vector.",
	"-e":                  "Use the switches instead.",
	"--exploit":           "Use the switches instead.",
	"-q":                  "Would hide checks that did not run.",
	"--quiet":             "Would hide checks that did not run.",
	"-v":                  "Only prints the version.",
	"--version":           "Only prints the version.",
	"--export-payloads":   "The payloads are stored with each finding.",
}

var http2smuglGroups = []string{"Scan", "Network"}

var http2smuglOptions = map[string]VectorOptionMeta{
	"timeout":   {Kind: "string", Group: "Scan", Label: "Request timeout", Flag: "--timeout", Placeholder: "10s", Help: "With a unit, such as 10s."},
	"threads":   {Kind: "int", Group: "Scan", Label: "Requests at the same time", Flag: "--threads", Placeholder: "100", Help: "Lower it for a fragile target."},
	"tryHttp3":  {Kind: "bool", Group: "Scan", Label: "Also try HTTP/3", Flag: "--try-http3", Placeholder: "off"},
	"verbose":   {Hidden: true, Kind: "bool", Group: "Scan", Label: "Detailed output", Flag: "--verbose"},
	"connectTo": {Kind: "string", Group: "Network", Label: "Connect to this address", Flag: "--connect-to", Placeholder: "10.0.0.1:443", Help: "Use it to test a server behind another host name."},
}

var http2smuglOwned = map[string]string{
	"--csv-log": "The framework reads this format.",
	"--targets": "Each run tests one URL.",
	"-h":        "Only prints help.",
	"--help":    "Only prints help.",
}

func init() {
	registerVectorTools(
		VectorTool{
			Key: "smugglex", Name: "smugglex", Category: "smuggling",
			Binary: "smugglex", Container: "ars0n-framework-v2-smugglex-1",
			Groups: smugglexGroups, Options: smugglexOptionsWithChecks(), OwnedFlags: smugglexOwned,
			// All five, because none of them is what is being tested. Smuggling is a property of the
			// URL and the server chain behind it, so a vector at any insertion point contributes the
			// same thing: its URL. They are folded together by DedupeKey rather than refused.
			InsertionPoints: VectorHTTPInsertionPoints,
			UsesReportFile:  true,
			DedupeKey:       smugglingEndpointKey,
			ScanUnit:        "URL",
			Compose:         ComposeSmugglex,
			Parse:           parseSmugglexReport,
			// One run is seven checks against one URL, each with its own baseline and a socket timeout
			// that defaults to ten seconds. Measured at roughly a minute for a target that answers and
			// up to several when checks hang, which is the interesting case.
			Timeout:    20 * time.Minute,
			Limitation: "smugglex tests each URL once. A result with high confidence and a different answer is worth checking. A result that is only a timeout is often false. Redirects are not followed.",
		},
		VectorTool{
			Key: "http2smugl", Name: "http2smugl", Category: "smuggling",
			Binary: "http2smugl", Container: "ars0n-framework-v2-http2smugl-1",
			Groups: http2smuglGroups, Options: http2smuglOptions, OwnedFlags: http2smuglOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			UsesReportFile:  true,
			DedupeKey:       smugglingEndpointKey,
			ScanUnit:        "URL",
			Compose:         ComposeHTTP2Smugl,
			Parse:           parseHTTP2SmuglReport,
			VectorEligible:  http2smuglEligible,
			// 285 probe combinations per target, each sending up to fourteen requests, at a hundred
			// threads by default.
			Timeout:    25 * time.Minute,
			Limitation: "http2smugl tests how HTTPS sites pass HTTP/2 headers on. A result means that two requests were treated differently, which can also be caused by a firewall. Confirm it by hand.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}{"smuggling", "Request Smuggling & Desync"})
}

// smugglexOptionsWithChecks folds the seven check switches into the vocabulary, so the form is
// generated from one place and the composer cannot drift from what the UI offered.
func smugglexOptionsWithChecks() map[string]VectorOptionMeta {
	out := make(map[string]VectorOptionMeta, len(smugglexOptions)+len(smugglexChecks))
	for key, meta := range smugglexOptions {
		out[key] = meta
	}
	for _, check := range smugglexChecks {
		out[check.Key] = VectorOptionMeta{Kind: "bool", Group: "Checks", Label: check.Label, Help: check.Help}
	}
	return out
}

// http2smuglEligible refuses anything that is not HTTPS.
//
// Measured, and it fails in the worst possible direction: given an http:// URL every one of the 285
// probes errors with `invalid scheme: "http"`, the process exits 0, and the CSV it writes records
// `indistinguishable` for every row. Indistinguishable is what a clean target looks like. So an
// http:// target does not merely fail, it produces a report that reads exactly like a thorough scan
// that found nothing.
func http2smuglEligible(v VectorInput) (bool, string) {
	scheme := strings.ToLower(strings.TrimSpace(v.Scheme))
	if scheme == "https" {
		return true, ""
	}
	if scheme == "" {
		return true, ""
	}
	return false, "http2smugl tests HTTPS sites only."
}

// smugglingEndpointKey collapses every vector that shares an ENDPOINT into one scan.
//
// Deliberately not TargetURL(): that appends each vector's own parameters, so two vectors on /search
// would produce two different keys and the same endpoint would be probed twice over. At 285 probe
// combinations for http2smugl and seven checks with their own baselines for smugglex, that is not
// merely wasteful against our own infrastructure, it is abusive against someone else's.
//
// The path IS kept, rather than folding a whole host into one scan, because the research is explicit
// that this is an endpoint property and not only a host one: different endpoints on one domain are
// routed to different back-ends, and CL.0 in particular tends to live on the dull paths, static
// files and directories that redirect, rather than on the application's own routes.
func smugglingEndpointKey(v VectorInput) string { return v.templatedBaseURL() }

// Nothing is refused by insertion point in this section: the insertion point is not what is tested.
func smugglingSkipReason(string) string { return "" }
