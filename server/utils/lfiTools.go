package utils

import "time"

// Local file inclusion.
//
// Two tools that work at different granularities, both measured against a PHP target with a real
// `include($_GET['file'])` reachable from four insertion points:
//
//   - LFImap 1.4.x, 46 flags in 7 groups. Takes ONE request and marks where the payload goes with a
//     placeholder, so it maps onto an attack vector directly. Measured: found the inclusion through
//     the query string, the body, a cookie and a custom header.
//   - LFIHunt, whose menu is interactive but which ships scanner.py, an argparse batch scanner that
//     takes a FILE OF URLS. Its checks are path traversal and PHP's own: filter chains, php://input,
//     data://, /proc/self/environ. Measured: found the PHP filter chain and filter wrapper on the same target.
//
// VhostFinder was in this section and is not any more. Its required inputs are an IP address and a
// wordlist of candidate hostnames, so its unit of work is neither a vector nor a URL, and nothing in
// the section actually tested host header INJECTION as opposed to vhost discovery. A card that
// cannot be pointed at an attack vector does not belong beside two that can.

// ---------------------------------------------------------------------------------------------
// LFImap
// ---------------------------------------------------------------------------------------------

var lfimapGroups = []string{"Techniques", "Payloads", "Request", "Wordlists", "Output"}

// THE SAVE TRAP, and it is why nobody could have authenticated LFImap even by hand. -C and -H used
// to be listed here while lfimapOptions ALSO offered them as the Cookies and Headers settings, and
// refusedVectorFlags answers any save that names an option whose flag is owned with a 400
// "framework_owned". So the Config modal drew a Cookies field and a Headers field for LFImap that
// could not be saved, with no symptom beyond the failed request. Between that and the composer
// reading nothing but settings["cookie"], there was no route by which a credential could reach this
// tool at all, which is what 250 anonymous command lines on scan 991aaec6 look like from the inside.
// Fixed the same way it was fixed for SSTImap: composed per vector AND settable, so it is not owned.
var lfimapOwned = map[string]string{
	"-U":            "Taken from the attack vector.",
	"-F":            "Each run tests one attack vector.",
	"-R":            "Taken from the attack vector.",
	"-D":            "Taken from the attack vector.",
	"-M":            "Taken from the attack vector.",
	"--placeholder": "The framework marks the input that is tested.",
	"-nc":           "Always on, so the stored output stays readable.",
	"-x":            "Opens a shell on the target. The scan only looks for the weakness.",
	"--exploit":     "Opens a shell on the target. The scan only looks for the weakness.",
	"--lhost":       "Only for opening a shell, which the framework does not do.",
	"--lport":       "Only for opening a shell, which the framework does not do.",
}

var lfimapOptions = map[string]VectorOptionMeta{
	// Techniques
	"filter":     {Kind: "bool", Group: "Techniques", Label: "PHP filter", Flag: "-f", Placeholder: "php://filter, which reads a file back as base64 and is the highest-signal PHP check", Help: "Reads files through php://filter. The best check for PHP applications."},
	"input":      {Kind: "bool", Group: "Techniques", Label: "PHP input", Flag: "-i", Placeholder: "php://input, which needs the body to be controllable", Help: "Sends code in the request body through php://input. It runs on the target if the input is vulnerable."},
	"dataWrap":   {Kind: "bool", Group: "Techniques", Label: "Data wrapper", Flag: "-d", Placeholder: "data://, which needs allow_url_include", Help: "Sends code through data://. It runs on the target if PHP allows remote includes."},
	"expect":     {Kind: "bool", Group: "Techniques", Label: "Expect wrapper", Flag: "-e", Placeholder: "expect://, which reaches command execution where the extension is loaded", Help: "Runs a command on the target through expect://, if PHP has that extension."},
	"trunc":      {Kind: "bool", Group: "Techniques", Label: "Path traversal", Flag: "-t", Placeholder: "the wordlist walk, and the only technique here that is not PHP specific", Help: "Tries one path from the word list with each request. Works for every language, not only PHP."},
	"rfi":        {Kind: "bool", Group: "Techniques", Label: "Remote file inclusion", Flag: "-r", Placeholder: "off", Help: "Makes the target load a file from your callback host. Set the callback host first."},
	"cmd":        {Kind: "bool", Group: "Techniques", Label: "Command injection", Flag: "-c", Help: "Runs harmless commands on the target to prove command injection."},
	"fileWrap":   {Kind: "bool", Group: "Techniques", Label: "File wrapper", Flag: "-file", Help: "Reads files through file://."},
	"heuristics": {Kind: "bool", Group: "Techniques", Label: "Other quick checks", Flag: "-heur", Placeholder: "cheap checks for miscellaneous issues"},
	"all":        {Kind: "bool", Group: "Techniques", Label: "Use every technique", Flag: "-a", Placeholder: "off", Help: "Includes the ones that can run code on the target. Without a choice, the scan uses the PHP filter and path traversal."},

	// Payloads
	"encoding": {Kind: "string", Group: "Payloads", Label: "Encoding of the payloads", Flag: "-n", Placeholder: "U", Help: "U for URL encoding, B for Base64, or both. Can get past a filter."},
	"quick":    {Kind: "bool", Group: "Payloads", Label: "Quick mode", Flag: "-q", Placeholder: "off", Help: "Sends fewer payloads and can miss findings."},
	"callback": {Kind: "string", Group: "Payloads", Label: "Callback host", Flag: "--callback", Placeholder: "needed by the remote file inclusion technique", Help: "A host you control that the target can reach. Remote file inclusion needs it."},
	"noStop":   {Kind: "bool", Group: "Payloads", Label: "Continue after a finding", Flag: "--no-stop", Placeholder: "off", Help: "Otherwise each technique stops at its first finding."},

	// Request
	"cookie":    {Kind: "string", Group: "Request", Label: "Cookies", Flag: "-C", Placeholder: "name=value", Help: "Sent with every request, together with the session of this target."},
	"header":    {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request, together with the session of this target."},
	"userAgent": {Kind: "string", Group: "Request", Label: "User agent", Flag: "--useragent"},
	"referer":   {Kind: "string", Group: "Request", Label: "Referer", Flag: "--referer"},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-P", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the LFImap container can reach."},
	"delay":        {Kind: "int", Group: "Request", Label: "Pause between requests", Flag: "--delay", Placeholder: "0 milliseconds"},
	"maxTimeout":   {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "--max-timeout", Placeholder: "5 seconds"},
	"httpOk":       {Kind: "string", Group: "Request", Label: "More status codes that count as success", Flag: "--http-ok", Placeholder: "400, 500", Help: "200, 204, 301, 302, 303 and 404 always count."},
	"forceSSL":     {Kind: "bool", Group: "Request", Label: "Always use HTTPS", Flag: "--force-ssl"},
	"csrfParam":    {Kind: "string", Group: "Request", Label: "Name of the CSRF token parameter", Flag: "--csrf-param"},
	"csrfURL":      {Kind: "string", Group: "Request", Label: "Page with the CSRF token", Flag: "--csrf-url"},
	"csrfMethod":   {Kind: "string", Group: "Request", Label: "Method for the CSRF token page", Flag: "--csrf-method"},
	"csrfData":     {Kind: "string", Group: "Request", Label: "Body for the CSRF token page", Flag: "--csrf-data"},
	"secondURL":    {Kind: "string", Group: "Request", Label: "Page that shows the result", Flag: "--second-url", Placeholder: "where the result of the inclusion shows up", Help: "Use it if the file shows up on another page."},
	"secondMethod": {Kind: "string", Group: "Request", Label: "Method for that page", Flag: "--second-method"},
	"secondData":   {Kind: "string", Group: "Request", Label: "Body for that page", Flag: "--second-data"},

	// Wordlists
	"wordlist": {Kind: "path", Group: "Wordlists", Label: "Path traversal word list", Flag: "-wT", Placeholder: "the short list", Help: "A file inside the LFImap container."},
	"useLong": {Kind: "bool", Group: "Wordlists", Label: "Use the long word list", Flag: "--use-long", Placeholder: "off",
		Help: "1055 paths instead of 20, so many more requests."},

	// Output
	"verbose": {Kind: "bool", Group: "Output", Label: "Detailed output", Flag: "-v"},
	"log":     {Kind: "path", Group: "Output", Label: "Log file", Flag: "--log", Help: "The path of a file inside the LFImap container for all requests and responses."},
}

// ---------------------------------------------------------------------------------------------
// LFIHunt
// ---------------------------------------------------------------------------------------------

var lfihuntGroups = []string{"Scan"}

var lfihuntOwned = map[string]string{
	"-i":       "The framework writes the list of addresses.",
	"--input":  "The framework writes the list of addresses.",
	"-o":       "Each scan gets its own report file.",
	"--output": "Each scan gets its own report file.",
}

var lfihuntOptions = map[string]VectorOptionMeta{
	"threads": {Kind: "int", Group: "Scan", Label: "Requests at the same time", Flag: "-t", Placeholder: "50", Help: "Lower it for a fragile target."},
}

func init() {
	registerVectorTools(
		VectorTool{
			Key: "lfimap", Name: "LFImap", Category: "lfi",
			// lfimap-batch, not lfimap: a wrapper that answers LFImap's unflagged interactive prompts.
			// See docker/lfimap/Dockerfile for which prompt fires and when.
			Binary: "lfimap-batch", Container: "ars0n-framework-v2-lfimap-1",
			Groups: lfimapGroups, Options: lfimapOptions, OwnedFlags: lfimapOwned,
			// All five. LFImap substitutes its placeholder by replacing it wherever it appears in the
			// URL text, so a path segment works like any other spot: measured against a target that
			// does not rewrite the path, "http://host/read/PWN" reported
			// "[+] LFI -> 'http://host/read//etc/passwd'". The section header degrades to
			// "Testing GET '' parameter" for a path because LFImap names the input by reading the query
			// string, and that cosmetic detail reads exactly like a failure. It is not one.
			InsertionPoints: VectorHTTPInsertionPoints,
			Compose:         ComposeLFImap,
			Parse:           parseLFImapOutput,
			// Without this, a run that sent NOTHING was recorded clean. Measured: 125 of 250 traces on
			// scan 991aaec6 exited having delivered no payload, and the framework wrote zero error rows
			// for them. See lfimapIncomplete for the two shapes, one of which exits 0.
			Incomplete: lfimapIncomplete,
			SkipReason: lfimapSkipReason,
			Timeout:    25 * time.Minute,
			Limitation: "LFImap tests query, body, header, cookie and path vectors. It looks for well-known system files such as /etc/passwd, so look for backups and source code yourself. Many web servers block path vectors before the application sees them.",
		},
		VectorTool{
			Key: "lfihunt", Name: "LFIHunt", Category: "lfi",
			Binary: "python", Container: "ars0n-framework-v2-lfihunt-1",
			Groups: lfihuntGroups, Options: lfihuntOptions, OwnedFlags: lfihuntOwned,
			// Its checkers parse the QUERY STRING of each URL they are given and test the parameters
			// they find there. Nothing in them looks at a body, a cookie or a header.
			InsertionPoints: []string{"query"},
			UsesReportFile:  true,
			// One run per URL rather than per vector: the scanner takes a list and finds the
			// parameters itself, so two vectors on one URL would be the same scan twice.
			DedupeKey:  func(v VectorInput) string { return v.TargetURL() },
			ScanUnit:   "URL",
			Compose:    ComposeLFIHunt,
			Parse:      parseLFIHuntReport,
			Incomplete: lfihuntIncomplete,
			SkipReason: lfihuntSkipReason,
			Timeout:    20 * time.Minute,
			Limitation: "LFIHunt tests query vectors. Path traversal works on every application, the other checks need PHP. It cannot send a session, so use LFImap for pages behind a login.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}{"lfi", "Local File Inclusion"})
}

// LFImap reaches all five insertion points, so nothing is refused.
func lfimapSkipReason(string) string { return "" }

func lfihuntSkipReason(insertionPoint string) string {
	switch insertionPoint {
	case "body", "cookie", "header", "path":
		return "LFIHunt's checkers parse the query string of each URL and test the parameters they find " +
			"there. Nothing in them reads a " + insertionPoint + ", so a vector on one would be " +
			"scanned and reported clean without ever being touched."
	}
	return ""
}
