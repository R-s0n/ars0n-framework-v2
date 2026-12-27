package utils

// The XSS tools' settings, as one server-side vocabulary.
//
// Same arrangement as the ffuf settings for the same reason: the Config modal and the MCP tool are
// two ways of editing ONE store, so neither can carry its own idea of what a setting is. The form is
// generated from what this file serves. Adding a flag here makes it appear in the UI and become
// settable over MCP in the same commit, and there is no second list to forget.
//
// Every option below was read off the tool itself rather than off its README:
//
//   - dalfox 3.2.1, `dalfox scan --help`, 87 flags in 11 groups. Note this is the RUST rewrite. v2
//     took `dalfox url <target>` and v3 takes `dalfox scan <target>`; a v2 command line is a usage
//     error here, which is why the container pins the version.
//   - domdig 2.0.0, the usage() block in utils.js, 21 flags. The README documents about half of them.
//   - xssFuzz, the OptionParser block at the foot of xssFuzz.py, 10 flags. Three more (-r request
//     body, -f file input, -d crawl domain) are present in the source but COMMENTED OUT, so they are
//     not options, and anything built on them would fail as an unrecognised flag.

// ---------------------------------------------------------------------------------------------
// dalfox
// ---------------------------------------------------------------------------------------------

import (
	"strings"
)

var dalfoxGroups = []string{"Scanning", "Payloads", "Blind XSS", "Discovery", "Mining",
	"Network", "Engine", "WAF", "Session", "Scope", "Output"}

// dalfoxOwned are the flags the RUNNER sets. Refused on save rather than at run time, because a
// setting that is stored and then overwritten is how an operator comes to believe a scan did
// something it did not.
var dalfoxOwned = map[string]string{
	"-F":                 "Not available, because a redirect can lead out of scope.",
	"--follow-redirects": "Not available, because a redirect can lead out of scope.",
	"-i":                 "Chosen for each attack vector.",
	"--input-type":       "Chosen for each attack vector.",
	"-f":                 "The framework reads the report as JSON lines.",
	"--format":           "The framework reads the report as JSON lines.",
	"-o":                 "Each vector gets its own report file.",
	"--output":           "Each vector gets its own report file.",
	"--include-all":      "Always on, so every finding shows the request and response.",
	"--include-request":  "Always on, so every finding shows the request.",
	"--include-response": "Always on, so every finding shows the response.",
	"-p":                 "Taken from the attack vector.",
	"--param":            "Taken from the attack vector.",
	"-d":                 "Taken from the attack vector.",
	"--data":             "Taken from the attack vector.",
	"-X":                 "Taken from the attack vector.",
	"--method":           "Taken from the attack vector.",
	"-S":                 "Always on, so the report can be read.",
	"--silence":          "Always on, so the report can be read.",
	"--no-color":         "Always on, so the stored output stays readable.",
	"--dry-run":          "The framework shows what a scan would test before it starts.",
	"--state-file":       "The framework keeps track of finished vectors itself.",
	"--config":           "The settings in this window replace a configuration file.",
}

var dalfoxOptions = map[string]VectorOptionMeta{
	// Scanning
	"deepScan":            {Kind: "bool", Group: "Scanning", Label: "Deep scan", Flag: "--deep-scan", Placeholder: "off", Help: "Keeps testing a parameter after the first XSS was found. Finds more ways in, but takes longer."},
	"maxPayloadsPerParam": {Kind: "int", Group: "Scanning", Label: "Payloads per parameter, at most", Flag: "--max-payloads-per-param", Placeholder: "3000", Help: "Lower it to send fewer requests. 0 also means 3000."},
	"skipXssScanning":     {Hidden: true, Kind: "bool", Group: "Scanning", Label: "Skip XSS scanning", Flag: "--skip-xss-scanning", Placeholder: "off"},
	"skipAstAnalysis":     {Kind: "bool", Group: "Scanning", Label: "Skip DOM XSS analysis", Flag: "--skip-ast-analysis", Placeholder: "off", Help: "Inline scripts are checked for DOM XSS without sending requests. Turn this on to leave that check out."},
	"analyzeExternalJs":   {Kind: "bool", Group: "Scanning", Label: "Analyze external JavaScript files", Flag: "--analyze-external-js", Placeholder: "off", Help: "Also checks linked script files for DOM XSS. Costs one request for each file."},
	"hpp":                 {Kind: "bool", Group: "Scanning", Label: "Parameter pollution", Flag: "--hpp", Placeholder: "off", Help: "Also sends the parameter twice, which can get past some filters. Sends more requests."},
	"detectOutdatedLibs":  {Kind: "bool", Group: "Scanning", Label: "Report outdated JavaScript libraries", Flag: "--detect-outdated-libs", Placeholder: "off", Help: "Also reports known vulnerable libraries. These are not proven XSS findings."},
	"sxss": {Kind: "bool", Group: "Scanning", Label: "Stored XSS mode", Flag: "--sxss", Placeholder: "off",
		Help: "Sends the payload, then looks for it on another page. Use it for comments, profiles and other stored input."},
	"sxssUrl":     {Kind: "string", Group: "Scanning", Label: "Page to check for stored XSS", Flag: "--sxss-url", Placeholder: "found from the forms on the page"},
	"sxssMethod":  {Kind: "string", Group: "Scanning", Label: "Method for the stored XSS check", Flag: "--sxss-method", Placeholder: "GET"},
	"sxssRetries": {Kind: "int", Group: "Scanning", Label: "Stored XSS checks", Flag: "--sxss-retries", Placeholder: "3", Help: "How many times the page is checked after a payload was sent."},

	// Payloads
	"encoders":          {Kind: "csv", Group: "Payloads", Label: "Encoders", Flag: "-e", Placeholder: "url,html", Choices: []string{"none", "url", "2url", "3url", "4url", "html", "htmlpad", "base64", "unicode", "zwsp"}, Help: "How payloads are encoded. Each extra encoder sends every payload once more."},
	"customPayload":     {Kind: "path", Group: "Payloads", Label: "Custom payload file", Flag: "--custom-payload", Placeholder: "/app/wordlists/...", Help: "One payload on each line. " + wordlistFolderHelp},
	"onlyCustomPayload": {Kind: "bool", Group: "Payloads", Label: "Use only my payload file", Flag: "--only-custom-payload", Placeholder: "off", Help: "Leaves out the built-in payloads."},
	"remotePayloads":    {Kind: "csv", Group: "Payloads", Label: "Payload lists from the internet", Flag: "--remote-payloads", Placeholder: "none", Choices: []string{"portswigger", "payloadbox"}, Help: "Downloads extra payloads before the scan. Sends many more requests."},
	"customAlertValue":  {Kind: "string", Group: "Payloads", Label: "Alert value", Flag: "--custom-alert-value", Placeholder: "1"},
	"customAlertType":   {Kind: "enum", Group: "Payloads", Label: "Alert value type", Flag: "--custom-alert-type", Choices: []string{"none", "str"}, Placeholder: "none", Help: "Use str if the value has to be put in quotes."},
	// DO NOT SET THIS. It is listed so the form can explain it and so the blinding check below can
	// refuse it, not because it is usable here. The framework builds every URL from the vector and
	// never inserts your marker, so the marker is absent from every request and dalfox has nothing
	// to substitute: it sends three or four requests and reports the target clean. Measured, one flag
	// changed and nothing else, on a parameter dalfox finds in 28 requests without it:
	//
	//	-p q:query                          28 requests, V Query q
	//	-p q:query --inject-marker FUZZ      3 requests, clean
	//	-p sid:cookie --inject-marker FUZZ   4 requests, clean
	//
	// It does not work for a path segment either, with the marker written INTO the path, whether the
	// target is given as a URL or as a raw HTTP request with -i raw-http: 3 requests, clean.
	"injectMarker": {Hidden: true, Kind: "string", Group: "Payloads", Label: "Injection marker", Flag: "--inject-marker", Placeholder: "unset, and leave it unset. The framework never writes your marker into the request, so setting one makes dalfox report every vector clean after three requests"},

	// Blind XSS
	"blind":                 {Kind: "string", Group: "Blind XSS", Label: "Blind callback URL", Flag: "-b", Placeholder: "none", Help: "Your callback address for blind XSS, such as an XSS Hunter URL. Without it no blind payload is sent."},
	"customBlindXssPayload": {Kind: "path", Group: "Blind XSS", Label: "Blind XSS payload file", Flag: "--custom-blind-xss-payload", Placeholder: "/app/wordlists/...", Help: "One payload on each line. " + wordlistFolderHelp},
	"blindOob":              {Kind: "string", Group: "Blind XSS", Label: "Blind XSS through Interactsh", Flag: "--blind-oob", Placeholder: "off", Help: "Catches blind XSS with an Interactsh server. Enter the server address, or several with commas between them."},
	"blindOobSecret":        {Kind: "string", Group: "Blind XSS", Label: "Interactsh token", Flag: "--blind-oob-secret", Placeholder: "for a self hosted server", Help: "Only for your own Interactsh server."},
	"blindOobWait":          {Kind: "int", Group: "Blind XSS", Label: "Wait for blind XSS callbacks", Flag: "--blind-oob-wait", Placeholder: "30 seconds", Help: "How long the scan waits at the end. 0 does not wait."},

	// Discovery
	"onlyDiscovery": {Hidden: true, Kind: "bool", Group: "Discovery", Label: "Discovery only", Flag: "--only-discovery", Placeholder: "off"},
	"skipDiscovery": {Kind: "bool", Group: "Discovery", Label: "Skip discovery", Flag: "--skip-discovery", Placeholder: "off",
		Help: "Tests only the parameters of the vector. Path vectors are then skipped, because they need this step."},
	"skipReflectionHeader": {Kind: "bool", Group: "Discovery", Label: "Skip headers when looking for reflection", Flag: "--skip-reflection-header", Placeholder: "off", Help: "Header vectors are skipped when this is on."},
	"skipReflectionCookie": {Kind: "bool", Group: "Discovery", Label: "Skip cookies when looking for reflection", Flag: "--skip-reflection-cookie", Placeholder: "off", Help: "Cookie vectors are skipped when this is on."},
	"skipReflectionPath":   {Kind: "bool", Group: "Discovery", Label: "Skip the path when looking for reflection", Flag: "--skip-reflection-path", Placeholder: "off", Help: "Path vectors are skipped when this is on."},

	// The three opt-in switches. No Flag, because these change WHICH VECTORS the runner sends rather
	// than anything on dalfox's command line, which is exactly why they are not in dalfoxOwned.
	"scanBodyVectors": {Kind: "bool", Group: "Scope", Label: "Test body vectors",
		Placeholder: "off", Help: "Dalfox tests query and path vectors. Turn this on to test request bodies too. This can create data in the application."},
	"scanHeaderVectors": {Kind: "bool", Group: "Scope", Label: "Test header vectors",
		Placeholder: "off", Help: "Dalfox tests query and path vectors. Turn this on to test headers too. The scan takes longer."},
	"scanCookieVectors": {Kind: "bool", Group: "Scope", Label: "Test cookie vectors",
		Placeholder: "off", Help: "Dalfox tests query and path vectors. Turn this on to test cookies too. The scan takes longer."},

	// Mining
	"miningDictWord":  {Kind: "path", Group: "Mining", Label: "Parameter wordlist", Flag: "-W", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},
	"remoteWordlists": {Kind: "csv", Group: "Mining", Label: "Parameter word lists from the internet", Flag: "--remote-wordlists", Placeholder: "none", Choices: []string{"burp", "assetnote"}, Help: "Downloads extra word lists before the scan. Sends many more requests."},
	"skipMining": {Kind: "bool", Group: "Mining", Label: "Skip the search for hidden parameters", Flag: "--skip-mining", Placeholder: "off",
		Help: "Dalfox guesses further parameter names. Turn this on to send fewer requests."},
	"skipMiningDict": {Kind: "bool", Group: "Mining", Label: "Do not guess names from a word list", Flag: "--skip-mining-dict", Placeholder: "off"},
	"skipMiningDom":  {Kind: "bool", Group: "Mining", Label: "Do not take names from the page", Flag: "--skip-mining-dom", Placeholder: "off", Help: "Only the search for parameter names in the page is left out. DOM XSS analysis still runs."},

	// Network
	"timeout":      {Kind: "int", Group: "Network", Label: "Request timeout", Flag: "--timeout", Placeholder: "10 seconds"},
	"scanTimeout":  {Kind: "int", Group: "Network", Label: "Time limit for the injection step", Flag: "--scan-timeout", Placeholder: "no limit", Help: "In seconds. A vector that is stopped is reported as incomplete and keeps its findings."},
	"delay":        {Kind: "int", Group: "Network", Label: "Delay between requests", Flag: "--delay", Placeholder: "0 milliseconds", Help: "The pause after each request. Raise it for a fragile target."},
	"rateLimit":    {Kind: "int", Group: "Network", Label: "Rate limit", Flag: "--rate-limit", Placeholder: "no limit", Help: "Requests per second in total."},
	"retries":      {Kind: "int", Group: "Network", Label: "Retries", Flag: "--retries", Placeholder: "0", Help: "A request that is refused with status 429 is always sent again."},
	"retryDelay":   {Kind: "int", Group: "Network", Label: "Wait before a retry", Flag: "--retry-delay", Placeholder: "1000 milliseconds", Help: "Doubles with each retry."},
	"proxy":        {Kind: "string", Group: "Network", Label: "Proxy", Flag: "--proxy", Placeholder: "http://127.0.0.1:8080", Help: "Use an address the Dalfox container can reach. http and socks5 work."},
	"insecure":     {Kind: "enum", Group: "Network", Label: "Accept invalid certificates", Flag: "--insecure", Choices: []string{"true", "false"}, Placeholder: "true", Help: "Set it to false to stop at a certificate error."},
	"ignoreReturn": {Kind: "string", Group: "Network", Label: "Ignore these status codes", Flag: "--ignore-return", Placeholder: "302,403,404"},

	// Engine
	"workers":              {Kind: "int", Group: "Engine", Label: "Requests at the same time", Flag: "--workers", Placeholder: "50", Help: "Lower it for a fragile target."},
	"maxConcurrentTargets": {Kind: "int", Group: "Engine", Label: "Targets at the same time", Flag: "--max-concurrent-targets", Placeholder: "50"},
	"maxTargetsPerHost":    {Kind: "int", Group: "Engine", Label: "Targets per host", Flag: "--max-targets-per-host", Placeholder: "100"},
	"dedupUrls":            {Kind: "enum", Group: "Engine", Label: "Remove duplicate targets", Flag: "--dedup-urls", Choices: []string{"exact", "signature", "off"}, Placeholder: "exact"},
	"debug":                {Kind: "bool", Group: "Engine", Label: "Debug logging", Flag: "--debug", Placeholder: "off"},

	// WAF
	"wafBypass":        {Kind: "enum", Group: "WAF", Label: "Firewall bypass", Flag: "--waf-bypass", Choices: []string{"auto", "force", "off"}, Placeholder: "auto", Help: "Auto changes the payloads when a web application firewall is found."},
	"skipWafProbe":     {Kind: "bool", Group: "WAF", Label: "Skip the firewall check", Flag: "--skip-waf-probe", Placeholder: "off", Help: "Leaves out the request that is meant to trigger a web application firewall."},
	"forceWaf":         {Kind: "string", Group: "WAF", Label: "Treat the firewall as", Flag: "--force-waf", Placeholder: "cloudflare, akamai, modsecurity", Help: "Set it if you already know the web application firewall."},
	"wafEvasion":       {Kind: "bool", Group: "WAF", Label: "Slow down for firewalls", Flag: "--waf-evasion", Placeholder: "off", Help: "Sends requests one at a time with pauses once a firewall is found. The scan takes much longer."},
	"wafMinConfidence": {Kind: "float", Group: "WAF", Label: "How sure the firewall check must be", Flag: "--waf-min-confidence", Placeholder: "0.3", Help: "From 0 to 1."},

	// Session
	"cookies":         {Kind: "string", Group: "Session", Label: "Cookies", Flag: "--cookies", Repeatable: true, Placeholder: "name=value", Help: "Sent with every request."},
	"headers":         {Kind: "string", Group: "Session", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request."},
	"userAgent":       {Hidden: true, Kind: "string", Group: "Session", Label: "User agent", Flag: "--user-agent"},
	"cookieFromRaw":   {Kind: "path", Group: "Session", Label: "Cookies from a request file", Flag: "--cookie-from-raw", Placeholder: "/app/wordlists/...", Help: "A file with one raw request. " + wordlistFolderHelp},
	"sessionCheck":    {Kind: "string", Group: "Session", Label: "Text that proves the session is alive", Flag: "--session-check", Placeholder: "regex", Help: "Leave it empty to let Dalfox decide."},
	"sessionCheckUrl": {Kind: "string", Group: "Session", Label: "Page for the session check", Flag: "--session-check-url", Placeholder: "the scanned page"},
	"onSessionLoss":   {Kind: "enum", Group: "Session", Label: "When the session ends", Flag: "--on-session-loss", Choices: []string{"abort", "continue"}, Placeholder: "abort", Help: "Abort stops and reports the vector as incomplete. Continue scans on without a session, so results can be missing."},

	// Scope
	"includeUrl":     {Kind: "string", Group: "Scope", Label: "Only URLs that match", Flag: "--include-url", Repeatable: true, Placeholder: "regex"},
	"excludeUrl":     {Kind: "string", Group: "Scope", Label: "Leave out URLs that match", Flag: "--exclude-url", Repeatable: true, Placeholder: "regex"},
	"ignoreParam":    {Kind: "string", Group: "Scope", Label: "Do not test these parameters", Flag: "--ignore-param", Repeatable: true},
	"outOfScope":     {Kind: "string", Group: "Scope", Label: "Domains out of scope", Flag: "--out-of-scope", Repeatable: true, Placeholder: "*.dev.example.com"},
	"outOfScopeFile": {Kind: "path", Group: "Scope", Label: "File with domains out of scope", Flag: "--out-of-scope-file", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},

	// Output
	"pocType":         {Kind: "enum", Group: "Output", Label: "Format of the proof of concept", Flag: "--poc-type", Choices: []string{"plain", "curl", "httpie", "http-request"}, Placeholder: "plain"},
	"limit":           {Kind: "int", Group: "Output", Label: "Stop after this many findings", Flag: "--limit", Placeholder: "no limit", Help: "Later findings are not stored, and the vector is reported as incomplete."},
	"limitResultType": {Kind: "enum", Group: "Output", Label: "Finding types that count toward the limit", Flag: "--limit-result-type", Choices: []string{"all", "v", "r", "a", "i"}, Placeholder: "all"},
	"onlyPoc":         {Kind: "csv", Group: "Output", Label: "Store only these finding types", Flag: "--only-poc", Choices: []string{"v", "r", "a", "i"}, Placeholder: "all types", Help: "V is a proven XSS, R is reflected input, A comes from script analysis and I is a note."},
}

// ---------------------------------------------------------------------------------------------
// domdig
// ---------------------------------------------------------------------------------------------

var domdigGroups = []string{"Scan modes", "Payloads", "Session", "Browser", "Network", "Scope"}

var domdigOwned = map[string]string{
	"-J": "The framework reads the report as JSON.",
	"-q": "Always on, so the report can be read.",
	"-d": "The framework stores the findings itself.",
	"-L": "The sequence builder needs a screen.",
	"-i": "Interactive mode needs a terminal.",
	"-h": "Shows the help text only.",
}

var domdigOptions = map[string]VectorOptionMeta{
	// Scan modes
	"modes":              {Kind: "csv", Group: "Scan modes", Label: "Modes", Flag: "-m", Choices: []string{"domscan", "fuzz"}, Placeholder: "both", Help: "Domscan fills in the inputs on the page. Fuzz tests the query string and the fragment, so the scan needs it."},
	"disableTemplateInj": {Kind: "bool", Group: "Scan modes", Label: "Skip the template injection check", Flag: "-T", Placeholder: "off"},
	"disableStoredXss":   {Kind: "bool", Group: "Scan modes", Label: "Skip the stored XSS check", Flag: "-S", Placeholder: "off"},
	"dryRun":             {Hidden: true, Kind: "bool", Group: "Scan modes", Label: "Crawl only", Flag: "-D", Placeholder: "off"},
	"payloadTimeout":     {Kind: "int", Group: "Scan modes", Label: "Time for each payload", Flag: "-x", Help: "In seconds. Raise it if the page is slow."},

	// Payloads
	"payloadsFile": {Kind: "path", Group: "Payloads", Label: "Payload file", Flag: "-P", Placeholder: "the built-in payloads", Help: "A JSON file. Payloads must call window.___xssSink({0}) instead of alert(1). " + wordlistFolderHelp},

	// Session
	"cookies":         {Kind: "string", Group: "Session", Label: "Cookies", Flag: "-c", Placeholder: "name=value; name2=value2, or JSON, or a readable file path", Help: "Sent with every page. JSON or the path of a file inside the container also works."},
	"httpAuth":        {Kind: "string", Group: "Session", Label: "HTTP login", Flag: "-A", Placeholder: "username:password"},
	"initialSequence": {Kind: "string", Group: "Session", Label: "Steps before the scan", Flag: "-s", Placeholder: "JSON", Help: "Actions such as a login, as a JSON list or the path of a file inside the container."},
	"storage":         {Kind: "string", Group: "Session", Label: "Local and session storage", Flag: "-g", Placeholder: "L:name=value", Help: "Use S: for session storage. JSON also works."},

	// Browser
	"headful": {Hidden: true, Kind: "bool", Group: "Browser", Label: "Run Chromium headful", Flag: "-l", Placeholder: "off"},
	"printRequests": {Kind: "bool", Group: "Browser", Label: "Show the requests of the page", Flag: "-r", Placeholder: "off",
		Help: "Adds the XHR, fetch and WebSocket requests to the output."},
	"sameOriginOnly": {Kind: "bool", Group: "Browser", Label: "Leave out frames from other sites", Flag: "-O", Placeholder: "off"},

	// Network
	"userAgent":    {Kind: "string", Group: "Network", Label: "User agent", Flag: "-U"},
	"referer":      {Kind: "string", Group: "Network", Label: "Referer", Flag: "-R"},
	"proxy":        {Kind: "string", Group: "Network", Label: "Proxy", Flag: "-p", Placeholder: "http:127.0.0.1:8080", Help: "As protocol:host:port. The protocol is http or socks5."},
	"extraHeaders": {Kind: "string", Group: "Network", Label: "Extra headers", Flag: "-E", Repeatable: true, Placeholder: "foo=bar", Help: "Sent with every request. JSON also works. The values are not tested."},

	// Scope
	"excludeUrl": {Kind: "string", Group: "Scope", Label: "Leave out URLs that match", Flag: "-X", Repeatable: true, Placeholder: ".*logout.*", Help: "A regular expression."},
}

// ---------------------------------------------------------------------------------------------
// xssFuzz
// ---------------------------------------------------------------------------------------------

var xssFuzzGroups = []string{"Scan", "Payloads", "Request"}

var xssFuzzOwned = map[string]string{
	"-u":      "Taken from the attack vector.",
	"-o":      "Each vector gets its own report file.",
	"--param": "Taken from the attack vector.",
}

var xssFuzzOptions = map[string]VectorOptionMeta{
	"validate": {Kind: "bool", Group: "Scan", Label: "Check findings in a browser", Flag: "-V", Placeholder: "off", Help: "Proves that the script runs. Without it, a finding means that a dangerous character came back unchanged."},
	"threads":  {Kind: "int", Group: "Scan", Label: "Requests at the same time", Flag: "-t", Placeholder: "5"},
	"limit":    {Kind: "int", Group: "Scan", Label: "Tags and events to try", Flag: "--limit", Placeholder: "all", Help: "A limit of 4 uses the first 4 tags and events, which is quicker and finds less."},
	"tag":      {Kind: "string", Group: "Scan", Label: "Test only this HTML tag", Flag: "--tag", Placeholder: "all tags"},
	"verbose":  {Kind: "bool", Group: "Scan", Label: "Detailed output", Flag: "--verbose", Placeholder: "off"},

	"payloadsFile": {Kind: "path", Group: "Payloads", Label: "Payload file", Flag: "-p", Placeholder: "payloads made for each parameter", Help: "It replaces the generated payloads. " + wordlistFolderHelp},

	"headers": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Placeholder: "Name:value,Name2:value2", Help: "Sent with every request. The values are not tested."},
}

// ---------------------------------------------------------------------------------------------

// XSSTools is the registry. Order is the order the cards appear in.
//
// InsertionPoints is the load bearing field. It was established by running each tool against a
// reflector that echoes the path, query, body, every cookie and named headers into its response, and
// recording which of the five it actually reported:
//
//   - dalfox found all five. Query, Body, Header and Path come back labelled as such; a cookie
//     finding comes back labelled "Header", because a cookie IS a header on the wire, so the stored
//     insertion point has to be the one we asked for rather than the one dalfox echoes.
//
//     PATH IS NOT THE SAME KIND OF CLAIM as the other four. Those four are AIMED with -p and get
//     tested whether or not they reflect. Path cannot be aimed at all: -p name:path is accepted and
//     ignored byte for byte like an invalid token, and --inject-marker in a path segment collapses
//     the scan to three requests reporting clean. dalfox's own path-reflection discovery is the
//     entire mechanism, and it injects only where a random token placed in that segment comes back
//     in the response, so an application that serves one page for every path gets zero payloads in
//     the path and still exits clean. Every path vector is told this; see dalfoxPathIsUnaimable.
//   - domdig fuzzes the query string and the hash. -c and -E set cookies and headers to STATIC
//     values for authentication; there is no flag that fuzzes them, no method override and no body,
//     so nothing else is reachable.
//   - xssFuzz calls requests.get with no method override anywhere in its 447 lines. Its substitution
//     is re.sub("name=([^&]+)") against the raw URL string, so it can only touch the query.

func init() {
	registerVectorTools(
		VectorTool{
			Key: "dalfox", Name: "Dalfox", Category: "xss",
			Binary: "dalfox", Container: "ars0n-framework-v2-dalfox-1",
			Groups: dalfoxGroups, Options: dalfoxOptions, OwnedFlags: dalfoxOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			// dalfox CAN reach all five points, which is why InsertionPoints stays complete. It does
			// not TEST three of them unless asked. See the OptInPoints doc comment on VectorTool for
			// the measurement: pointed at all 249 vectors it covered body 49/49, header 40/40 and
			// cookie 39/57, then stalled having reached none of the 45 query or 58 path vectors.
			//
			// Query and path are where reflected XSS actually lives on a web application, and dalfox
			// is the only tool in this section that reaches path at all. Spending it on cookie jars
			// and Authorization headers first is spending it on the least likely places.
			OptInPoints: map[string]string{
				"body":   "scanBodyVectors",
				"header": "scanHeaderVectors",
				"cookie": "scanCookieVectors",
			},
			UsesReportFile: true,
			Compose:        ComposeDalfox,
			// parseDalfoxForVector, not parseDalfoxJSONL directly. It wraps it with one rule: a PATH
			// vector keeps only findings dalfox labelled location "Path". A path vector is handed no
			// -p, so dalfox also scans a query parameter it appends itself, and every one of the five
			// false positives on the Juice Shop run was a finding on that parameter recorded as path
			// coverage. See the doc comment in xssCompose.go.
			Parse:      parseDalfoxForVector,
			Incomplete: dalfoxIncomplete,
			Blinding: map[string]string{
				// Measured: a path vector reports 2 Path findings normally and 0 with either of these
				// set, while the scan still exits 0. Path has no explicit -p form, so dalfox's own
				// discovery is the entire mechanism that reaches it.
				"skipDiscovery":      "path",
				"skipReflectionPath": "path",
				"skipXssScanning":    "all",
				"onlyDiscovery":      "all",
				// A marker the framework never writes into the request. dalfox switches to
				// marker-substitution mode, finds no marker anywhere, and reports every target clean
				// after three requests. Measured: -p q:query alone finds the bug in 28 requests; the
				// same command with --inject-marker FUZZ sends 3 and reports clean.
				"injectMarker": "all",
				// dalfox 3.2.1 finds the reflection and then verifies NOTHING when a custom
				// user agent is set. Measured, one flag changed and nothing else:
				//
				//	without --user-agent : "found reflected 1 params" -> "XSS found 1 XSS" + POC
				//	with    --user-agent : "found reflected 1 params" -> "XSS found 0 XSS"
				//
				// Any value does it, including "Mozilla/5.0". The requests are still sent, so
				// this looks like a working scan from every angle except the result. It cost two
				// full runs against a target with four documented XSS: 53 vectors, 48,859
				// requests, zero findings, and the baseline request for --session-check also
				// comes back HTTP 400, which surfaced as SESSION_LOST and hid the real cause.
				"userAgent": "all",
			},
			SkipReason: func(string) string { return "" },
		},
		VectorTool{
			Key: "domdig", Name: "domdig", Category: "xss",
			Binary: "node", Container: "ars0n-framework-v2-domdig-1",
			Groups: domdigGroups, Options: domdigOptions, OwnedFlags: domdigOwned,
			// The only tool in the framework that reaches a fragment, and the reason the point was
			// worth adding. domdig drives a real Chromium: its -m fuzz mode injects into the query
			// string AND the hash, and its findings name the channel "hash" (vectorExplain.go:155).
			// Every other tool here speaks HTTP, where the fragment has already been stripped.
			//
			// Before this line the corpus could not produce a fragment vector at all, so half of
			// this tool's fuzz mode had never been pointed at anything.
			InsertionPoints: []string{"query", "fragment"},
			VectorEligible:  domdigVectorEligible,
			Incomplete:      domdigIncomplete,
			StartsBrowser:   true,
			Compose:         ComposeDomdig,
			Parse:           parseDomdigJSON,
			Blinding:        map[string]string{"dryRun": "all"},
			Limitation:      "DomDig tests query and fragment vectors in a real browser. It cannot test body, header, cookie and path vectors.",
			SkipReason:      domdigSkipReason,
		},
		VectorTool{
			Key: "xssfuzz", Name: "xssFuzz", Category: "xss",
			Binary: "python", Container: "ars0n-framework-v2-xssfuzz-1",
			Groups: xssFuzzGroups, Options: xssFuzzOptions, OwnedFlags: xssFuzzOwned,
			InsertionPoints: []string{"query"},
			VectorEligible:  vectorMethodEligible("xssFuzz", false),
			StartsBrowser:   true,
			Compose:         ComposeXSSFuzz,
			Parse:           parseXSSFuzzOutput,
			Incomplete:      xssFuzzIncomplete,
			Limitation:      "xssFuzz tests query vectors only.",
			SkipReason:      xssFuzzSkipReason,
		},
	)
}

// domdigIncomplete catches the run that never got a page to scan, whatever the exit code said.
//
// This is the backstop behind domdigVectorEligible, and it is needed because that gate is FAIL-OPEN:
// a vector whose content type nobody recorded is still attempted, and when the endpoint turns out to
// be JSON, domdig refuses every navigation and can still exit 0. Exit 0 with no findings is a clean
// result everywhere else in this runner, so without this the coverage number goes up for a vector
// that was never tested. Measured against the live container:
//
//	/api/v1/echo?message=rs0n   ->  [!] Content type is not text/html   (per payload), exit 0
//	http://api:8443/...?q=rs0n  ->  [!] 404                             (per payload), exit 1
//
// Both mean the same thing: domdig never loaded a document it could scan. Of the 31 exit-1 domdig
// traces stored, 17 are the 404 shape and 4 are the content-type shape, so between them they are
// two thirds of every domdig failure on record and neither was being reported as untested.
//
// THE FINDING TEST IS WHAT KEEPS THIS HONEST. A crawl of a real HTML page can meet one non-HTML
// sub-resource or one 404 link and still do its job, so a run that produced findings is never called
// incomplete no matter how many refusals it printed. Only a run that refused AND found nothing is
// reported as untested, which is exactly the case that would otherwise read as clean.
func domdigIncomplete(stdout, report string) string {
	// A REPORT THIS BUILD CANNOT READ IS THE LOUDEST CASE, so it is checked before anything that
	// could quieten it. The disarm below used to be a substring match for "DOM XSS found" on stdout,
	// which meant a run whose report failed to parse but whose text carried the marker was let
	// through as clean: findings were discarded by the parser and nothing said so.
	rows, err := domdigDecodeReport(stdout)
	if err != nil {
		return "DomDig returned a report that could not be read, so this vector counts as not tested."
	}
	// Findings outrank every refusal marker, and the test for them is now the PARSED report rather
	// than a phrase in the text, so a run can only be called clean by a report that was read.
	if len(rows) > 0 || strings.Contains(report, "\"type\"") {
		return ""
	}
	if strings.Contains(stdout, "Content type is not text/html") {
		return "DomDig tests HTML pages only, and this address returned something else. Use Dalfox or " +
			"xssFuzz for it."
	}
	if strings.Count(stdout, "[!] 404") >= 3 {
		return "The page was not found (404), so nothing was tested. Check the address of this vector."
	}
	// LAST, BECAUSE THE TWO ABOVE EXPLAIN THEMSELVES BETTER.
	//
	// Every one of the 31 exit-1 traces ends in a Node fatal error report, but for 21 of them the
	// real story is the 404 or the refusal that preceded it. The 10 that are left crashed on a live
	// page with nothing else to say, and those were filed CLEAN: zero findings, and no marker either
	// branch above recognises. One cause was found and patched (docker/domdig), and this is here so
	// that the next crash is reported as untested on the day it appears rather than a week later.
	//
	// Node prints the "Node.js vX.Y.Z" banner only at the end of a fatal error report, and the
	// findings test at the top of this function already lets a run that produced results through.
	if strings.Contains(stdout, "triggerUncaughtException") || strings.Contains(stdout, "\nNode.js v") {
		return "The browser of DomDig crashed, so nothing was tested. Run the scan again."
	}
	return ""
}

// domdigVectorEligible refuses an endpoint that is KNOWN to answer with something other than HTML.
//
// domdig drives a real Chromium and will not scan a document it cannot parse as a page. Run against
// a JSON API it prints one line per payload and finds nothing:
//
//	$ node /app/domdig.js -J -q https://app.example.com/api/v1/echo?message=rs0n
//	[!] Content type is not text/html          (x5)
//	[!] Unexpected error, retrying...TargetCloseError: Protocol error (Page.navigate)
//	... repeated until the budget is gone, exit 0
//
// That is indistinguishable from a clean scan in every record the framework keeps, which is the
// fail-open this codebase keeps meeting: the run happened, the tool exited, nothing was found, and
// nothing was tested. Measured on one live estate: 28 of 30 query vectors were JSON API endpoints,
// so an authenticated domdig pass would have spent hours proving nothing about 28 of them.
//
// UNKNOWN IS ELIGIBLE, deliberately. An empty content type means no crawl ever recorded one, not
// that the endpoint is not HTML. Skipping on unknown would drop every vector the crawls never
// reached, and losing a real target costs more than wasting a scan on a JSON one.
func domdigVectorEligible(v VectorInput) (bool, string) {
	if ok, why := vectorMethodEligible("domdig", false)(v); !ok {
		return false, why
	}
	ct := strings.ToLower(strings.TrimSpace(v.ResponseContentType))
	if ct == "" || strings.Contains(ct, "html") {
		return true, ""
	}
	return false, "DomDig tests HTML pages only, and this address returns " +
		v.ResponseContentType + ". Use Dalfox or xssFuzz for it."
}

func domdigSkipReason(insertionPoint string) string {
	switch insertionPoint {
	case "body":
		return "DomDig cannot test the request body."
	case "header":
		return "DomDig cannot test headers."
	case "cookie":
		return "DomDig cannot test cookies."
	case "path":
		return "DomDig cannot test the path."
	}
	return "DomDig tests only the query and the fragment of a URL."
}

func xssFuzzSkipReason(insertionPoint string) string {
	switch insertionPoint {
	case "body":
		return "xssFuzz cannot test the request body."
	case "header":
		return "xssFuzz cannot test headers."
	case "cookie":
		return "xssFuzz cannot test cookies."
	case "path":
		return "xssFuzz cannot test the path."
	case "fragment":
		return "xssFuzz cannot test the fragment, because it is never sent to the server."
	}
	return "xssFuzz tests only query parameters."
}
