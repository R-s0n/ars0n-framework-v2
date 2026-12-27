package utils

import (
	"strings"
	"time"
)

// The command injection and server-side template injection scanners.
//
// Everything below was read off the tools and then MEASURED against a Flask target that reaches a
// real `subprocess.run(..., shell=True)` and a real `render_template_string` from all five insertion
// points, so a tool that found one and not another was telling us about itself:
//
//   - commix v4.2.dev76, 99 flags in 9 groups, from `commix.py -hh`.
//   - SSTImap 1.3.3.7, from `sstimap.py --help` and `--version` in the shipped container (the image
//     now pins 1.4.0 at 1c27fdb, the same commit the deployed container already ran). The table
//     below was written against 1.2.3 and re-read against the running container on 2026-08-23: every
//     flag it names still exists. 1.3.x adds --bool-match-min, --bool-fuzzy, --bool-samples,
//     -L/--force-level, --verify-blind-delay and --data-params, none of which are offered here yet.
//   - TInjA v1.2.0, 3 subcommands and 18 flags, from `tinja --help` and each subcommand's help.
//
// THE RULE THAT COSTS COVERAGE: commix reaches a header only at --level 3, and only for the three
// names it knows. Its own source says so, `HTTP_HEADERS = [USER_AGENT, REFERER, HOST]`, and the
// measurement agrees: a Referer carrying the injection is found, a custom X-Name carrying the same
// injection is not, even with commix's INJECT_HERE marker. Every header vector this framework
// produces is a custom one, so commix refuses them individually rather than pretending.

// ---------------------------------------------------------------------------------------------
// commix
// ---------------------------------------------------------------------------------------------

var commixGroups = []string{"Detection", "Injection", "Request", "Enumeration", "General"}

var commixOwned = map[string]string{
	"-u":       "Taken from the attack vector.",
	"--url":    "Taken from the attack vector.",
	"-d":       "Taken from the attack vector.",
	"--data":   "Taken from the attack vector.",
	"--method": "Taken from the attack vector.",
	// -H is commix's own header flag and the framework does NOT use it. Measured on the wire: commix
	// declares it with action="store" (src/utils/menu.py), so `-H "A: 1" -H "B: 2"` sends B alone and
	// says nothing about A. An operator with an Authorization header and a CSRF header would silently
	// have lost one of them. Everything goes through --headers, which commix splits on a literal
	// backslash-n and which really does carry all of them.
	"-H":                 "The framework joins all headers, because Commix accepts only one here.",
	"-r":                 "Taken from the attack vector.",
	"-m":                 "Each run tests one attack vector.",
	"-l":                 "The targets are the attack vectors.",
	"-x":                 "The targets are the attack vectors.",
	"--batch":            "Always on, because a scan cannot answer questions.",
	"--disable-coloring": "Always on, so the stored output stays readable.",
	"--output-dir":       "The framework reads the results from here.",
	"--flush-session":    "Always on, so each scan sends real requests instead of repeating an earlier answer.",
	"--ignore-session":   "Each run starts fresh, so there is no session to ignore.",
	"-s":                 "Each run starts fresh, so there is no session to ignore.",
	"--crawl":            "The workflow already finds the pages to test.",
	"--forms":            "The attack vector says what is tested.",
	"--wizard":           "Needs a terminal.",
	"--install":          "Commix is updated together with the app.",
	"--update":           "Commix is updated together with the app.",
	"--purge":            "Deletes the data of Commix.",
	"--alert":            "Runs a command on this computer.",
	"--os-cmd":           "Runs a command on the target. The scan only looks for the weakness.",
	"--file-write":       "Writes a file to the target.",
	"--file-dest":        "Writes a file to the target.",
	"--msf-path":         "Would run a Metasploit payload on the target.",
}

var commixOptions = map[string]VectorOptionMeta{
	// Detection
	"level":          {Kind: "int", Group: "Detection", Label: "Level", Flag: "--level", Placeholder: "1", Help: "1 to 3. Cookie vectors use at least 2 and header vectors use 3."},
	"skipCalc":       {Kind: "bool", Group: "Detection", Label: "Skip the calculation check", Flag: "--skip-calc"},
	"skipEmpty":      {Kind: "bool", Group: "Detection", Label: "Skip parameters without a value", Flag: "--skip-empty"},
	"failedTries":    {Kind: "int", Group: "Detection", Label: "Failed attempts before the file-based test stops", Flag: "--failed-tries"},
	"smart":          {Kind: "bool", Group: "Detection", Label: "Only test on heuristic positives", Flag: "--smart", Help: "Tests an input only if a quick check looks promising. Faster, but can miss injections."},
	"skipHeuristics": {Kind: "bool", Group: "Detection", Label: "Skip the quick check", Flag: "--skip-heuristics"},
	"skipWaf":        {Kind: "bool", Group: "Detection", Label: "Skip the firewall check", Flag: "--skip-waf"},

	// Injection
	"technique":     {Kind: "string", Group: "Injection", Label: "Techniques", Flag: "--technique", Placeholder: "all", Help: "The letters C (classic), E (evaluation), T (time) and F (file). All of them take about two minutes for each parameter. C alone is much faster."},
	"skipTechnique": {Kind: "string", Group: "Injection", Label: "Leave out these techniques", Flag: "--skip-technique"},
	"testParameter": {Kind: "string", Group: "Injection", Label: "Test only these parameters", Flag: "-p", Placeholder: "the parameters of the vector"},
	"skip":          {Kind: "string", Group: "Injection", Label: "Skip these parameters", Flag: "--skip"},
	"prefix":        {Kind: "string", Group: "Injection", Label: "Payload prefix", Flag: "--prefix", Help: "Text before each payload."},
	"suffix":        {Kind: "string", Group: "Injection", Label: "Payload suffix", Flag: "--suffix", Help: "Text after each payload."},
	"maxlen":        {Kind: "int", Group: "Injection", Label: "Longest output to read", Flag: "--maxlen", Placeholder: "10000 characters"},
	"delay":         {Kind: "float", Group: "Injection", Label: "Pause between requests", Flag: "--delay", Help: "In seconds."},
	"timeSec":       {Kind: "int", Group: "Injection", Label: "Delay in time-based tests", Flag: "--time-sec", Help: "In seconds. Raise it for a slow target."},
	"threads":       {Kind: "int", Group: "Injection", Label: "Requests at the same time", Flag: "--threads", Placeholder: "1", Help: "1 to 10."},
	"tmpPath":       {Kind: "string", Group: "Injection", Label: "Temporary folder on the server", Flag: "--tmp-path", Help: "An absolute path, used by the file-based tests."},
	"webRoot":       {Kind: "string", Group: "Injection", Label: "Web folder on the server", Flag: "--web-root", Placeholder: "/var/www"},
	"alterShell":    {Kind: "string", Group: "Injection", Label: "Other shell to use", Flag: "--alter-shell", Placeholder: "Python"},
	"os":            {Kind: "string", Group: "Injection", Label: "Operating system of the target", Flag: "--os", Placeholder: "found automatically"},
	"tamper":        {Kind: "string", Group: "Injection", Label: "Tamper scripts", Flag: "--tamper", Help: "Scripts that change payloads to get past a filter."},
	"shellshock":    {Kind: "bool", Group: "Injection", Label: "Test for Shellshock", Flag: "--shellshock"},

	// Request
	"cookie":      {Kind: "string", Group: "Request", Label: "Cookies", Flag: "--cookie", Placeholder: "name=value; name2=value2", Help: "Sent with every request, together with the session of this target."},
	"header":      {Kind: "string", Group: "Request", Label: "Headers", Flag: "--headers", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request, together with the session of this target."},
	"userAgent":   {Kind: "string", Group: "Request", Label: "User agent", Flag: "--user-agent"},
	"randomAgent": {Kind: "bool", Group: "Request", Label: "Random user agent", Flag: "--random-agent", Help: "Uses the name of a random browser."},
	"mobile":      {Kind: "bool", Group: "Request", Label: "Act as a smartphone", Flag: "--mobile"},
	"host":        {Kind: "string", Group: "Request", Label: "Host header", Flag: "--host"},
	"referer":     {Kind: "string", Group: "Request", Label: "Referer", Flag: "--referer"},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "--proxy", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the Commix container can reach."},
	"authType":        {Kind: "enum", Group: "Request", Label: "HTTP login type", Flag: "--auth-type", Choices: []string{"Basic", "Digest", "Bearer"}},
	"authCred":        {Kind: "string", Group: "Request", Label: "HTTP login", Flag: "--auth-cred", Placeholder: "user:password"},
	"timeout":         {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "--timeout", Placeholder: "30 seconds"},
	"retries":         {Kind: "int", Group: "Request", Label: "Retries", Flag: "--retries", Placeholder: "3", Help: "How often a request is repeated after a connection problem."},
	"ignoreCode":      {Kind: "string", Group: "Request", Label: "Ignore these status codes", Flag: "--ignore-code", Placeholder: "401"},
	"abortCode":       {Kind: "string", Group: "Request", Label: "Stop at these status codes", Flag: "--abort-code", Placeholder: "401,403"},
	"forceSSL":        {Kind: "bool", Group: "Request", Label: "Always use HTTPS", Flag: "--force-ssl"},
	"ignoreProxy":     {Kind: "bool", Group: "Request", Label: "Do not use the system proxy", Flag: "--ignore-proxy"},
	"ignoreRedirects": {Kind: "bool", Group: "Request", Label: "Do not follow redirects", Flag: "--ignore-redirects", Placeholder: "always on", Help: "A redirect can lead out of scope."},
	"dropSetCookie":   {Kind: "bool", Group: "Request", Label: "Ignore new cookies from the target", Flag: "--drop-set-cookie"},
	"paramDel":        {Kind: "string", Group: "Request", Label: "Character between parameters", Flag: "--param-del"},
	"cookieDel":       {Kind: "string", Group: "Request", Label: "Character between cookies", Flag: "--cookie-del"},

	// Enumeration. Read-only facts about the host, which is how impact is shown in a report.
	"currentUser": {Kind: "bool", Group: "Enumeration", Label: "Read the current system user", Flag: "--current-user"},
	"hostname":    {Kind: "bool", Group: "Enumeration", Label: "Read the server name", Flag: "--hostname"},
	"isRoot":      {Kind: "bool", Group: "Enumeration", Label: "Check for root rights", Flag: "--is-root"},
	"isAdmin":     {Kind: "bool", Group: "Enumeration", Label: "Check for administrator rights", Flag: "--is-admin"},
	"sysInfo":     {Kind: "bool", Group: "Enumeration", Label: "Read system information", Flag: "--sys-info"},
	"users":       {Kind: "bool", Group: "Enumeration", Label: "List system users", Flag: "--users"},
	"privileges":  {Kind: "bool", Group: "Enumeration", Label: "List user rights", Flag: "--privileges"},
	"psVersion":   {Kind: "bool", Group: "Enumeration", Label: "Read the PowerShell version", Flag: "--ps-version"},
	"fileRead":    {Kind: "string", Group: "Enumeration", Label: "File to read from the target", Flag: "--file-read", Placeholder: "/etc/hostname", Help: "An absolute path."},

	// General
	"verbose":   {Kind: "int", Group: "General", Label: "Detail of the output", Flag: "-v", Placeholder: "0"},
	"timeLimit": {Kind: "int", Group: "General", Label: "Time limit for the whole run", Flag: "--time-limit", Placeholder: "no limit", Help: "In seconds."},
	"charset": {Kind: "string", Group: "General", Label: "Characters for reading data", Flag: "--charset", Placeholder: "0123456789abcdef",
		Help: "For time-based tests. Fewer characters mean fewer requests."},
	"codec":         {Kind: "string", Group: "General", Label: "Character encoding", Flag: "--codec", Placeholder: "ascii"},
	"checkInternet": {Kind: "bool", Group: "General", Label: "Check the internet connection first", Flag: "--check-internet"},
	"answers":       {Kind: "string", Group: "General", Label: "Answers to questions", Flag: "--answers", Placeholder: "quit=N,follow=N"},
}

// commixVectorEligible refuses a header vector unless the header is one commix actually tests.
func commixVectorEligible(v VectorInput) (bool, string) {
	if v.InsertionPoint != "header" {
		return true, ""
	}
	name := ""
	if len(v.Parameters) > 0 {
		name = strings.ToLower(strings.TrimSpace(v.Parameters[0]))
	}
	if commixKnownHeaders[name] {
		return true, ""
	}
	return false, "Commix tests only the headers User-Agent, Referer and Host, not " + name + "."
}

// commixKnownHeaders is commix's own HTTP_HEADERS list, from src/utils/settings.py.
var commixKnownHeaders = map[string]bool{
	"user-agent": true, "referer": true, "host": true,
}

// ---------------------------------------------------------------------------------------------
// SSTImap
// ---------------------------------------------------------------------------------------------

var sstimapGroups = []string{"Detection", "Request", "Engines", "Payload", "General"}

var sstimapOwned = map[string]string{
	"-u":                "Taken from the attack vector.",
	"--url":             "Taken from the attack vector.",
	"-d":                "Taken from the attack vector.",
	"--data":            "Taken from the attack vector.",
	"-m":                "Taken from the attack vector.",
	"--method":          "Taken from the attack vector.",
	"-i":                "Needs a terminal.",
	"--interactive":     "Needs a terminal.",
	"--load-urls":       "The targets are the attack vectors.",
	"--load-forms":      "The targets are the attack vectors.",
	"-c":                "The workflow already finds the pages to test.",
	"--crawl":           "The workflow already finds the pages to test.",
	"--no-color":        "Always on, so the stored output stays readable.",
	"-t":                "Needs a terminal.",
	"--tpl-shell":       "Needs a terminal.",
	"-x":                "Needs a terminal.",
	"--eval-shell":      "Needs a terminal.",
	"-s":                "Needs a terminal.",
	"--os-shell":        "Needs a terminal.",
	"-S":                "Runs a command on the target. The scan only looks for the weakness.",
	"--os-cmd":          "Runs a command on the target. The scan only looks for the weakness.",
	"-B":                "Opens a shell on the target.",
	"--bind-shell":      "Opens a shell on the target.",
	"-R":                "Opens a shell on the target.",
	"--reverse-shell":   "Opens a shell on the target.",
	"--remote-shell":    "Only for shells, which the framework does not open.",
	"-D":                "SSTImap crashes when it stores the file.",
	"--download":        "SSTImap crashes when it stores the file.",
	"-U":                "Writes a file to the target.",
	"--upload":          "Writes a file to the target.",
	"-F":                "Overwrites files on the target.",
	"--force-overwrite": "Overwrites files on the target.",
}

var sstimapOptions = map[string]VectorOptionMeta{
	// Detection
	"level":      {Kind: "int", Group: "Detection", Label: "Escaping level", Flag: "-l", Placeholder: "1", Help: "1 to 5. A higher level tries more ways out of the surrounding code and sends more requests."},
	"technique":  {Kind: "string", Group: "Detection", Label: "Techniques", Flag: "-r", Placeholder: "REBT", Help: "R shows the result, E uses errors, B is boolean and T uses time. Leave letters out for a shorter scan."},
	"boolOk":     {Kind: "string", Group: "Detection", Label: "Pattern when the answer is true", Flag: "--bool-ok", Placeholder: "regex"},
	"boolErr":    {Kind: "string", Group: "Detection", Label: "Pattern when the answer is an error", Flag: "--bool-err", Placeholder: "regex"},
	"boolMatch":  {Kind: "string", Group: "Detection", Label: "What to compare in boolean tests", Flag: "--bool-match", Placeholder: "code,header_count,byte_len,body_len"},
	"blindDelay": {Kind: "int", Group: "Detection", Label: "Delay in time-based tests", Flag: "--blind-delay", Placeholder: "4 seconds"},
	"legacy":     {Kind: "bool", Group: "Detection", Label: "Also try payloads for old versions", Flag: "--legacy", Placeholder: "off", Help: "These do not work on current template engines."},
	"generic":    {Kind: "bool", Group: "Detection", Label: "Also try general payloads", Flag: "--generic"},

	// Request
	"injectionPoints": {Kind: "string", Group: "Request", Label: "Inputs to test", Flag: "-P", Placeholder: "QBHC", Help: "Q is the query, B the body, H headers and C cookies."},
	"marker":          {Kind: "string", Group: "Request", Label: "Injection marker", Flag: "-M", Placeholder: "*", Help: "Marks the place of the payload. The framework sets it for path vectors."},
	// THE MISSING FIELD. There was no cookie option here at all, while -C and --cookie were both
	// claimed as framework owned and described as "composed per vector: your Cookies setting is
	// carried through". There was no Cookies setting to carry: the form had no field for one, and a
	// value stored over the API was reported as a key nothing reads. A target holding two live,
	// validated session tokens was scanned as an anonymous user.
	"cookie":          {Kind: "string", Group: "Request", Label: "Cookies", Flag: "-C", Repeatable: true, Placeholder: "name=value", Help: "Sent with every request, together with the session of this target."},
	"header":          {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request, together with the session of this target."},
	"dataType":        {Kind: "string", Group: "Request", Label: "Format of the body", Flag: "--data-type", Placeholder: "auto"},
	"userAgent":       {Kind: "string", Group: "Request", Label: "User agent", Flag: "-a"},
	"randomUserAgent": {Kind: "bool", Group: "Request", Label: "Random user agent", Flag: "-A", Help: "Uses the name of a random browser."},
	"delay":           {Kind: "float", Group: "Request", Label: "Pause between requests", Flag: "--delay", Help: "In seconds."},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-p", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the SSTImap container can reach."},
	"verifySsl":   {Kind: "bool", Group: "Request", Label: "Check certificates", Flag: "--verify-ssl", Placeholder: "off"},
	"logResponse": {Kind: "bool", Group: "Request", Label: "Store the responses in the output", Flag: "--log-response"},

	// Engines
	"engine": {Kind: "string", Group: "Engines", Label: "Template engine to test", Flag: "-e", Placeholder: "found automatically", Help: "Use * to test all engines."},

	// Payload. Only the non-interactive, read-only ones.
	"tplCode":  {Kind: "string", Group: "Payload", Label: "Template code to run", Flag: "-T", Placeholder: "7*7", Help: "Runs in the template engine of the target. A calculation is enough to prove the finding."},
	"evalCode": {Kind: "string", Group: "Payload", Label: "Code to run", Flag: "-X", Help: "Runs on the target in the language of the application. Use a harmless line."},
}

// ---------------------------------------------------------------------------------------------
// TInjA
// ---------------------------------------------------------------------------------------------

var tinjaGroups = []string{"Scanning", "Request", "Pacing", "Output"}

var tinjaOwned = map[string]string{
	"-u":            "Taken from the attack vector.",
	"--url":         "Taken from the attack vector.",
	"-d":            "Taken from the attack vector.",
	"--data":        "Taken from the attack vector.",
	"--testheaders": "Taken from the attack vector.",
	"-R":            "Taken from the attack vector.",
	"--raw":         "Taken from the attack vector.",
	"--http":        "TInjA knows it only for saved requests, which the framework does not use.",
	"-j":            "The targets are the attack vectors.",
	"--jsonl":       "The targets are the attack vectors.",
	"--reportpath":  "Each vector gets its own report.",
	"--config":      "The settings in this window replace a configuration file.",
}

var tinjaOptions = map[string]VectorOptionMeta{
	// Scanning
	"csti":        {Kind: "bool", Group: "Scanning", Label: "Test for client-side injection", Flag: "--csti", Placeholder: "off", Help: "Opens the page in a browser to find injection into AngularJS and similar templates. The scan takes longer."},
	"lengthlimit": {Kind: "int", Group: "Scanning", Label: "Longest payload", Flag: "--lengthlimit", Placeholder: "no limit"},
	"parameter":   {Kind: "string", Group: "Scanning", Label: "Extra parameters", Flag: "-p", Repeatable: true},
	"reflection":  {Kind: "string", Group: "Scanning", Label: "Pages that show stored input", Flag: "--reflection", Repeatable: true, Placeholder: "where a stored injection would show up", Help: "Use it if the injected value has its effect on another page."},

	// Request
	"cookie":          {Kind: "string", Group: "Request", Label: "Cookies", Flag: "-c", Repeatable: true, Placeholder: "name=value", Help: "Sent with every request, together with the session of this target."},
	"header":          {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request, together with the session of this target."},
	"useragentchrome": {Kind: "bool", Group: "Request", Label: "Use the Chrome user agent", Flag: "--useragentchrome", Placeholder: "off", Help: "The own user agent of TInjA is blocked by some web application firewalls."},
	"proxyurl": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "--proxyurl", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the TInjA container can reach."},
	"proxycertpath": {Kind: "path", Group: "Request", Label: "Proxy certificate", Flag: "--proxycertpath", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},

	// Pacing
	"ratelimit": {Kind: "float", Group: "Pacing", Label: "Requests per second", Flag: "-r", Placeholder: "no limit"},
	"timeout":   {Kind: "int", Group: "Pacing", Label: "Request timeout", Flag: "--timeout", Placeholder: "15 seconds"},

	// Output
	"verbosity":        {Kind: "enum", Group: "Output", Label: "Detail of the output", Flag: "-v", Choices: []string{"0", "1", "2"}, Placeholder: "1"},
	"escapereport":     {Kind: "bool", Group: "Output", Label: "Escape HTML in the report", Flag: "--escapereport", Placeholder: "off"},
	"precedinglength":  {Kind: "int", Group: "Output", Label: "Text to show before a finding", Flag: "--precedinglength", Placeholder: "30 characters"},
	"subsequentlength": {Kind: "int", Group: "Output", Label: "Text to show after a finding", Flag: "--subsequentlength", Placeholder: "30 characters"},
}

func tinjaSkipReason(insertionPoint string) string {
	switch insertionPoint {
	case "cookie":
		return "TInjA cannot test cookies."
	case "path":
		return "TInjA cannot test the path."
	}
	return ""
}

func commixSkipReason(insertionPoint string) string {
	if insertionPoint == "header" {
		return "Commix tests only the headers User-Agent, Referer and Host."
	}
	return ""
}

func init() {
	registerVectorTools(
		VectorTool{
			Key: "commix", Name: "Commix", Category: "cmdi",
			Binary: "python", Container: "ars0n-framework-v2-commix-1",
			Groups: commixGroups, Options: commixOptions, OwnedFlags: commixOwned,
			// Header is listed as reachable, and then refused per vector by name. Measured: a Referer
			// carrying the injection IS found, so the point is reachable; a custom header is not.
			InsertionPoints: VectorHTTPInsertionPoints,
			Compose:         ComposeCommix,
			Parse:           parseCommixOutput,
			Incomplete:      commixIncomplete,
			Inconclusive:    commixMissedInput,
			SkipReason:      commixSkipReason,
			VectorEligible:  commixVectorEligible,
			// Generous, because commix is SLOW: with its default technique set it spends around two
			// minutes per parameter, most of it in the time-based and file-based stages.
			Timeout:    30 * time.Minute,
			Limitation: "Commix tests query, body, path and cookie vectors. Of the headers it can test only User-Agent, Referer and Host, so vectors for other headers are skipped.",
		},
		VectorTool{
			Key: "sstimap", Name: "SSTImap", Category: "cmdi",
			Binary: "python", Container: "ars0n-framework-v2-sstimap-1",
			Groups: sstimapGroups, Options: sstimapOptions, OwnedFlags: sstimapOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			Compose:         ComposeSSTImap,
			Parse:           parseSSTImapOutput,
			Incomplete:      sstimapIncomplete,
			Timeout:         20 * time.Minute,
			Limitation:      "SSTImap tests query, body, header, cookie and path vectors.",
		},
		VectorTool{
			Key: "tinja", Name: "TInjA", Category: "cmdi",
			Binary: "tinja", Container: "ars0n-framework-v2-tinja-1",
			Groups: tinjaGroups, Options: tinjaOptions, OwnedFlags: tinjaOwned,
			InsertionPoints: []string{"query", "body", "header"},
			UsesReportFile:  true,
			VectorEligible:  vectorMethodEligible("TInjA", true),
			StartsBrowser:   true,
			Compose:         ComposeTInjA,
			Parse:           parseTInjAReport,
			Incomplete:      tinjaIncomplete,
			SkipReason:      tinjaSkipReason,
			Timeout:         20 * time.Minute,
			Limitation:      "TInjA tests query, body and header vectors. It cannot test cookies or the path.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}{"cmdi", "Command Injection & Server-Side Template Injection"})
}
