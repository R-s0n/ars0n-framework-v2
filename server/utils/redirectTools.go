package utils

import "time"

// Server-side request forgery, which is also where the open redirect checks live.
//
// Open redirect is kept here rather than given its own section because it is the same question asked
// of the same parameters: does this input decide where a request goes. The difference is only who
// makes the onward request, the browser or the server, and a parameter that does one is worth testing
// for the other.
//
// THE SECTION IS A CHAIN, and each tool does one job it is actually capable of:
//
//  1. REcollapse is the framework's OWN SSRF scanner. REcollapse itself has no network code at all
//     (grepping its source for requests, urlopen or socket returns nothing); it reads a string and
//     prints mutations of it. So it generates the payloads from the operator's webhook URL and the
//     FRAMEWORK sends them, in redirectProbe.go, one payload at a time at every probeable parameter
//     of every vector. Each payload carries a canary token unique to that parameter, which is what
//     lets a callback name the input that produced it instead of naming the host.
//  2. Nuclei DAST runs STOCK UPSTREAM TEMPLATES with default settings and knows nothing about the
//     webhook. This is a deliberate reversal: it used to run a template this project wrote, which
//     meant maintaining a scanner inside somebody else's fuzzing engine, and the two defects that
//     produced are recorded in redirectProbe.go. Upstream's templates are curated by
//     ProjectDiscovery and each reports under its own id and its own severity, so a finding says
//     which class of bug was proved. The corpus is PINNED at image build time (nuclei-templates
//     v10.4.7) rather than fetched by `nuclei -update-templates`, so detection coverage no longer
//     changes underneath a scan; moving it is a deliberate rebuild.
//  3. SSRFmap weaponises whatever the two above confirmed. It has no detection step anywhere in its
//     core: it takes a raw request and a parameter name and runs EXPLOITATION modules (readfiles,
//     redis, mysql, postgres, smbhash, fastcgi, tomcat, portscan, networkscan) against a parameter
//     it assumes is already vulnerable. It is gated on a finding for exactly that reason.
//
// So the webhook belongs to REcollapse alone now, and lives in its own Webhook section rather than on a
// section-wide button. Nuclei is not gated on it, which matters: before this change a target with no
// webhook configured got NOTHING from this section, including the response-based checks that need no
// callback at all.

// ---------------------------------------------------------------------------------------------
// nuclei, in DAST mode
// ---------------------------------------------------------------------------------------------

var nucleiDastGroups = []string{"Templates", "Fuzzing", "Pacing", "Request", "Output"}

var nucleiDastOwned = map[string]string{
	"-u":                "Taken from the attack vector.",
	"-target":           "Taken from the attack vector.",
	"-l":                "Taken from the attack vector.",
	"-list":             "Taken from the attack vector.",
	"-im":               "Taken from the attack vector.",
	"-input-mode":       "Taken from the attack vector.",
	"-dast":             "Always on, because the scan is made for it.",
	"-jsonl":            "The framework reads this format.",
	"-o":                "Each vector gets its own report file.",
	"-nc":               "Always on, so the stored output stays readable.",
	"-no-color":         "Always on, so the stored output stays readable.",
	"-silent":           "The framework stores the output itself.",
	"-update":           "Nuclei is updated together with the app.",
	"-ut":               "Templates are not updated during a scan.",
	"-update-templates": "Templates are not updated during a scan.",
	"-uncover":          "The targets are the attack vectors.",
}

var nucleiDastOptions = map[string]VectorOptionMeta{
	// Templates
	//
	// These are HONOURED now. They used to be offered here and then dropped by the composer, which
	// put both keys in its skip set and hardcoded -t at a template this project wrote, so an operator
	// choosing a template set changed nothing at all.
	"templates": {Kind: "csv", Group: "Templates", Label: "What to test", Flag: "-t",
		Choices:     []string{"ssrf", "redirect", "rfi", "xxe", "xinclude", "crlf"},
		Placeholder: "ssrf,redirect,rfi,xxe,xinclude", Help: "Add crlf to test for header injection too."},
	"severity":         {Kind: "csv", Group: "Templates", Label: "Only these severities", Flag: "-severity", Choices: []string{"info", "low", "medium", "high", "critical"}, Placeholder: "all"},
	"excludeTemplates": {Kind: "string", Group: "Templates", Label: "Leave out these templates", Flag: "-et", Repeatable: true},
	"extraTemplates":   {Kind: "path", Group: "Templates", Label: "Own templates", Flag: "-t", Repeatable: true, Placeholder: "/app/wordlists/...", Help: "Put the templates in the framework's wordlists folder and write /app/wordlists/ before the name of their folder.", OwnFile: true},

	// Fuzzing
	"fuzzAggression": {Kind: "enum", Group: "Fuzzing", Label: "Number of payloads", Flag: "-fa", Choices: []string{"low", "medium", "high"},
		Placeholder: "low", Help: "Higher sends more payloads and takes longer."},
	"fuzzingType":        {Kind: "enum", Group: "Fuzzing", Label: "How the value is changed", Flag: "-ft", Choices: []string{"replace", "prefix", "postfix", "infix"}, Placeholder: "from the template", Help: "Replace it, or add the payload before, after or inside it."},
	"fuzzingMode":        {Kind: "enum", Group: "Fuzzing", Label: "Parameters to change", Flag: "-fm", Choices: []string{"single", "multiple"}, Placeholder: "from the template", Help: "One at a time, or all at once."},
	"fuzzParamFrequency": {Kind: "int", Group: "Fuzzing", Label: "Skip a parameter after", Flag: "-fuzz-param-frequency", Placeholder: "10", Help: "A parameter that never leads to a result is skipped after this many tries."},
	"displayFuzzPoints":  {Kind: "bool", Group: "Fuzzing", Label: "Show which parameters were tested", Flag: "-dfp", Placeholder: "off"},

	// Pacing
	"rateLimit":   {Kind: "int", Group: "Pacing", Label: "Requests per second", Flag: "-rl", Placeholder: "150"},
	"concurrency": {Kind: "int", Group: "Pacing", Label: "Templates at the same time", Flag: "-c", Placeholder: "25"},
	"timeout":     {Kind: "int", Group: "Pacing", Label: "Request timeout", Flag: "-timeout", Placeholder: "10 seconds"},
	"retries":     {Kind: "int", Group: "Pacing", Label: "Retries", Flag: "-retries", Placeholder: "1"},

	// Request
	"header": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request."},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-proxy", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the Nuclei container can reach."},
	"followRedirects":  {Kind: "bool", Group: "Request", Label: "Follow redirects", Flag: "-fr", Placeholder: "off", Help: "Leave it off. Open redirects are found in the redirect itself."},
	"interactshServer": {Kind: "string", Group: "Request", Label: "Callback server", Flag: "-iserver", Placeholder: "the public servers of ProjectDiscovery", Help: "Receives the requests that prove blind findings. Set your own to keep them private."},
	"noInteractsh":     {Kind: "bool", Group: "Request", Label: "Do not use a callback server", Flag: "-ni", Placeholder: "off", Help: "Finds only what the page itself shows. Nothing is sent to an outside service."},

	// Output
	"verbose":       {Kind: "bool", Group: "Output", Label: "Detailed output", Flag: "-v"},
	"includeRR":     {Kind: "bool", Group: "Output", Label: "Store requests and responses", Flag: "-irr", Placeholder: "on by default in jsonl output"},
	"matcherStatus": {Kind: "bool", Group: "Output", Label: "Show templates without a match", Flag: "-ms"},
}

// ---------------------------------------------------------------------------------------------
// REcollapse
// ---------------------------------------------------------------------------------------------

// The Webhook group is why the section no longer has a Configure Webhook button. REcollapse is the
// only tool that uses the webhook now, so the fields belong on its own Config modal, and the modal
// renders a tab per group without needing to know what is in them.
var recollapseGroups = []string{"Webhook", "Mutation", "Encoding", "Replay"}

var recollapseOwned = map[string]string{
	"-f":          "Taken from the attack vector.",
	"--file":      "Taken from the attack vector.",
	"-nt":         "Only prints a table.",
	"--normtable": "Only prints a table.",
	"-tt":         "Only prints a table.",
	"-ct":         "Only prints a table.",
	"--html":      "Only changes the look of tables.",
}

var recollapseOptions = map[string]VectorOptionMeta{
	// Webhook. NOT REcollapse flags: these are the out-of-band pair, stored in the section store and
	// surfaced here so they appear as a tab on this tool's Config modal. See webhookSettingKeys in
	// vectorAPI.go for the read and write path, which is also where the validation runs.
	"listeningWebhookURL": {Kind: "string", Group: "Webhook", Label: "Webhook URL", Flag: "",
		Placeholder: "https://webhook.site/your-id",
		Help:        "The payloads point here. A request that arrives proves the finding, so the address must be reachable from the internet. Localhost is refused."},
	"resultsWebhookURL": {Kind: "string", Group: "Webhook", Label: "URL with the received requests", Flag: "",
		Placeholder: "https://webhook.site/token/your-id/requests",
		Help:        "The framework reads this page after the scan to see which payloads arrived. It can return text or JSON."},
	"resultsAuthHeader": {Kind: "string", Group: "Webhook", Label: "Header for reading the results", Flag: "",
		Placeholder: "Api-Key: your-key",
		Help:        "Needed if the inbox is private. Without it, webhook.site shows a login page and no finding is confirmed."},

	// Mutation
	"modes": {Kind: "csv", Group: "Mutation", Label: "Places to change", Flag: "-m",
		Choices:     []string{"1", "2", "3", "4", "5", "6", "7"},
		Placeholder: "1,2,3,4,5,6,7", Help: "1 start, 2 separators, 3 similar characters, 4 end, 5 regex characters, 6 upper and lower case, 7 cut-off characters."},
	"range":    {Kind: "string", Group: "Mutation", Label: "Characters to insert", Flag: "-r", Placeholder: "0,0xff", Help: "First and last byte value."},
	"size":     {Kind: "int", Group: "Mutation", Label: "Characters to insert at once", Flag: "-s", Placeholder: "1", Help: "2 or more creates very many payloads."},
	"alphanum": {Kind: "bool", Group: "Mutation", Label: "Also insert letters and digits", Flag: "-an", Placeholder: "off"},
	"maxnorm":  {Kind: "int", Group: "Mutation", Label: "Similar characters for each letter", Flag: "-mn", Placeholder: "3"},
	"maxtrunc": {Kind: "int", Group: "Mutation", Label: "Cut-off forms for each character", Flag: "-mt", Placeholder: "3"},

	// Encoding
	"encoding": {Kind: "enum", Group: "Encoding", Label: "Encoding of the payloads", Flag: "-e", Choices: []string{"1", "2", "3", "4"},
		Placeholder: "1", Help: "1 URL encoding, 2 Unicode, 3 none, 4 double URL encoding."},

	// Replay. Not REcollapse's own options: REcollapse only prints mutations, so these govern what the
	// framework does with them in redirectProbe.go.
	"replayLimit": {Kind: "int", Group: "Replay", Label: "Most payloads for each parameter", Flag: "",
		Placeholder: "250",
		Help:        "The known ways around a filter are always sent too, about two dozen. A higher number multiplies with every parameter and vector, so a scan can grow very large."},
	"probeDelayMs": {Kind: "int", Group: "Replay", Label: "Pause between requests", Flag: "",
		Placeholder: "100 milliseconds",
		Help:        "Use 0 only for your own test systems."},
}

// ---------------------------------------------------------------------------------------------
// SSRFmap
// ---------------------------------------------------------------------------------------------

var ssrfmapGroups = []string{"Modules", "Network", "Request"}

var ssrfmapOwned = map[string]string{
	"-r":        "Taken from the attack vector.",
	"-p":        "Taken from the attack vector.",
	"-l":        "Only for opening a shell, which the framework does not do.",
	"--lhost":   "Only for opening a shell, which the framework does not do.",
	"--lport":   "Only for opening a shell, which the framework does not do.",
	"--logfile": "The framework stores the output itself.",
}

var ssrfmapOptions = map[string]VectorOptionMeta{
	// Modules. The read-only ones are offered; the rest are named in the placeholder so an operator
	// knows they exist and that they are a per-finding decision rather than a checkbox.
	"modules": {Kind: "csv", Group: "Modules", Label: "What to do with the finding", Flag: "-m",
		Choices: []string{"portscan", "networkscan", "readfiles", "aws", "gce", "alibaba", "digitalocean",
			"consul", "docker", "github", "zabbix", "memcache", "redis", "mysql", "postgres",
			"fastcgi", "tomcat", "smtp", "axfr", "socksproxy", "smbhash", "custom"},
		Placeholder: "portscan", Help: "Aws, gce, alibaba and digitalocean read cloud data. Readfiles reads files. Most others talk to services inside the network and can change them, so choose with care."},
	"level":       {Kind: "int", Group: "Modules", Label: "Level", Flag: "--level", Placeholder: "1", Help: "1 to 5. A higher level scans more addresses."},
	"targetFiles": {Kind: "string", Group: "Modules", Label: "Files to read", Flag: "--rfiles", Placeholder: "/etc/passwd", Help: "Used only by the module readfiles."},
	"ldomain":     {Kind: "string", Group: "Modules", Label: "Domain for a zone transfer", Flag: "--ldomain", Help: "Used only by the module axfr."},

	// Network
	"ssl": {Kind: "bool", Group: "Network", Label: "Always use HTTPS", Flag: "--ssl", Placeholder: "off",
		Help: "An https target already uses it. Certificates are never checked."},
	"proxy": {Kind: "string", Group: "Network", Label: "Proxy", Flag: "--proxy", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the SSRFmap container can reach."},

	// Request
	"userAgent": {Kind: "string", Group: "Request", Label: "User agent", Flag: "--uagent"},
	"verbose":   {Kind: "bool", Group: "Request", Label: "Detailed output", Flag: "-v"},
}

func init() {
	registerVectorTools(
		VectorTool{
			Key: "nuclei-dast", Name: "Nuclei DAST", Category: "redirect-ssrf",
			Binary: "nuclei", Container: "ars0n-framework-v2-nuclei-1",
			Groups: nucleiDastGroups, Options: nucleiDastOptions, OwnedFlags: nucleiDastOwned,
			// Four of the five. Measured by driving nuclei from a RAW REQUEST rather than a URL: given a
			// URL it fuzzes the query string alone, given the request it also fuzzes the body, the
			// headers and the cookies. Path is not fuzzed either way, even when the template declares it.
			InsertionPoints: []string{"query", "body", "header", "cookie"},
			// NOT gated on the webhook any more. It runs stock upstream templates and never sees the
			// callback URL, and gating it was actively harmful: a target with no webhook configured got
			// nothing at all from this section, including response-ssrf and open-redirect, which prove
			// themselves from the response and need no callback in the first place.
			UsesReportFile: true,
			Compose:        ComposeNucleiDast,
			Parse:          parseNucleiDastReport,
			SkipReason:     nucleiDastSkipReason,
			Timeout:        25 * time.Minute,
			Limitation:     "Nuclei tests query, body, header and cookie vectors for requests the server can be made to send, and for open redirects. It does not test the path. It can miss blind findings, so run REcollapse with a webhook too.",
		},
		VectorTool{
			Key: "recollapse", Name: "REcollapse", Category: "redirect-ssrf",
			Binary: "recollapse", Container: "ars0n-framework-v2-recollapse-1",
			Groups: recollapseGroups, Options: recollapseOptions, OwnedFlags: recollapseOwned,
			// All five. REcollapse itself still sends nothing, but the framework now sends its output
			// (redirectProbe.go), and the prober reaches every insertion point including a path segment,
			// which is the proxy-style endpoint where a path IS a URL.
			InsertionPoints:        VectorHTTPInsertionPoints,
			RequiresSectionSetting: "listeningWebhookURL",
			// NO DedupeKey any more. It used to build one list per target because nothing here sent
			// anything; now the send is the scan, so it has to run per vector like every other detector.
			// Generation is local and costs the target nothing, so regenerating per vector is cheap.
			Compose:    ComposeREcollapse,
			Parse:      parseREcollapseOutput,
			Timeout:    45 * time.Minute,
			Limitation: "This scan sends many forms of your webhook URL to every parameter of a vector and watches which ones make the server call it. Session cookies and CSRF tokens are never changed, so the session stays alive.",
		},
		VectorTool{
			Key: "ssrfmap", Name: "SSRFmap", Category: "redirect-ssrf",
			Binary: "python", Container: "ars0n-framework-v2-ssrfmap-1",
			Groups: ssrfmapGroups, Options: ssrfmapOptions, OwnedFlags: ssrfmapOwned,
			InsertionPoints: []string{"query", "body", "header", "cookie"},
			RequiresFinding: "redirect-ssrf",
			Compose:         ComposeSSRFmap,
			Parse:           parseSSRFmapOutput,
			Incomplete:      ssrfmapIncomplete,
			Timeout:         20 * time.Minute,
			Limitation:      "SSRFmap uses a finding, it does not look for new ones. It runs only on vectors where REcollapse or Nuclei DAST found something.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
		// The KEY stays "redirect-ssrf" while the NAME changes. The key is the route prefix in main.go and
		// the category column on vector_scans, vector_findings and vector_section_settings, so renaming it
		// would orphan every stored row and 404 every saved link for a change nobody asked for. Only the
		// display name is the section's name.
	}{"redirect-ssrf", "Server-Side Request Forgery"})
}

func nucleiDastSkipReason(insertionPoint string) string {
	if insertionPoint == "path" {
		return "nuclei does not fuzz a path segment. Measured: a template declaring " +
			"parts: [query, body, header, cookie, path] fuzzed the first four and never touched the " +
			"path, driven either from a URL or from a raw request."
	}
	return ""
}
