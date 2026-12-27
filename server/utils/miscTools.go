package utils

import (
	"time"
)

// The Miscellaneous section: Upload_Bypass, jwt_tool and pphack.
//
// They share nothing except that each is the only tool of its kind here, and each takes a different
// target: a request the operator marked as an upload, a token the framework found, and a GET vector.

var uploadBypassOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Targets", Label: "Requests that upload a file", Help: "Choose requests that already upload a file without an error. The scan changes them."},

	// Required by the tool. Without a way to tell an accepted upload from a rejected one it cannot
	// decide anything, and it refuses to start rather than guessing.
	"extension":  {Kind: "string", Group: "Upload", Label: "Extension to get past the filter", Flag: "-E", Placeholder: "php", Help: "A file type that the target should refuse. The scan does not run without it."},
	"allowed":    {Kind: "string", Group: "Upload", Label: "Extension the target accepts", Flag: "-A", Placeholder: "found automatically"},
	"success":    {Kind: "string", Group: "Upload", Label: "Text on the page after an accepted upload", Flag: "-s", Help: "Set this, the text for a refused upload, or the status code. Only one of the three is used."},
	"failure":    {Kind: "string", Group: "Upload", Label: "Text on the page after a refused upload", Flag: "-f"},
	"statusCode": {Kind: "int", Group: "Upload", Label: "Status code of an accepted upload", Flag: "-S"},
	"uploadDir":  {Kind: "string", Group: "Upload", Label: "Folder of the uploaded files", Flag: "-D", Placeholder: "/uploads", Help: "Set it if you know where the target stores uploads."},

	"detect": {Kind: "bool", Group: "Mode", Label: "Upload harmless files", Placeholder: "on",
		Help: "Used unless you choose one of the other two."},
	"exploit": {Kind: "bool", Group: "Mode", Label: "Upload web shells", Placeholder: "off",
		Help: "Leaves code on the target that anyone who finds it can run. Turn it on only if you have permission, and remove the files afterwards."},
	"antiMalware": {Kind: "bool", Group: "Mode", Label: "Upload the EICAR test file", Placeholder: "off",
		Help: "A harmless file that virus scanners react to, so the target may notice it."},

	"includeOnly": {Kind: "string", Group: "Modules", Label: "Use only these modules", Flag: "-i", Placeholder: "all"},
	"exclude":     {Kind: "string", Group: "Modules", Label: "Leave out these modules", Flag: "-x", Placeholder: "none"},

	"base64":         {Kind: "bool", Group: "Request", Label: "Send the file as Base64", Flag: "--base64", Placeholder: "off"},
	"allowRedirects": {Kind: "bool", Group: "Request", Label: "Follow redirects", Flag: "--allow_redirects"},
	"put":            {Kind: "bool", Group: "Request", Label: "Use PUT", Flag: "-P", Placeholder: "off"},
	"patch":          {Kind: "bool", Group: "Request", Label: "Use PATCH", Flag: "-Pa", Placeholder: "off"},
	"continueAll":    {Kind: "bool", Group: "Request", Label: "Continue after the first success", Flag: "-c", Placeholder: "off"},
	"timeout":        {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "-t", Placeholder: "8 seconds"},
	"rateLimit":      {Kind: "int", Group: "Request", Label: "Pause between requests", Flag: "-rl", Help: "In milliseconds."},
	"insecure":       {Kind: "bool", Group: "Request", Label: "Accept invalid certificates", Flag: "-k", Placeholder: "off"},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-p", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the Upload_Bypass container can reach."},
}

var uploadBypassOwned = map[string]string{
	"-r":             "Taken from the upload request you chose.",
	"--request_file": "Taken from the upload request you chose.",
	"-o":             "Each scan gets its own report file.",
	"--output":       "Each scan gets its own report file.",
	"-u":             "Upload_Bypass is updated together with the app.",
	"--update":       "Upload_Bypass is updated together with the app.",
	"--burp_http":    "Use the proxy setting instead.",
	"--burp_https":   "Use the proxy setting instead.",
	"-l":             "Only lists the modules.",
	"--list":         "Only lists the modules.",
	"--resume":       "Each scan starts fresh.",
	"-U":             "Only prints help.",
	"--usage":        "Only prints help.",
}

var jwtToolOptions = map[string]VectorOptionMeta{
	// Every one of these needs a target URL. Measured: with a mode selected and no -t, jwt_tool prints
	// "No target secified (-t), cannot scan offline." and does nothing at all.
	"playbook":     {Kind: "bool", Group: "Scan", Label: "Standard checks", Help: "Tries the known attacks on the token. Needs \"URL that accepts the token\"."},
	"errorFuzz":    {Kind: "bool", Group: "Scan", Label: "Look for errors", Help: "Puts unusual values in the claims of the token. Needs \"URL that accepts the token\"."},
	"commonClaims": {Kind: "bool", Group: "Scan", Label: "Try common claims", Help: "Adds claims that other applications use, such as admin. Needs \"URL that accepts the token\"."},
	"allTests":     {Kind: "bool", Group: "Scan", Label: "All checks", Help: "Runs every check, which sends many requests. Needs \"URL that accepts the token\"."},

	"algNone":       {Kind: "bool", Group: "Exploits", Label: "No signature (alg: none)"},
	"nullSignature": {Kind: "bool", Group: "Exploits", Label: "Empty signature"},
	"blankPassword": {Kind: "bool", Group: "Exploits", Label: "Empty password"},
	"psychic":       {Kind: "bool", Group: "Exploits", Label: "Zero signature for ECDSA", Help: "Works against some old Java versions."},
	"injectJWKS":    {Kind: "bool", Group: "Exploits", Label: "Own key inside the token"},
	"spoofJWKS":     {Kind: "bool", Group: "Exploits", Label: "Own key from a URL", Help: "Set \"URL of your key set\" too."},
	"jwksURL":       {Kind: "string", Group: "Exploits", Label: "URL of your key set", Flag: "-ju", Help: "A JWKS file on a server you control."},
	"keyConfusion":  {Kind: "bool", Group: "Exploits", Label: "Key confusion", Help: "Signs the token with the public key of the server. Set \"Public key\" too."},
	"publicKey":     {Kind: "path", Group: "Exploits", Label: "Public key", Flag: "-pk", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},

	"privateKey": {Kind: "path", Group: "Exploits", Label: "Private key", Flag: "-pr", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},
	"jwksFile":   {Kind: "path", Group: "Exploits", Label: "Key set file", Flag: "-jw", Placeholder: "/app/wordlists/...", Help: "A JWKS file. " + wordlistFolderHelp},
	"verify":     {Kind: "bool", Group: "Exploits", Label: "Check the RSA signature", Flag: "-V", Help: "Uses the public key."},

	// -C is an argparse error without one of these three, so the composer refuses rather than letting
	// jwt_tool print its usage and exit having touched nothing.
	"crack":      {Kind: "bool", Group: "Crack", Label: "Guess the secret", Flag: "-C", Help: "Works for HMAC tokens. Set a word list, a password or a key file too. Nothing is sent to the target."},
	"dictionary": {Kind: "path", Group: "Crack", Label: "Word list", Flag: "-d", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},
	"password":   {Kind: "string", Group: "Crack", Label: "Password to try", Flag: "-p"},
	"keyfile":    {Kind: "path", Group: "Crack", Label: "Key file", Flag: "-kf", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},

	"targetURL": {Kind: "string", Group: "Request", Label: "URL that accepts the token", Flag: "-t", Placeholder: "https://example.com/account",
		Help: "Changed tokens are sent here. Without it, the scan only shows what the token contains."},
	"canaryValue": {Kind: "string", Group: "Request", Label: "Text that shows the token was accepted", Flag: "-cv", Help: "Text that is on the page only for a logged-in user. Without it, a result only means that the page answered."},
	"headers":     {Kind: "string", Group: "Request", Label: "Headers", Flag: "-rh", Repeatable: true, Placeholder: "Name: value"},
	"cookies":     {Kind: "string", Group: "Request", Label: "Cookies", Flag: "-rc", Placeholder: "name=value"},
	"postData":    {Kind: "string", Group: "Request", Label: "Body of the request", Flag: "-pd", Help: "If you set it, the token is sent with POST."},
	"rate":        {Kind: "int", Group: "Request", Label: "Requests per minute", Flag: "-rt", Placeholder: "no limit"},
	"noRedirect":  {Kind: "bool", Group: "Request", Label: "Do not follow redirects", Flag: "-nr", Placeholder: "off"},
}

var jwtToolOwned = map[string]string{
	// Measured: the config jwt_tool generates on first run points at a proxy on 127.0.0.1:8080, so
	// every request-sending run died with "[ERROR] ProxyError - check proxy is up" having tested
	// nothing. -np is the only control it offers, and it is always on.
	"-np":            "Always on.",
	"--noproxy":      "Always on.",
	"-i":             "Taken from the URL.",
	"--insecure":     "Taken from the URL.",
	"-r":             "The framework passes the token itself.",
	"--request":      "The framework passes the token itself.",
	"-Q":             "Only reads the log of jwt_tool.",
	"--query":        "Only reads the log of jwt_tool.",
	"-T":             "Asks questions while it runs, which a scan cannot answer.",
	"--tamper":       "Asks questions while it runs, which a scan cannot answer.",
	"-I":             "Asks questions while it runs, which a scan cannot answer.",
	"--injectclaims": "Asks questions while it runs, which a scan cannot answer.",
	"-M":             "Use the scan switches instead.",
	"--mode":         "Use the scan switches instead.",
	"-X":             "Use the attack switches instead.",
	"--exploit":      "Use the attack switches instead.",
	"-S":             "Each attack chooses its own signature.",
	"--sign":         "Each attack chooses its own signature.",
	"-b":             "Would hide the explanation of the findings.",
	"--bare":         "Would hide the explanation of the findings.",
}

var pphackOptions = map[string]VectorOptionMeta{
	"concurrency": {Kind: "int", Group: "Scan", Label: "Pages at the same time", Flag: "-c", Placeholder: "50"},
	"timeout":     {Kind: "int", Group: "Scan", Label: "Request timeout", Flag: "-t", Placeholder: "20 seconds"},
	"rateLimit":   {Kind: "int", Group: "Scan", Label: "Requests per second", Flag: "-rl", Placeholder: "no limit"},
	"payload":     {Kind: "string", Group: "Scan", Label: "Own payload", Flag: "-p", Placeholder: "the built-in one"},
	"javascript":  {Kind: "string", Group: "Scan", Label: "Own JavaScript to run", Flag: "-js"},
	"exploit": {Kind: "bool", Group: "Scan", Label: "Try to use each finding", Flag: "-e", Placeholder: "off",
		Help: "Also runs a harmless script on the page to prove what the finding allows."},
	"userAgent": {Kind: "string", Group: "Request", Label: "User agent", Flag: "-ua", Placeholder: "random"},
	"headers": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value",
		Help: "Sent with every request."},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-px", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the pphack container can reach."},
	"verbose": {Kind: "bool", Group: "Scan", Label: "Detailed output", Flag: "-v"},
}

var pphackOwned = map[string]string{
	"-u":      "Taken from the attack vector.",
	"-url":    "Taken from the attack vector.",
	"-l":      "Each run tests one attack vector.",
	"-list":   "Each run tests one attack vector.",
	"-j":      "The framework reads this format.",
	"-json":   "The framework reads this format.",
	"-s":      "Would hide the findings.",
	"-silent": "Would hide the findings.",
	"-o":      "Each scan gets its own report file.",
}

func init() {
	registerVectorTools(
		VectorTool{
			Key: "upload-bypass", Name: "Upload_Bypass", Category: "misc",
			// Run through env, not python, because the target's scheme has to reach the tool as an
			// environment variable: it has no flag for it. See ComposeUploadBypass.
			Binary: "env", Container: "ars0n-framework-v2-upload-bypass-1",
			Groups:  []string{"Targets", "Upload", "Mode", "Modules", "Request"},
			Options: uploadBypassOptions, OwnedFlags: uploadBypassOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       uploadRequestRowSource,
			Needs:           "a captured request that uploads a file, picked on its Targets tab",
			ScanUnit:        "request",
			UsesReportFile:  true,
			Compose:         ComposeUploadBypass,
			Parse:           parseUploadBypassOutput,
			Timeout:         30 * time.Minute,
			Limitation:      "Upload_Bypass changes a request that already uploads a file, to get a forbidden file type past the filter. It needs the extension to try and a way to see if an upload was accepted.",
		},
		VectorTool{
			Key: "jwt-tool", Name: "jwt_tool", Category: "misc",
			// sh, because one token can need several runs of jwt_tool.
			Binary: "sh", Container: "ars0n-framework-v2-jwt-tool-1",
			Groups:  []string{"Scan", "Exploits", "Crack", "Request"},
			Options: jwtToolOptions, OwnedFlags: jwtToolOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       jwtRowSource,
			Needs:           "a JSON Web Token in the captured traffic",
			ScanUnit:        "token",
			Compose:         ComposeJWTTool,
			Parse:           parseJWTToolOutput,
			Incomplete:      jwtToolIncomplete,
			Inconclusive:    jwtInconclusive,
			Timeout:         30 * time.Minute,
			Limitation:      "The tokens come from the recorded traffic of this target, each one once. Set a URL and a text that only a logged-in user sees, so the scan can prove that a changed token is accepted.",
		},
		VectorTool{
			Key: "pphack", Name: "pphack", Category: "misc",
			Binary: "pphack", Container: "ars0n-framework-v2-pphack-1",
			Groups:  []string{"Scan", "Request"},
			Options: pphackOptions, OwnedFlags: pphackOwned,
			// GET only, and not by preference: the payload reaches the sink through the URL, so a body
			// vector is a request spent on something that cannot fire.
			InsertionPoints: []string{"query", "path"},
			RowSource:       getVectorRowSource,
			Needs:           "an attack vector on a GET request",
			DedupeKey:       func(v VectorInput) string { return v.TargetURL() },
			ScanUnit:        "URL",
			StartsBrowser:   true,
			Compose:         ComposePphack,
			Parse:           parsePphackOutput,
			Incomplete:      pphackIncomplete,
			// Measured on ginandjuice.shop/blog, which pphack reports as VULN from the command line:
			// 3 hits in 6 identical runs. Whether the page's own scripts have loaded and merged the
			// payload by the time it looks is a race, so one run is a coin flip and 24 vectors came
			// back clean on a target with documented client-side prototype pollution. Four attempts
			// takes a 50% detector to about 94%.
			AttemptsWhenEmpty: 4,
			SkipReason:        pphackSkipReason,
			Timeout:           20 * time.Minute,
			Limitation:        "pphack opens GET vectors in a browser and looks for prototype pollution in the scripts of the page. It does not find prototype pollution on the server.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}{"misc", "Miscellaneous"})
}

func pphackSkipReason(insertionPoint string) string {
	switch insertionPoint {
	case "body", "cookie", "header":
		return "pphack pollutes through the URL, which the page's JavaScript then parses. A " +
			insertionPoint + " never reaches that sink, so scanning one would be requests spent on " +
			"something that cannot fire."
	}
	return ""
}
