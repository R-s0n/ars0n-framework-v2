package utils

import (
	"time"
)

// The GraphQL section: graphql-cop, clairvoyance and graphw00f.
//
// Every tool here takes ONE endpoint and each keeps its OWN list of them, in its own settings. That
// is a deliberate choice by the operator: which endpoints speak GraphQL is their judgement, and
// marking one is an act rather than a guess. The cost is that three lists can disagree, so each
// config modal is told what the other two already know about.

// The twelve checks graphql-cop actually runs, taken from the tests dict in lib/tests/__init__.py
// rather than from the README. Four of them are load generating and are off by default.
//
// field_duplication is NOT here on purpose: the module exists but upstream commented it out of the
// registry, citing issue 43. Offering it would produce "cannot be excluded, skipping" and nothing else.
var graphqlCopTests = []struct {
	Key   string
	Flag  string
	Label string
	Help  string
	DoS   bool
}{
	{"introspection", "introspection", "Introspection is on", "", false},
	{"fieldSuggestions", "field_suggestions", "Errors suggest field names", "", false},
	{"detectGraphiql", "detect_graphiql", "Open GraphiQL console", "", false},
	{"getMethodSupport", "get_method_support", "Queries with GET", "", false},
	{"traceMode", "trace_mode", "Trace or debug mode is on", "", false},
	{"getBasedMutation", "get_based_mutation", "Mutations with GET", "", false},
	{"postBasedCsrf", "post_based_csrf", "Form requests are accepted", "These can make CSRF possible.", false},
	{"unhandledError", "unhandled_error_detection", "Detailed error messages", "", false},
	{"aliasOverloading", "alias_overloading", "Many aliases in one query", "Puts load on the server: one query with 101 aliases.", true},
	{"batchQuery", "batch_query", "Many queries in one request", "Puts load on the server.", true},
	{"directiveOverloading", "directive_overloading", "Many directives in one query", "Puts load on the server.", true},
	{"circularIntrospection", "circular_query_introspection", "Nested introspection query", "Puts load on the server.", true},
}

var graphqlCopOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Endpoints", Label: "GraphQL URLs",
		Placeholder: "https://example.com/graphql", Help: "One per line. Only these URLs are tested."},
	"headers": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true,
		Placeholder: "{\"Authorization\": \"Bearer token\"}", Help: "As JSON. Sent with every request."},
	"proxy":    {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-x", Placeholder: "http://127.0.0.1:8080", Help: "Use an address the graphql-cop container can reach."},
	"force":    {Kind: "bool", Group: "Request", Label: "Scan even if GraphQL is not found", Flag: "-f", Placeholder: "off"},
	"wordlist": {Kind: "path", Group: "Request", Label: "List of GraphQL paths", Flag: "-w", Placeholder: "/app/wordlists/...", Help: "Used if a URL has no path. " + wordlistFolderHelp},
}

var graphqlCopOwned = map[string]string{
	"-t":               "Taken from the list of GraphQL URLs.",
	"--target":         "Taken from the list of GraphQL URLs.",
	"-o":               "The framework reads this format.",
	"--output":         "The framework reads this format.",
	"-e":               "Use the check switches instead.",
	"--excluded-tests": "Use the check switches instead.",
	"-l":               "Only lists the checks.",
	"--list-tests":     "Only lists the checks.",
	"-T":               "The framework does not use Tor.",
	"--tor":            "The framework does not use Tor.",
	"-v":               "Only prints the version.",
	"--version":        "Only prints the version.",
	"-d":               "Would mix extra headers into the stored output.",
	"--debug":          "Would mix extra headers into the stored output.",
}

var clairvoyanceOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Endpoints", Label: "GraphQL URLs",
		Placeholder: "https://example.com/graphql", Help: "One per line. Only these URLs are tested."},
	"wordlist":   {Kind: "path", Group: "Scan", Label: "Word list", Flag: "-w", Placeholder: "the built-in list", Help: "Only fields with a name on this list can be found. " + wordlistFolderHelp},
	"document":   {Kind: "string", Group: "Scan", Label: "First query", Flag: "-d", Placeholder: "query { FUZZ }", Help: "FUZZ marks the place for the words."},
	"concurrent": {Kind: "int", Group: "Scan", Label: "Requests at the same time", Flag: "-c"},
	"profile":    {Kind: "enum", Group: "Scan", Label: "Speed", Flag: "-p", Choices: []string{"slow", "fast"}, Help: "Slow is safer for a server that limits requests."},
	"maxRetries": {Kind: "int", Group: "Scan", Label: "Retries", Flag: "-m"},
	"backoff":    {Kind: "int", Group: "Scan", Label: "Longer pause after each error", Flag: "-b", Help: "The pause is multiplied by this number."},
	"headers": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value",
		Help: "Sent with every request."},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-x", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the clairvoyance container can reach."},
	"noSSL":       {Kind: "bool", Group: "Request", Label: "Accept invalid certificates", Flag: "-k", Placeholder: "off"},
	"inputSchema": {Kind: "path", Group: "Scan", Label: "Schema to add to", Flag: "-i", Placeholder: "/app/wordlists/...", Help: wordlistFolderHelp},
	"verbose":     {Kind: "bool", Group: "Scan", Label: "Detailed output", Flag: "-v"},
}

var clairvoyanceOwned = map[string]string{
	"-o":         "The framework reads the schema from here.",
	"--output":   "The framework reads the schema from here.",
	"--progress": "Always off, so the stored output stays readable.",
	"-wv":        "Only checks a word list.",
	"--validate": "Only checks a word list.",
}

var graphw00fOptions = map[string]VectorOptionMeta{
	"endpoints": {Kind: "csv", Group: "Endpoints", Label: "GraphQL URLs",
		Placeholder: "https://example.com/graphql", Help: "One per line. Only these URLs are tested."},
	"headers": {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value",
		Help: "Sent with every request."},
	"userAgent": {Kind: "string", Group: "Request", Label: "User agent", Flag: "-u"},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-p", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the graphw00f container can reach."},
	"timeout":    {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "-T", Help: "In seconds."},
	"noRedirect": {Kind: "bool", Group: "Request", Label: "Do not follow redirects", Flag: "-r"},
	"wordlist":   {Kind: "path", Group: "Scan", Label: "List of GraphQL paths", Flag: "-w", Placeholder: "/app/wordlists/...", Help: "Used if \"Also look for other GraphQL URLs\" is on. " + wordlistFolderHelp},
	"alsoDetect": {Kind: "bool", Group: "Scan", Label: "Also look for other GraphQL URLs", Placeholder: "off",
		Help: "Tries well-known GraphQL paths on the same host."},
}

var graphw00fOwned = map[string]string{
	"-t":            "Taken from the list of GraphQL URLs.",
	"--target":      "Taken from the list of GraphQL URLs.",
	"-f":            "Always on, because the scan is made for it.",
	"--fingerprint": "Always on, because the scan is made for it.",
	"-o":            "Each URL gets its own report file.",
	"--output-file": "Each URL gets its own report file.",
	"-l":            "Only lists the known engines.",
	"--list":        "Only lists the known engines.",
	"-v":            "Only prints the version.",
	"--version":     "Only prints the version.",
}

func init() {
	registerVectorTools(
		VectorTool{
			Key: "graphql-cop", Name: "graphql-cop", Category: "graphql",
			Binary: "python", Container: "ars0n-framework-v2-graphql-cop-1",
			Groups:  []string{"Endpoints", "Checks", "Request"},
			Options: graphqlCopOptionsWithChecks(), OwnedFlags: graphqlCopOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       graphqlRowSource("graphql-cop"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "endpoint",
			Compose:         ComposeGraphqlCop,
			Parse:           parseGraphqlCopOutput,
			Timeout:         15 * time.Minute,
			Limitation:      "graphql-cop checks each GraphQL URL for unsafe settings. The four checks that put load on the server are off until you turn them on.",
		},
		VectorTool{
			Key: "clairvoyance", Name: "clairvoyance", Category: "graphql",
			Binary: "python", Container: "ars0n-framework-v2-clairvoyance-1",
			Groups:  []string{"Endpoints", "Scan", "Request"},
			Options: clairvoyanceOptions, OwnedFlags: clairvoyanceOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			UsesReportFile:  true,
			RowSource:       graphqlRowSource("clairvoyance"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "endpoint",
			Compose:         ComposeClairvoyance,
			Parse:           parseClairvoyanceSchema,
			// A wordlist of several thousand entries is several thousand requests, in batches.
			Timeout:    45 * time.Minute,
			Limitation: "clairvoyance rebuilds the schema when introspection is turned off. It needs a server that suggests field names in its errors. An empty result means that nothing could be recovered.",
		},
		VectorTool{
			Key: "graphw00f", Name: "graphw00f", Category: "graphql",
			// graphw00f-batch, not main.py: it asks "Continue anyway? [y/n]" when it cannot confirm
			// GraphQL and dies with EOFError on a non-TTY. See docker/graphw00f/Dockerfile.
			Binary: "graphw00f-batch", Container: "ars0n-framework-v2-graphw00f-1",
			Groups:  []string{"Endpoints", "Scan", "Request"},
			Options: graphw00fOptions, OwnedFlags: graphw00fOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			RowSource:       graphqlRowSource("graphw00f"),
			DedupeKey:       func(v VectorInput) string { return v.EvidenceURL },
			ScanUnit:        "endpoint",
			Compose:         ComposeGraphw00f,
			Parse:           parseGraphw00fOutput,
			Timeout:         10 * time.Minute,
			Limitation:      "graphw00f finds out which GraphQL engine is used and links to what is known about it. It does not report vulnerabilities.",
		},
	)
	VectorCategories = append(VectorCategories, struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}{"graphql", "GraphQL"})
}

func graphqlCopOptionsWithChecks() map[string]VectorOptionMeta {
	out := make(map[string]VectorOptionMeta, len(graphqlCopOptions)+len(graphqlCopTests))
	for key, meta := range graphqlCopOptions {
		out[key] = meta
	}
	for _, test := range graphqlCopTests {
		out[test.Key] = VectorOptionMeta{Kind: "bool", Group: "Checks", Label: test.Label, Help: test.Help}
	}
	return out
}
