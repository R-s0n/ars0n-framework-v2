package utils

import (
	"bufio"
	"encoding/json"
	"sort"
	"strings"
)

// Composing the three XSS scanners. The generic machinery is in vectorCompose.go; what lives here is
// the part that is specific to dalfox, domdig and xssFuzz.

// dalfoxLocationFor maps our insertion point onto dalfox's -p location token.
//
// Verified token by token against dalfox 3.2.1 on a reflector, by counting the REQUESTS each one
// produced rather than by trusting the exit code. An unrecognised token is not an error: dalfox logs
// "found reflected 1 params", then "XSS found 0 XSS", and exits 0.
//
//	-p q:query      6 requests, V finding      recognised, applies
//	-p q:json       7 requests, no finding     recognised, does not apply to a GET query
//	-p q:multipart  7 requests, no finding     recognised, does not apply to a GET query
//	-p q:path       3 requests, no finding     NOT RECOGNISED
//	-p q:bogus      3 requests, no finding     NOT RECOGNISED, byte-identical to :path
//
// PATH IS DELIBERATELY ABSENT, and dalfoxPathIsUnaimable below records the whole of what was tried.
func dalfoxLocationFor(insertionPoint, contentType string) (string, bool) {
	switch insertionPoint {
	case "query":
		return "query", true
	case "header":
		return "header", true
	case "cookie":
		return "cookie", true
	case "body":
		ct := strings.ToLower(contentType)
		switch {
		case strings.Contains(ct, "json"):
			return "json", true
		case strings.Contains(ct, "multipart"):
			return "multipart", true
		default:
			return "body", true
		}
	}
	return "", false
}

// dalfoxPathIsUnaimable is what every path vector is told, because a clean result for one does not
// mean what a clean result for a query vector means.
//
// EVERY WAY OF AIMING dalfox 3.2.1 at a path segment was tried against a target that reflects its
// last path segment into HTML and into a JavaScript string, unencoded. Request counts are from the
// target's own log, not from dalfox:
//
//	bare URL, discovery on                        660 requests, R Path path_segment_1   WORKS
//	-p path_segment_1:path  --skip-discovery      150 requests, clean
//	-p path_segment_1       --skip-discovery      156 requests, clean
//	-p bogus:bogus          --skip-discovery      150 requests, clean   <- identical to :path
//	--inject-marker M, M in the path segment        3 requests, clean
//	-i raw-http, --inject-marker M in the path      3 requests, clean
//
// So there is no way to aim it, and the two marker forms are worse than doing nothing: dalfox finds
// no marker to substitute, sends three requests and calls the target clean.
//
// What remains is dalfox's own path-reflection discovery, which really does work. It replaces each
// segment with a random 36-character token, requests that, and injects only where the token comes
// back in the response. That last clause is why this warning exists: a route that answers a token of
// the wrong shape with a 404, and any application that serves one page for every path, reflects
// nothing, so dalfox sends ZERO payloads into the path and still exits reporting clean.
const dalfoxPathIsUnaimable = "dalfox cannot be aimed at a path segment: -p name:path is accepted " +
	"and ignored, byte for byte like an invalid location token, and --inject-marker inside a path " +
	"segment reduces the whole scan to three requests reporting clean. The only mechanism that " +
	"reaches a path is dalfox's own path-reflection discovery, which replaces each segment with a " +
	"random token and injects only where that token comes back in the response. A clean result here " +
	"therefore means the segment did not echo a random token, NOT that payloads were sent into it " +
	"and repelled. Findings dalfox reports against a parameter it appended itself are discarded for " +
	"this vector: they are not path coverage."

// dalfoxMiningKeys are the settings that drive PARAMETER MINING, which is guessing query parameter
// names from a wordlist. Suppressed for a path vector, where mining is not merely wasteful.
//
// A path vector carries no -p, so nothing constrains dalfox to the input the vector names. Measured
// on a single-page-application shaped target, one path vector, requests counted at the target:
//
//	bare URL                166 requests, of which 2 touched a path segment and 164 were
//	                        148 distinct query parameter names dalfox invented
//	bare URL --skip-mining   19 requests
//
// and on a target that DOES reflect its path, --skip-mining kept the real R Path path_segment_1
// finding and removed a phantom V Query finding on "q", a parameter the vector never claimed and
// which parseDalfoxJSONL would have filed under insertion point "path".
var dalfoxMiningKeys = []string{
	"miningDictWord", "remoteWordlists", "skipMining", "skipMiningDict", "skipMiningDom",
}

// dalfoxMiningEnablers are the two of those five that ASK FOR MORE mining. They are the only ones
// worth a warning: --skip-mining strictly supersedes skipMining, skipMiningDict and skipMiningDom,
// so an operator who set one of those got what they wanted and more, and telling them their setting
// "was not applied" would be false. Dropping all five from the argv is still right, because a -W
// wordlist sitting next to --skip-mining is two flags arguing on one command line.
var dalfoxMiningEnablers = []string{"miningDictWord", "remoteWordlists"}

// ComposeDalfox builds the dalfox argv for one vector.
func ComposeDalfox(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("dalfox")
	var warnings []string

	args := []string{"scan", dalfoxTargetURL(v)}

	method := strings.ToUpper(strings.TrimSpace(v.Method))
	if method != "" && method != "GET" {
		args = append(args, "-X", method)
	}
	// vectorBodyFor, not v.Body. Guarding on a recorded body meant that a body vector whose
	// raw_request was never captured produced `-X POST -p name:body` with no -d, so dalfox posted an
	// empty body, tested nothing, and the vector was recorded clean. All 10 POST vectors on
	// ginandjuice.shop are in exactly that state.
	if body := vectorRequestBody(v); body != "" {
		args = append(args, "-d", body)
	}

	// The target header, lower-cased, so it can be removed from the user's -H list regardless of how
	// either was capitalised. Header names are case insensitive and Authorization would otherwise
	// survive a comparison against authorization.
	suppressedHeader := ""
	if v.InsertionPoint == "header" && len(v.Parameters) > 0 {
		suppressedHeader = strings.ToLower(v.Parameters[0])
	}

	creds := cmdiCredentialsFor(v, settings, suppressedHeader)
	warnings = append(warnings, cmdiCredentialWarnings("dalfox", creds)...)
	skipKeys := map[string]bool{"cookies": true}
	aimedAt := func(name, point string) bool {
		if v.InsertionPoint != point {
			return false
		}
		for _, target := range v.Parameters {
			if strings.EqualFold(strings.TrimSpace(name), target) {
				return true
			}
		}
		return false
	}
	for _, pair := range creds.Cookies {
		if name, _, _ := strings.Cut(pair, "="); !aimedAt(name, "cookie") {
			args = append(args, "--cookies", pair)
		}
	}
	for _, header := range creds.Headers {
		if name, _, _ := strings.Cut(header, ":"); !aimedAt(name, "header") {
			args = append(args, "-H", header)
		}
	}

	if location, ok := dalfoxLocationFor(v.InsertionPoint, v.ContentType); ok {
		for _, name := range v.Parameters {
			args = append(args, "-p", name+":"+location)
		}
		if v.InsertionPoint == "cookie" {
			for _, name := range v.Parameters {
				args = append(args, "--cookies", name+"="+v.valueFor(name))
			}
		}
	} else if v.InsertionPoint == "path" {
		// No -p at all. There is no path token, and an unrecognised one is silently ignored rather
		// than rejected, so naming one here would produce a clean scan of nothing.
		if blinded := VectorBlindedPoints("dalfox", settings); len(blinded["path"]) > 0 {
			warnings = append(warnings, "Path vectors need dalfox's own path segment discovery, which "+
				strings.Join(blinded["path"], " and ")+" turns off. This vector was not scanned.")
			return nil, warnings
		}
		warnings = append(warnings, dalfoxPathIsUnaimable)

		// The operator's mining settings are dropped rather than emitted, so --skip-mining below
		// cannot end up on the same command line as --skip-mining-dict or a -W wordlist.
		for _, key := range dalfoxMiningKeys {
			skipKeys[key] = true
		}
		var overridden []string
		for _, key := range dalfoxMiningEnablers {
			if vectorSettingEngaged(tool, key, settings[key]) {
				overridden = append(overridden, key)
			}
		}
		sort.Strings(overridden)
		if len(overridden) > 0 {
			warnings = append(warnings, "Your "+joinAnd(overridden)+" setting was not applied to this "+
				"path vector. Mining guesses QUERY parameter names, and a path vector carries no -p, so "+
				"every name it guesses becomes an input dalfox scans and reports under this vector's "+
				"insertion point. Mining is on for your query, body, header and cookie vectors.")
		}
	}

	args = append(args, composeVectorSettings(tool, settings, suppressedHeader, skipKeys, &warnings)...)

	// Framework owned, appended last so a stored setting cannot displace them.
	args = append(args,
		"--format", "jsonl",
		"--output", reportPath,
		"--include-all",
		"--no-color",
		"-S",
	)
	if v.InsertionPoint == "path" {
		args = append(args, "--skip-mining")
	}
	return args, warnings
}

// dalfoxTargetURL is the URL dalfox is given. TargetURL has already made templated segments concrete.
func dalfoxTargetURL(v VectorInput) string { return v.TargetURL() }

// parseDalfoxForVector reads dalfox's report and then holds it to the vector it was aimed at.
//
// Findings are parsed by parseDalfoxJSONL exactly as before. What this adds is one rule for PATH
// vectors: keep only what dalfox itself labelled location "Path".
//
// A path vector is the one case where dalfox is handed no -p, so nothing stops it scanning inputs
// the vector does not claim. Two kinds appear:
//
//   - parameters mined from a wordlist. ComposeDalfox now suppresses those with --skip-mining.
//   - __dalfox_key_inject__, the synthetic query parameter dalfox APPENDS ITSELF during discovery to
//     find out whether the endpoint echoes an arbitrary query string. This one cannot be turned off,
//     because discovery is also the only thing that reaches the path.
//
// parseDalfoxJSONL stamps every finding with the VECTOR's insertion point, which is right for the
// cookie-reported-as-Header case it was written for and wrong here: it filed a finding on a query
// parameter that does not exist in the application under "path". Reproduced on a target returning
// Express's default error page, which echoes the full original URL:
//
//	FINDING V Query __dalfox_key_inject__     <- reported as path coverage
//	FINDING V Path  path_segment_1
//	FINDING V Path  path_segment_2
//	FINDING V Query any                       <- a mined name, gone with --skip-mining
//
// All five of dalfox's false positives on the Juice Shop run were the first shape. A finding on a
// parameter dalfox invented says the application echoes arbitrary query strings; it says nothing
// about the path segment this vector names, and the query vectors for the same URLs cover the query
// surface properly. The operator is told this is happening by dalfoxPathIsUnaimable, on every path
// vector, rather than being left to notice the count.
func parseDalfoxForVector(stdout, report string, row vectorRow) []VectorFinding {
	findings := parseDalfoxJSONL(stdout, report, row)
	if row.InsertionPoint != "path" || len(findings) == 0 {
		return findings
	}

	locations := dalfoxFindingLocations(report)
	if len(locations) != len(findings) {
		// The report shape moved under us. Filtering on a mapping that cannot be trusted would DELETE
		// real findings, which is the worse direction to fail in, so nothing is dropped.
		return findings
	}

	kept := make([]VectorFinding, 0, len(findings))
	for i, finding := range findings {
		if strings.EqualFold(strings.TrimSpace(locations[i]), "path") {
			kept = append(kept, finding)
		}
	}
	return kept
}

// dalfoxFindingLocations reads the location field of each finding, in report order.
//
// Deliberately a second pass over the same bytes rather than a change to VectorFinding: location is
// dalfox's own word for where it injected, it agrees with nothing any other tool reports, and the
// only question asked of it is whether a path vector's finding was actually in the path.
//
// The line filter is IDENTICAL to parseDalfoxJSONL's on purpose. The two lists are zipped by index,
// so a line one of them keeps and the other drops would silently shift every location by one.
func dalfoxFindingLocations(report string) []string {
	var out []string
	scanner := bufio.NewScanner(strings.NewReader(report))
	scanner.Buffer(make([]byte, 0, 1024*1024), 8*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var row struct {
			Type     string          `json:"type"`
			Location string          `json:"location"`
			Meta     json.RawMessage `json:"meta"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || len(row.Meta) > 0 || row.Type == "" {
			continue
		}
		out = append(out, row.Location)
	}
	return out
}

// ComposeDomdig builds the domdig argv for one vector. domdig takes one URL and fuzzes its query
// string and hash, so there is nothing per-insertion-point to decide: the eligibility check has
// already ruled out everything it cannot reach.
func ComposeDomdig(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("domdig")
	var warnings []string

	// -m DECIDES WHETHER THE URL IS FUZZED AT ALL, and it is a csv rather than a boolean, so the
	// Blinding map cannot express it: that map asks "is this setting engaged", and `modes` is engaged
	// whatever its value. Left unchecked, `modes: domscan` produces a run that crawls the DOM
	// injecting into form fields and NEVER TOUCHES the query string or the hash, which is the whole
	// of what a query or fragment vector is. It finishes, finds nothing, exits 0 and is filed clean.
	//
	// Same shape as the dalfox userAgent defect that cost an earlier run 53 vectors and 48,859
	// requests for zero findings: a setting that silently removes the mechanism the vector depends on.
	// Refusing to compose is how the dalfox path branch above handles its own version of this, and it
	// is the only answer that does not end in a false clean.
	//
	// Default is all modes, so an unset `modes` fuzzes and this never fires.
	if modes, ok := settings["modes"]; ok {
		if csv := strings.TrimSpace(stringifySetting(modes)); csv != "" && !csvContains(csv, "fuzz") {
			warnings = append(warnings, "domdig's scan modes are set to \""+csv+"\", which leaves out "+
				"`fuzz`. Only fuzz mode injects into the query string and the URL hash, so a "+
				v.InsertionPoint+" vector has nothing done to it. This vector was NOT scanned. Add "+
				"`fuzz` to the modes setting, or clear it to use domdig's default of all modes.")
			return nil, warnings
		}
	}

	args := []string{"/app/domdig.js"}
	creds := cmdiCredentialsFor(v, settings, "")
	warnings = append(warnings, cmdiCredentialWarnings("domdig", creds)...)
	skipKeys := map[string]bool{}
	// domdig's own cookie setting may also be JSON or a file inside the container. Neither can be
	// merged with anything here, so either one is passed on exactly as the operator wrote it.
	own := stringifySetting(settings["cookies"])
	if len(creds.Cookies) > 0 && (own == "" || (strings.Contains(own, "=") && !strings.ContainsAny(own[:1], "[{/"))) {
		args = append(args, "-c", strings.Join(creds.Cookies, "; "))
		skipKeys["cookies"] = true
	}
	if len(creds.Headers) > 0 {
		args = append(args, "-E", domdigHeaders(settings["extraHeaders"], creds.Headers))
		skipKeys["extraHeaders"] = true
	}
	args = append(args, composeVectorSettings(tool, settings, "", skipKeys, &warnings)...)
	// -J prints findings as JSON on stdout and -q silences the progress chatter that would otherwise
	// be interleaved with it. domdig has no --output, so the report is the captured stdout.
	args = append(args, "-J", "-q", v.TargetURL())
	_ = reportPath
	return args, warnings
}

// domdigHeaders writes the operator's headers and the credentials as one JSON object. -E also takes
// name=value and may be repeated, but domdig cannot read a mix of the two forms.
func domdigHeaders(own any, credentials []string) string {
	merged := map[string]string{}
	for _, item := range settingValues(own) {
		if json.Unmarshal([]byte(item), &merged) == nil {
			continue
		}
		if name, value, ok := strings.Cut(item, "="); ok {
			merged[strings.TrimSpace(name)] = value
		}
	}
	for _, header := range credentials {
		name, value, _ := strings.Cut(header, ":")
		merged[name] = strings.TrimSpace(value)
	}
	return string(mustJSON(merged))
}

// ComposeXSSFuzz builds the xssFuzz argv for one vector.
//
// --param is passed explicitly rather than letting xssFuzz discover parameters, because its
// discovery regex is (?<=\?|\&)[^=&]+ over the raw URL and would also pick up parameters this vector
// does not claim. TargetURL has already guaranteed every named parameter is physically present with
// a value, which is what xssFuzz's substitution needs in order to match at all.
// csvContains reports whether a comma separated setting names this mode, ignoring spacing and case.
func csvContains(csv, want string) bool {
	for _, part := range strings.Split(csv, ",") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}

func ComposeXSSFuzz(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("xssfuzz")
	var warnings []string

	args := []string{"/app/xssFuzz.py", "-u", v.TargetURL()}
	if len(v.Parameters) > 0 {
		args = append(args, "--param", strings.Join(v.Parameters, ","))
	}

	// xssFuzz takes one -H holding every header, separated by commas, and has no cookie option.
	creds := cmdiCredentialsFor(v, settings, "")
	warnings = append(warnings, cmdiCredentialWarnings("xssFuzz", creds)...)
	held := creds.Headers
	if len(creds.Cookies) > 0 {
		held = append(held, "Cookie: "+strings.Join(creds.Cookies, "; "))
	}
	var headers []string
	if own := stringifySetting(settings["headers"]); own != "" {
		headers = append(headers, own)
	}
	for _, header := range held {
		if strings.Contains(header, ",") {
			name, _, _ := strings.Cut(header, ":")
			warnings = append(warnings, "The "+name+" credential contains a comma, which xssFuzz reads as "+
				"the start of the next header, so it was left out and this run may be logged out. Use "+
				"dalfox for a result behind the login.")
			continue
		}
		headers = append(headers, header)
	}
	if len(headers) > 0 {
		args = append(args, "-H", strings.Join(headers, ","))
	}
	args = append(args, composeVectorSettings(tool, settings, "",
		map[string]bool{"headers": true}, &warnings)...)
	args = append(args, "-o", reportPath)
	return args, warnings
}
