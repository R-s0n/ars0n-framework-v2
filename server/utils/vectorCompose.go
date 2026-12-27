package utils

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Turning one attack vector plus the stored settings into one command line, for any tool.
//
// Separate from the runner so the rules can be tested without a container, because the rules are not
// guessable and every one of them fails OPEN. A tool given the wrong flag does not error: it exits
// 0, reports nothing, and the operator reads a clean result for a vector that was never tested. Each
// rule was established by running the tool against a purpose-built target that wires all five
// insertion points to the same sink, changing one flag at a time.

func truthySetting(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t == "true" || t == "1" || t == "yes"
	case float64:
		return t != 0
	case int:
		return t != 0
	}
	return false
}

// VectorInput is everything the composer needs about one attack vector. A struct rather than the
// database row so this file has no database dependency and can be tested directly.
type VectorInput struct {
	Method         string
	Scheme         string
	Domain         string
	Port           int
	Path           string
	InsertionPoint string
	Parameters     []string
	EvidenceURL    string
	// Fragment is the client-side route or anchor, without its leading hash, for a fragment vector.
	// Empty for every other insertion point.
	Fragment    string
	ContentType string
	Body        string
	// ResponseContentType is what the ENDPOINT was last seen answering with, as distinct from
	// ContentType above, which is what the REQUEST carries. Empty means unknown.
	//
	// Only the browser-driven tools need it, and they need it badly: domdig refuses anything that is
	// not text/html, so a JSON endpoint costs a full scan budget and yields nothing.
	ResponseContentType string
	// ObservedValues are the values recorded for the vector's parameters, where any were seen.
	ObservedValues map[string]string
	// QueryCredentials are the stored credentials that travel in the address of this vector's host.
	QueryCredentials map[string]string
	// Run is the sub-scan label, for tools that need more than one invocation per target. Empty for
	// the tools that need only one.
	Run string
	// RawRequestOverride is the recorded request bytes, for the tools that read a saved request from
	// a file rather than taking a URL.
	RawRequestOverride string
	// Section is the settings that belong to the whole section rather than to one tool, which for the
	// open redirect and SSRF section is the webhook pair.
	Section map[string]any
	// TokenPlace is what stood in front of the token jwt_tool is given. See vectorRow.
	TokenPlace string
	// Token marks this vector in this scan. It is what turns "the webhook was called" into "the
	// webhook was called BY THIS VECTOR", so a callback names the parameter that produced it.
	Token string
	// ScopeTargetID is needed by the tools whose output is shared across a target rather than being
	// per vector, which is how REcollapse hands its payload list to the scanner.
	ScopeTargetID string
	// VectorID is the row this input came from, so a tool that reports once per vector can attribute
	// what it produced.
	VectorID string
	// SSRFFetchConfirmed is set by the runner for SSRFmap when the finding that made this vector
	// eligible proved a SERVER-SIDE FETCH (a local file read, a cloud metadata document, an internal
	// service banner, or an out-of-band callback) rather than only an open redirect. It escalates
	// ComposeSSRFmap from the portscan default to the cloud metadata readers. Default false keeps the
	// safe default, so a bare open redirect, an unknown signal and an unreadable row all stay on
	// portscan. Only SSRFmap reads it; it is meaningless for every other tool.
	SSRFFetchConfirmed bool
}

// TargetURL rebuilds the URL to scan.
//
// The evidence URL is preferred when it carries a query string, because it is the request as it was
// actually observed and its parameter values are real. When it does not, the URL is rebuilt and a
// canary supplied for each parameter, which matters for more than tidiness: xssFuzz substitutes with
// re.sub("name=([^&]+)") against the URL TEXT, so a parameter that is not physically present in the
// string matches nothing and the tool reports clean.
//
// Every tool gets its URL from here, so a templated path (/users/{id}) is filled in here, once, with
// the segments the crawl observed. See concretePath.
func (v VectorInput) TargetURL() string {
	return v.withQueryCredentials(v.targetURLOn(v.baseURL()))
}

// targetURLOn adds the vector's query and fragment to a scheme, host and path.
func (v VectorInput) targetURLOn(base string) string {
	// A fragment vector is composed first and separately, because the fragment has to come LAST and
	// the branches below append a query string to whatever they were handed. Falling through would
	// have produced .../settings#/billing?tab=x, which moves tab=x inside the fragment where no
	// server ever sees it, and the tool would report on a request nobody made.
	if v.InsertionPoint == "fragment" {
		rawQuery := ""
		if parsed, err := url.Parse(v.EvidenceURL); err == nil {
			rawQuery = parsed.RawQuery
		}
		return fragmentTargetURL(base, rawQuery, v.Fragment, v.Parameters, v.valueFor)
	}
	if v.InsertionPoint == "query" && strings.Contains(v.EvidenceURL, "?") {
		if merged, ok := v.mergeMissingParams(base); ok {
			return merged
		}
	}

	// A vector whose payload goes somewhere OTHER than the query string still keeps the query string
	// it was observed with. Endpoints routinely need it: ?action=view&id=5 selects what the handler
	// does, and dropping it sends a request the application answers differently, or not at all.
	//
	// Measured: a cookie vector on /index.php?point=cookie lost its query, the target read the wrong
	// input, and LFImap reported nothing on a cookie it finds in a second when the URL is intact.
	if v.InsertionPoint != "query" {
		if parsed, err := url.Parse(v.EvidenceURL); err == nil && parsed.RawQuery != "" {
			return base + "?" + parsed.RawQuery
		}
		return base
	}
	if len(v.Parameters) == 0 {
		return base
	}
	q := url.Values{}
	for _, name := range v.Parameters {
		q.Set(name, v.valueFor(name))
	}
	return base + "?" + q.Encode()
}

// mergeMissingParams keeps the observed query string and adds any of the vector's parameters that
// are absent from it. A vector often names parameters discovered by Arjun or x8 that the recorded
// request never carried; dropping them would scan a subset of what the row claims to cover.
//
// Only the query comes from the evidence URL. Scheme, host and path are the vector's own, so an edit
// to any of them reaches the tool instead of being undone by the request it was first seen in.
func (v VectorInput) mergeMissingParams(base string) (string, bool) {
	parsed, err := url.Parse(v.EvidenceURL)
	if err != nil {
		return "", false
	}
	q := parsed.Query()
	for _, name := range v.Parameters {
		if q.Get(name) == "" {
			q.Set(name, v.valueFor(name))
		}
	}
	if v.Domain == "" {
		parsed.RawQuery = q.Encode()
		return parsed.String(), true
	}
	return base + "?" + q.Encode(), true
}

// vectorBodyFor returns the body to send for a body vector.
//
// When the vector recorded a real body, that body is used. When it did not, one is BUILT from the
// parameter names the vector claims, because the alternative is handing the tool an empty body and
// having it test nothing while reporting clean.
//
// Shared rather than per tool because the same omission has now been made twice. sqlmap and ghauri
// synthesise a body here; ComposeDalfox guarded on `v.Body != ""` and so emitted no -d at all, and
// on this target every one of the 10 POST vectors has a NULL raw_request. The live command line was
//
//	dalfox scan https://ginandjuice.shop/catalog/cart -X POST -p productId:body      (no -d)
//
// which posts nothing, tests nothing, and is recorded as clean.
//
// Content type is honoured: a JSON vector gets a JSON object, because a urlencoded body sent to an
// endpoint that parses JSON is rejected before it reaches the parameter under test.
func vectorBodyFor(v VectorInput) string {
	if strings.TrimSpace(v.Body) != "" {
		return v.Body
	}
	if strings.Contains(strings.ToLower(v.ContentType), "json") {
		fields := make(map[string]string, len(v.Parameters))
		for _, name := range v.Parameters {
			fields[name] = v.valueFor(name)
		}
		if encoded, err := json.Marshal(fields); err == nil {
			return string(encoded)
		}
	}
	values := url.Values{}
	for _, name := range v.Parameters {
		values.Set(name, v.valueFor(name))
	}
	return values.Encode()
}

// vectorRequestBody is the body that belongs on every request of a scan, or "".
//
// A body vector always has one. Any other vector keeps the body it was recorded with, because a POST
// that reads its action from the body answers a request without one from somewhere else.
func vectorRequestBody(v VectorInput) string {
	if v.InsertionPoint == "body" {
		return vectorBodyFor(v)
	}
	switch strings.ToUpper(strings.TrimSpace(v.Method)) {
	case "", "GET", "HEAD":
		return ""
	}
	return strings.TrimSpace(v.Body)
}

// vectorMethodEligible is for tools that cannot be told which method to use: they send GET, and those
// with takesBody send POST as soon as they are given a body. Anything else would test a request the
// application was never seen to accept.
func vectorMethodEligible(tool string, takesBody bool) func(VectorInput) (bool, string) {
	return func(v VectorInput) (bool, string) {
		method := strings.ToUpper(strings.TrimSpace(v.Method))
		switch {
		case method == "" || method == "GET" || method == "HEAD":
			return true, ""
		case !takesBody:
			return false, tool + " only sends GET requests, and this vector is a " + method + " request."
		case method != "POST":
			return false, tool + " only sends GET and POST requests, and this vector is a " + method + " request."
		case vectorRequestBody(v) == "":
			return false, tool + " only sends POST when there is a body, and none was recorded for this " +
				"request. Paste the raw request, body included, to add one."
		}
		return true, ""
	}
}

// firstParam is GONE, deliberately. It returned Parameters[0], and the parameter list is stored
// SORTED, so on a load-balanced target it reliably picked AWSALB: the marker landed on the load
// balancer's stickiness cookie, the application's own parameters were never tested, and corrupting
// that cookie broke session affinity for the rest of the run. It was fixed for sqlmap and ghauri and
// left in place for command injection, LFI and the redirect/SSRF section, which is how the same
// defect survived in five more files. Use markableParam.

// markableParam chooses WHICH of a vector's parameters gets the injection marker.
//
// Cookie and header vectors get exactly one marked parameter, so this choice IS what the scan tests.
// Taking Parameters[0] took the alphabetically first name, and the parameter list is stored sorted,
// so on a load balanced target that is AWSALB. One line, wrong three ways: the marker landed on the
// ELB stickiness cookie, the application's own TrackingId was never tested, and corrupting the
// stickiness value scattered every request across backends so the session did not hold either.
//
// Ties keep the vector's own order, so the choice stays deterministic across runs and a re-scan of
// the same vector is comparable to the last one.
func markableParam(v VectorInput) string {
	best, bestTier := "", -1
	for _, name := range v.Parameters {
		if tier := paramMarkTier(name); bestTier == -1 || tier < bestTier {
			best, bestTier = name, tier
		}
	}
	return best
}

// paramMarkTier ranks a name by how much sense it makes to inject into. Lower is better.
//
// The tiers exist because "can I inject here" and "does injecting here cost me the rest of the run"
// are different questions, and only the second one is knowable from the name alone.
func paramMarkTier(name string) int {
	name = strings.ToLower(strings.TrimSpace(name))
	switch {
	// Set by the edge, read by the edge. No application code ever sees these, so a finding is
	// impossible while the damage to the run is certain.
	case hasAnyPrefix(name, edgeParamPrefixes):
		return 2
	// Genuinely application read and worth testing, but marking one breaks every request after it:
	// a marked session cookie logs the scan out, a marked CSRF token turns every response into a
	// rejection, a marked Authorization header turns every response into a 401. Each of those
	// produces a uniform response the tools read as "not injectable". Chosen only when the vector
	// offers nothing else, where testing it badly still beats not testing at all.
	case credentialParamNames[name]:
		return 1
	default:
		return 0
	}
}

// Load balancer, CDN and WAF cookie names, matched as prefixes because the families number their
// members (AWSALB, AWSALBCORS, AWSALBTG) and the suffix carries no meaning worth matching on.
var edgeParamPrefixes = []string{
	"awsalb",       // AWS application load balancer stickiness
	"awselb",       // AWS classic load balancer
	"bigipserver",  // F5
	"__cf",         // Cloudflare __cfduid, __cf_bm
	"cf_clearance", // Cloudflare
	"incap_ses_",   // Imperva
	"visid_incap_", // Imperva
	"citrix_ns_id", // Citrix NetScaler
	"ak_bmsc",      // Akamai
	"bm_s",         // Akamai bot manager bm_sv, bm_sz
	"_abck",        // Akamai
	"ts01",         // F5 ASM
}

var credentialParamNames = map[string]bool{
	"session": true, "sessionid": true, "session_id": true, "_session_id": true,
	"sess": true, "sid": true, "phpsessid": true, "jsessionid": true,
	"asp.net_sessionid": true, "aspsessionid": true, "connect.sid": true,
	"csrf": true, "_csrf": true, "csrftoken": true, "csrf_token": true, "xsrf-token": true,
	"authorization": true, "auth_token": true,
}

func hasAnyPrefix(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func (v VectorInput) valueFor(name string) string {
	if got := strings.TrimSpace(v.ObservedValues[name]); got != "" {
		return got
	}
	// Case insensitively too, because header names are case insensitive on the wire. A value
	// recorded against "Referer" and looked up as "referer" would otherwise fall through to the
	// canary, and replacing a real header value with rs0n changes the request being tested.
	for stored, value := range v.ObservedValues {
		if strings.EqualFold(stored, name) {
			if value = strings.TrimSpace(value); value != "" {
				return value
			}
		}
	}
	return VectorCanary
}

// baseURL is the scheme, host and path to send a request to. The path is concrete.
func (v VectorInput) baseURL() string {
	path, _ := v.concretePath()
	return v.origin() + path
}

// templatedBaseURL is the same with the path as stored, {id} and all. It names an endpoint, so it is
// a key to group vectors by and never something to send.
func (v VectorInput) templatedBaseURL() string { return v.origin() + v.storedPath() }

// observedBaseURL is baseURL for a caller that must not send a made-up segment: it stays templated
// when the evidence holds no real value for one.
func (v VectorInput) observedBaseURL() string {
	if path, observed := v.concretePath(); observed {
		return v.origin() + path
	}
	return v.templatedBaseURL()
}

func (v VectorInput) origin() string {
	scheme := v.Scheme
	if scheme == "" {
		scheme = "https"
	}
	host := v.Domain
	if v.Port != 0 && !((scheme == "https" && v.Port == 443) || (scheme == "http" && v.Port == 80)) {
		host = fmt.Sprintf("%s:%d", host, v.Port)
	}
	return scheme + "://" + host
}

func (v VectorInput) storedPath() string {
	if !strings.HasPrefix(v.Path, "/") {
		return "/" + v.Path
	}
	return v.Path
}

// pathPlaceholder is what consolidation writes in place of an identifier: {id}, {uuid}, {token}.
var pathPlaceholder = regexp.MustCompile(`\{[A-Za-z0-9_]+\}`)

// concretePath is the vector's path with a real value in every templated segment. observed is false
// when at least one had to be filled with the canary because the evidence URL holds no value for it.
//
// Sent as stored, /users/{id} is a route the application does not have. Every tool then tests the
// not-found page and reports it clean.
func (v VectorInput) concretePath() (path string, observed bool) {
	stored := v.storedPath()
	segments := strings.Split(stored, "/")
	evidence := evidencePathSegments(v.EvidenceURL)
	comparable := evidence
	if len(comparable) == len(segments)+1 && comparable[len(comparable)-1] == "" {
		comparable = comparable[:len(segments)] // consolidation drops a trailing slash
	}
	if len(comparable) != len(segments) {
		// Different routes. Lining /a/{id}/b up with /a/x/y/b would build a URL nobody ever served.
		comparable = nil
	}

	observed = true
	sameRoute := comparable != nil
	for i, segment := range segments {
		if !pathPlaceholder.MatchString(segment) {
			sameRoute = sameRoute && samePathSegment(segment, comparable[i])
			continue
		}
		if comparable != nil && comparable[i] != "" && !pathPlaceholder.MatchString(comparable[i]) {
			segments[i] = comparable[i]
			continue
		}
		segments[i] = pathPlaceholder.ReplaceAllString(segment, VectorCanary)
		observed, sameRoute = false, false
	}
	if sameRoute {
		return strings.Join(evidence, "/"), true
	}
	return strings.Join(segments, "/"), observed
}

// evidencePathSegments splits an observed URL's path as text. net/url would decode it, and the bytes
// that were observed are the bytes to send.
func evidencePathSegments(evidenceURL string) []string {
	text, _, _ := strings.Cut(evidenceURL, "#")
	text, _, _ = strings.Cut(text, "?")
	_, rest, hasScheme := strings.Cut(text, "://")
	if !hasScheme {
		return nil
	}
	_, path, hasPath := strings.Cut(rest, "/")
	if !hasPath {
		return nil
	}
	return strings.Split("/"+path, "/")
}

func samePathSegment(a, b string) bool {
	if a == b {
		return true
	}
	left, errA := url.PathUnescape(a)
	right, errB := url.PathUnescape(b)
	return errA == nil && errB == nil && left == right
}

// markPathSegment writes a tool's marker into the path segment this vector is about: the templated
// one, or the last one when nothing in the path was templated.
//
// The segment is chosen from the stored path because the URL no longer shows which one was
// templated. Marking the last one always would test the word "settings" in /users/{id}/settings.
//
// Edited as text. url.URL.String() percent-encodes an asterisk to %2A, the tool then finds no marker,
// tests whatever query parameters exist and reports the path clean.
//
// replace puts the marker in place of the value (commix, SSTImap and LFImap substitute it) instead
// of after it (sqlmap and ghauri need the value they are appending to).
func (v VectorInput) markPathSegment(marker string, replace bool) string {
	rawURL := v.TargetURL()
	pathPart, queryPart, hasQuery := strings.Cut(rawURL, "?")
	scheme, rest, hasScheme := strings.Cut(pathPart, "://")
	if !hasScheme {
		return rawURL
	}
	host, path, hasPath := strings.Cut(rest, "/")
	if !hasPath {
		return rawURL
	}

	segments := strings.Split("/"+path, "/")
	target := -1
	for i, stored := range strings.Split(v.storedPath(), "/") {
		if i < len(segments) && pathPlaceholder.MatchString(stored) {
			target = i
			break
		}
	}
	for i := len(segments) - 1; target == -1 && i > 0; i-- {
		if segments[i] != "" {
			target = i
		}
	}
	if target == -1 {
		target = len(segments) - 1 // the bare root, where the marker becomes the only segment
	}
	if replace {
		segments[target] = marker
	} else {
		segments[target] += marker
	}

	out := scheme + "://" + host + strings.Join(segments, "/")
	if hasQuery {
		out += "?" + queryPart
	}
	return out
}

// ComposeDalfox builds the dalfox argv for one vector.
//
// The two rules that are not guessable, both measured by isolating a single flag:
//
//   - A HEADER target must NOT also be passed with -H. `-p X:header` finds the bug; adding
//     `-H 'X: value'` for the same name suppresses it completely. Auth headers with other names are
//     unaffected, so the target header is dropped from the user's list rather than the list being
//     discarded.
//   - A COOKIE target MUST also be passed with --cookies. `-p sid:cookie` on its own finds nothing;
//     with `--cookies sid=value` it finds the bug. A cookie of a different name does not help.
//
// They are exact opposites, which is why doing the same thing for both loses one of them.
// composeVectorSettings turns the stored settings into flags, using the tool's own vocabulary.
//
// Driven entirely by VectorOptionMeta, so a flag added to a vocabulary is emitted here without
// this function changing. Keys are emitted in sorted order so a command line is reproducible and
// a test can assert on it.
func composeVectorSettings(tool VectorTool, settings map[string]any, suppressedHeader string,
	skipKeys map[string]bool, warnings *[]string) []string {
	keys := make([]string, 0, len(settings))
	for k := range settings {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var args []string
	for _, key := range keys {
		if skipKeys[key] {
			// The composer emitted this itself, with the target marked. Emitting it again here
			// would put two --cookie flags on the command line and the second would win.
			continue
		}
		meta, known := tool.Options[key]
		if !known {
			// Reported rather than dropped. A misspelled key that vanishes silently is how an operator
			// comes to believe a setting is in force.
			*warnings = append(*warnings, "Ignored unknown "+tool.Name+" setting "+key+".")
			continue
		}
		value := settings[key]
		if value == nil {
			continue
		}

		// An option with NO FLAG is not a command line argument at all. It is either a target list
		// the composer consumes itself (endpoints), or a switch that folds into a flag built
		// elsewhere (Forbidden's nineteen test families all become one -t, nomore403's techniques
		// all become one -k).
		//
		// Emitting them anyway appended an EMPTY STRING for each bool, and an empty string followed
		// by the value for each list. Forbidden was handed four bare "" arguments and its own
		// endpoint list as a stray positional, so it rejected the command line, printed usage and
		// exited 0 in a third of a second. Exit 0 with no report file is indistinguishable from a
		// clean scan, so the section reported "no bypass" on a target with a confirmed one.
		if strings.TrimSpace(meta.Flag) == "" {
			continue
		}

		switch meta.Kind {
		case "bool":
			if truthySetting(value) {
				args = append(args, meta.Flag)
			}
		case "int", "float":
			text := stringifySetting(value)
			if text != "" {
				args = append(args, meta.Flag, text)
			}
		default:
			for _, item := range settingValues(value) {
				if item == "" {
					continue
				}
				// The header the scan is aiming at, dropped from the user's auth headers. Passing it
				// alongside -p <name>:header suppresses the finding entirely.
				if suppressedHeader != "" && meta.Flag == "-H" && headerNameOf(item) == suppressedHeader {
					*warnings = append(*warnings, "Dropped your "+item[:min(len(item), 40)]+
						" header for this vector: dalfox reports nothing for a header that is both "+
						"supplied with -H and targeted with -p.")
					continue
				}
				args = append(args, meta.Flag, item)
			}
		}
	}
	return args
}

// headerNameOf reads the name out of a "Name: value" header setting.
func headerNameOf(header string) string {
	name, _, _ := strings.Cut(header, ":")
	return strings.ToLower(strings.TrimSpace(name))
}

// settingValues normalises one setting into the list of values to emit. A repeatable option stored
// as a JSON array becomes one flag occurrence per element; joining them with commas would produce a
// single header whose value contains a comma.
func settingValues(value any) []string {
	switch t := value.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			out = append(out, stringifySetting(item))
		}
		return out
	case []string:
		return t
	}
	return []string{stringifySetting(value)}
}

func stringifySetting(value any) string {
	switch t := value.(type) {
	case string:
		return strings.TrimSpace(t)
	case bool:
		return strconv.FormatBool(t)
	case float64:
		// JSON has one number type, so an int arrives as a float. 50 must not become "50.000000",
		// which ffuf and dalfox both reject as a parse error.
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case nil:
		return ""
	case []any:
		return joinSettingList(t)
	case []string:
		parts := make([]any, len(t))
		for i, s := range t {
			parts[i] = s
		}
		return joinSettingList(parts)
	}
	return fmt.Sprintf("%v", value)
}

// joinSettingList flattens a REPEATABLE setting into one string.
//
// Without this, a list fell through to fmt.Sprintf("%v"), which renders Go's slice syntax. A single
// cookie typed into SSTImap's Cookies field became the literal `-C "[token=AAA]"` on the wire, and
// the framework still reported "Authenticated from your Cookies setting". The scan then ran
// unauthenticated against an application whose interesting surface is behind a login, and reported
// clean. That is this project's defect of choice, and it appeared INSIDE the fix meant to close it.
//
// "; " is the separator because every caller that flattens a list here is building a single-valued
// header-ish flag, and cookie is the only one in practice: `a=1; b=2` is what a Cookie header holds.
// A tool that wants one flag PER value must not come through here at all; composeVectorSettings
// already emits those separately, which is what Repeatable means.
//
// Empty entries are dropped rather than producing "; ; ", because a trailing separator is how a
// parser ends up with a nameless cookie.
func joinSettingList(values []any) string {
	parts := make([]string, 0, len(values))
	for _, v := range values {
		if s := strings.TrimSpace(stringifySetting(v)); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "; ")
}

// rawRequestBody pulls the content type and the body out of a stored raw request.
//
// The content type is what decides between -p name:body, -p name:json and -p name:multipart. Getting
// it wrong is not a syntax error: a JSON body injected as form-encoded produces a request the server
// rejects or ignores, and the scan reports clean.
//
// Both line endings are handled because the two sources of raw requests in this framework disagree.
// The manual crawl extension records real wire bytes with CRLF; a request typed into the Add
// Manually modal has whatever the textarea produced, which is LF.
func rawRequestBody(raw string) (contentType, body string) {
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	head, body, _ := strings.Cut(text, "\n\n")
	for _, line := range strings.Split(head, "\n")[1:] {
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "content-type") {
			contentType = strings.TrimSpace(value)
			break
		}
	}
	return contentType, strings.TrimSpace(body)
}

// observedQueryValues reads the parameter values a recorded URL actually carried.
//
// A real value is preferred over the canary because it keeps the request shaped the way the
// application expects. Swapping a numeric id for the word rs0n can turn a 200 into a 400, and a 400
// reflects nothing, so the scan of that parameter finds nothing for a reason that has no bearing on
// whether the parameter is injectable.
func observedQueryValues(rawURL string) map[string]string {
	out := map[string]string{}
	if rawURL == "" {
		return out
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return out
	}
	for name, values := range parsed.Query() {
		if len(values) > 0 && strings.TrimSpace(values[0]) != "" {
			out[name] = values[0]
		}
	}
	return out
}

// observedRequestValues reads the value of a cookie or header out of the recorded raw request.
//
// It matters because the marker is appended to a VALUE. A cookie vector whose value is unknown gets
// the canary, so the request goes out as Cookie: session=rs0n*, and an application that checks its
// session answers 401 to every payload. A 401 injects nothing, the scan reports clean, and nothing
// anywhere says the reason was that we threw the session away.
func observedRequestValues(raw, insertionPoint string) map[string]string {
	out := map[string]string{}
	if raw == "" || (insertionPoint != "cookie" && insertionPoint != "header") {
		return out
	}
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	head, _, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) < 2 {
		return out
	}
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if insertionPoint == "header" {
			out[name] = value
			continue
		}
		if !strings.EqualFold(name, "cookie") {
			continue
		}
		for _, pair := range strings.Split(value, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if ok {
				out[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	return out
}

// vectorConcreteTemplatedURL replaces every TEMPLATED path segment with a concrete value.
//
// A consolidated endpoint stores an identifier segment as a template, so a URL arrives here as
// /rest/products/{id}/reviews. Sent literally that is a route the application does not have: it
// answers 404 or a catch-all page, and whatever was measuring the endpoint ends up measuring the
// error page instead. sqliTargetURL has done this for sqlmap and ghauri since the marker rules were
// established, dalfoxTargetURL was given it later, and the reflection probe needs the same thing for
// the same reason, so it lives here once rather than in three files.
//
// EVERY templated segment is replaced, not only the last one. sqlmap needs one concrete segment to
// hang its * marker on; dalfox probes every segment in turn and the reflection probe replaces the
// last one, so any brace left anywhere breaks the route for all of them.
//
// THE CONCRETE VALUE COMES FROM THE EVIDENCE URL WHERE THERE IS ONE, and only falls back to the
// canary when there is not.
//
// Substituting the canary unconditionally was the original behaviour and it aimed half the corpus
// at resources that do not exist. MEASURED on a live engagement: 112 of 218 vectors carry a
// templated segment, so /api/v1/paper_accounts/{uuid}/trade_account/margin was scanned as
// /api/v1/paper_accounts/rs0n/trade_account/margin. There is no account called rs0n. Every tool
// pointed at one of those was measuring a 401, a 403 or a not-found page, and reporting it as a
// clean scan of the endpoint.
//
// The real identifier was already in hand the whole time: 97 of those 112 vectors carry a concrete
// id in their OWN evidence_url, which is the request the crawl actually observed. Taking the
// segment from there sends the tool to the resource the vector was derived from.
//
// Falling back to the canary rather than refusing, because a vector with no evidence URL still has
// to be scanned somehow, and rs0n in the path is at least visible in the results as the reason a
// row looks odd.
//
// Edited as text rather than through net/url, for the same reason sqliTargetURL is: round-tripping
// through url.URL re-encodes the path and changes the bytes on the wire.
func vectorConcreteTemplatedURL(base string) string {
	return vectorConcreteTemplatedURLFrom(base, "")
}

// vectorConcreteTemplatedURLFrom is the same substitution with a source of real segment values.
//
// evidenceURL is the request the crawl observed for this vector. Its path is walked in step with
// the templated one, so a brace at position 3 takes the evidence's position 3. Segment counts must
// match, or the two paths describe different routes and borrowing between them would build a URL
// that was never observed anywhere.
func vectorConcreteTemplatedURLFrom(base, evidenceURL string) string {
	if !strings.Contains(base, "{") {
		return base
	}
	pathPart, queryPart, hasQuery := strings.Cut(base, "?")
	scheme, rest, hasScheme := strings.Cut(pathPart, "://")
	if !hasScheme {
		return base
	}
	host, path, hasPath := strings.Cut(rest, "/")
	if !hasPath {
		return base
	}

	segments := strings.Split(path, "/")
	observed := templatedPathSegments(evidenceURL, len(segments))
	replaced := false
	for i, segment := range segments {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			// The observed value first. It is only used when it is not itself a template and not
			// empty: an evidence URL that also carries a brace is another templated row, not a
			// sighting, and borrowing from it would just move the problem.
			if i < len(observed) && observed[i] != "" && !strings.HasPrefix(observed[i], "{") {
				segments[i] = observed[i]
			} else {
				segments[i] = VectorCanary
			}
			replaced = true
		}
	}
	if !replaced {
		return base
	}

	out := scheme + "://" + host + "/" + strings.Join(segments, "/")
	if hasQuery {
		out += "?" + queryPart
	}
	return out
}

// templatedPathSegments returns the evidence URL's path segments when it describes the same route
// shape as the templated path, and nil otherwise.
//
// The arity check is the whole safety of this. /a/{id}/b and /a/x/y/b are different routes, and
// lining them up by index would take "y" for {id} and produce a URL nothing ever served. Refusing
// to borrow across a different segment count means the worst case is the canary fallback, which is
// what the behaviour was before.
func templatedPathSegments(evidenceURL string, want int) []string {
	if evidenceURL == "" || want <= 0 {
		return nil
	}
	pathPart, _, _ := strings.Cut(evidenceURL, "?")
	_, rest, hasScheme := strings.Cut(pathPart, "://")
	if !hasScheme {
		return nil
	}
	_, path, hasPath := strings.Cut(rest, "/")
	if !hasPath {
		return nil
	}
	segments := strings.Split(path, "/")
	if len(segments) != want {
		return nil
	}
	return segments
}
