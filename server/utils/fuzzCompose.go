package utils

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Turning a marked raw request into the exact bytes and argv a tool will run.
//
// ONE function renders, and both the preview and the executor call it. That is the whole reason
// this file exists separately from the runner: every time this codebase has described "what will be
// sent" from a second copy of the logic, the description drifted from reality and became a
// confident account of a scan that never happened.
//
// The stored request carries neutral {{pN}} tokens rather than a tool's own marker syntax, because
// ffuf has TWO incompatible dialects and the operator should not have to rewrite the request to
// change mode:
//   - clusterbomb and pitchfork bind one wordlist per NAMED KEYWORD (-w file:KEYWORD)
//   - sniper uses §...§ PAIRS, takes exactly one wordlist, and sends the text BETWEEN the marks at
//     every position it is not currently fuzzing
//
// Verified against ffuf v2.2.1 (its banner says 2.1.0-dev; the version constant was never bumped).
// The image now builds v2.3.0: URL scan, -request, -mode and -od smoke tests gave the same results
// and evidence format (its JSON only gains preflight keys).

// fuzzTokenRe matches the neutral position token. Zero padded to two digits so no token is a prefix
// of another: ffuf substitutes with a plain strings.ReplaceAll, so a keyword that is a prefix of a
// longer one would corrupt it.
var fuzzTokenRe = regexp.MustCompile(`\{\{p(\d{1,2})\}\}`)

const (
	// maxFuzzPositions keeps the two-digit token guarantee true.
	maxFuzzPositions = 99
	// fuzzRequestCeiling is the point past which a run has to be acknowledged rather than started.
	// clusterbomb multiplies, so four positions against a 5000 word list is 6.25e14 requests and
	// ffuf will begin without complaint.
	fuzzRequestCeiling = 250000
)

type FuzzPosition struct {
	ID           string `json:"id"`
	Token        string `json:"token"`
	Ordinal      int    `json:"ordinal"`
	Role         string `json:"role"`
	RestingValue string `json:"resting_value"`
	Wordlist     string `json:"wordlist"`
	Encoder      string `json:"encoder"`
}

type FuzzStep struct {
	ID         string         `json:"id"`
	FlowID     string         `json:"flow_id"`
	Ordinal    int            `json:"ordinal"`
	Tool       string         `json:"tool"`
	Name       string         `json:"name"`
	Enabled    bool           `json:"enabled"`
	RawRequest string         `json:"raw_request"`
	Scheme     string         `json:"scheme"`
	Port       int            `json:"port,omitempty"`
	TargetHost string         `json:"target_host"`
	FFUFMode   string         `json:"ffuf_mode"`
	X8Place    string         `json:"x8_place"`
	Options    map[string]any `json:"options"`
	Positions  []FuzzPosition `json:"positions"`
}

// keywordFor is the ffuf keyword a token becomes in clusterbomb and pitchfork mode.
func keywordFor(n int) string { return fmt.Sprintf("FUZZP%02d", n) }

// keywordForToken derives the keyword from the token's OWN number rather than its position in the
// document. {{p02}} becoming FUZZP01 because it happens to appear first is technically consistent
// and reads like a bug every time an operator compares the request to the command.
func keywordForToken(token string) string {
	m := fuzzTokenRe.FindStringSubmatch(token)
	if len(m) < 2 {
		return "FUZZP00"
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 0 || n > maxFuzzPositions {
		return "FUZZP00"
	}
	return keywordFor(n)
}

// HostFromRawRequest reads the Host header out of a raw request.
//
// This is the single most safety-relevant function in the composer. BOTH tools take their
// connection target from this line, not from any URL the framework holds, and the raw text is
// exactly what the operator is handed to edit. So the Host line is a scope escape hatch by
// construction and has to be re-read from the FINAL rendered bytes before anything is sent.
func HostFromRawRequest(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break // end of headers
		}
		if i := strings.Index(line, ":"); i > 0 {
			if strings.EqualFold(strings.TrimSpace(line[:i]), "host") {
				host := strings.TrimSpace(line[i+1:])
				// Strip a port so the value compares against the scope boundary, which holds bare
				// hosts. InvestigationHostExpr does the same thing in SQL for the same reason.
				if h, _, ok := strings.Cut(host, ":"); ok {
					return strings.ToLower(h)
				}
				return strings.ToLower(host)
			}
		}
	}
	return ""
}

// fuzzRequestURL is the address a raw request goes to, port included, so a scope rule about a port or a
// path can be applied to it. A marked position is still its keyword here.
func fuzzRequestURL(raw, scheme string) string {
	host := ""
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "host") {
			host = strings.TrimSpace(value)
			break
		}
	}
	path := "/"
	line, _, _ := strings.Cut(raw, "\n")
	if fields := strings.Fields(line); len(fields) > 1 && strings.HasPrefix(fields[1], "/") {
		path = fields[1]
	}
	if scheme == "" {
		scheme = "https"
	}
	return scheme + "://" + strings.ToLower(host) + path
}

// FuzzRequestTargetErrors returns every reason the DESTINATION of a raw request cannot be
// established unambiguously.
//
// This is a scope-boundary check, not a tidiness check. HostFromRawRequest reads the Host header and
// the scope filter trusts it, but ffuf does not always use it, and both divergences were reproduced
// against ffuf 2.2.1 with two local hosts:
//
//   - An ABSOLUTE-FORM request line wins outright. "GET http://other:8099/q HTTP/1.1" with
//     "Host: allowed:8098" sent every request to `other` and none to `allowed`. The framework had
//     checked `allowed`, said yes, and the traffic went somewhere it had never authorised.
//   - A DUPLICATE Host header resolves to the LAST one, while HostFromRawRequest returns the first.
//     Same result: checked one host, contacted another.
//
// Both are refused rather than reinterpreted. Mirroring ffuf's precedence would make the boundary
// depend on matching another program's parser exactly, and this file's own header comment explains
// why the Host line is treated as an escape hatch by construction. A step that wants a different host
// says so in its Host header, where the check can see it.
func FuzzRequestTargetErrors(raw string) []string {
	var errs []string

	line, _, _ := strings.Cut(raw, "\n")
	fields := strings.Fields(strings.TrimRight(line, "\r"))
	switch {
	case len(fields) < 2:
		errs = append(errs, "The first line must be a request line, such as: GET /path HTTP/1.1")
	case strings.Contains(fields[1], "://"):
		errs = append(errs, fmt.Sprintf(
			"The request line contains an absolute URL (%s). Write only the path there and put the host "+
				"in the Host header.", fields[1]))
	case !strings.HasPrefix(fields[1], "/"):
		errs = append(errs, fmt.Sprintf(
			"The path %q does not begin with /. Add it.", fields[1]))
	}

	hosts := 0
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			break // end of headers
		}
		if i := strings.Index(l, ":"); i > 0 &&
			strings.EqualFold(strings.TrimSpace(l[:i]), "host") {
			hosts++
		}
	}
	if hosts > 1 {
		errs = append(errs, fmt.Sprintf(
			"There are %d Host headers. Keep exactly one.", hosts))
	}
	return errs
}

// unsupportedFuzzOptionErrors refuses the options that ffuf cannot honour in this mode.
//
// Refusing beats ignoring. An operator who sets extensions and is not told gets a quarter of the
// coverage they asked for and no hint that anything went wrong, which is worse than a step that will
// not start.
func unsupportedFuzzOptionErrors(opts map[string]any) []string {
	var errs []string
	if v, ok := opts["extensions"].(string); ok && strings.TrimSpace(v) != "" {
		errs = append(errs, "\"Extensions\" is not available here. Add the variants to the word list, for "+
			"example main.js and main.js.map.")
	}
	if v, ok := opts["recursion"].(bool); ok && v {
		errs = append(errs, "\"Recursion\" is not available here. Add another step for the folder you want to "+
			"search.")
	}
	if s, ok := opts["recursionStrategy"].(string); ok && strings.TrimSpace(s) != "" {
		errs = append(errs, "\"Recursion strategy\" is not available here. Add another step for the folder you "+
			"want to search.")
	}
	if v, ok := opts["dirsearchMode"].(bool); ok && v {
		errs = append(errs, "\"DirSearch mode\" is not available here. Add the variants to the word list.")
	}
	// -input-cmd REPLACES the wordlists. A step that set it would run with none of the wordlists
	// configured on its positions and a request count taken from -input-num, while the preview, the
	// estimate and the position list all still described the wordlists.
	for _, key := range []string{"inputCmd", "inputNum", "inputShell"} {
		if v, present := opts[key]; present && v != nil && v != "" && v != false {
			errs = append(errs, "\""+FuzzOptionMetas[key].Label+"\" is not available here. Use a word list for "+
				"each position.")
			break
		}
	}
	return errs
}

// classifyPositionRole says which part of the request a token sits in.
//
// ffuf itself only knows four containers, because substitution is one ReplaceAll per container
// (pkg/runner/simple.go): method, headers (name and value), URL, body. The finer roles below are
// for the operator's benefit; a cookie position IS a header position as far as the tool is
// concerned, and a path position IS a URL position.
func classifyPositionRole(raw, token string) string {
	idx := strings.Index(raw, token)
	if idx < 0 {
		return "missing"
	}

	headerEnd := strings.Index(raw, "\n\n")
	if crlf := strings.Index(raw, "\r\n\r\n"); crlf >= 0 && (headerEnd < 0 || crlf < headerEnd) {
		headerEnd = crlf
	}
	if headerEnd >= 0 && idx > headerEnd {
		return "body_value"
	}

	lineStart := strings.LastIndex(raw[:idx], "\n") + 1
	lineEnd := strings.Index(raw[idx:], "\n")
	if lineEnd < 0 {
		lineEnd = len(raw)
	} else {
		lineEnd += idx
	}
	line := raw[lineStart:lineEnd]

	// The request line is first, and holds the method and the URL.
	if lineStart == 0 {
		parts := strings.Fields(line)
		if len(parts) > 0 && strings.Contains(parts[0], token) {
			return "method"
		}
		if len(parts) > 1 && strings.Contains(parts[1], token) {
			if q := strings.Index(parts[1], "?"); q >= 0 && strings.Index(parts[1], token) > q {
				return "query_value"
			}
			return "path"
		}
		return "request_line"
	}

	colon := strings.Index(line, ":")
	if colon < 0 {
		return "raw"
	}
	name := strings.TrimSpace(line[:colon])
	if idx-lineStart < colon {
		return "header_name"
	}
	if strings.EqualFold(name, "cookie") {
		return "cookie_value"
	}
	return "header_value"
}

// RenderedFuzzStep is everything both the preview and the executor need, produced once.
type RenderedFuzzStep struct {
	Raw         string   `json:"raw"`
	Args        []string `json:"args"`
	Command     string   `json:"command"`
	Host        string   `json:"host"`
	Estimate    int64    `json:"estimated_requests"`
	Warnings    []string `json:"warnings"`
	Errors      []string `json:"errors"`
	Acknowledge bool     `json:"needs_acknowledgement"`
	// OutOfScope is set when scope is what keeps the step from running.
	OutOfScope bool `json:"out_of_scope"`

	// Lists are the wordlists of a step that tries names for the host, as Args names them: only the values
	// that are in scope. Whoever runs Args writes them first, with writeFuzzLists.
	Lists map[string][]string `json:"-"`
}

// RenderFuzzStep produces the exact request bytes and argv for one step, plus every reason it
// should not run.
//
// Errors are returned as a list rather than one error because an operator fixing a step wants to
// see everything wrong with it at once, not one problem per save.
func RenderFuzzStep(ctx context.Context, step FuzzStep, scope *ScanScope,
	reqFile, outFile string) RenderedFuzzStep {
	return RenderFuzzStepFor(ctx, step, scope, "", reqFile, outFile)
}

// RenderFuzzStepFor is RenderFuzzStep with the scope target, which the credential checks need.
//
// The target is threaded through rather than looked up from the step, because both callers already
// hold it and a second lookup is a second chance to disagree about which target a step belongs to.
func RenderFuzzStepFor(ctx context.Context, step FuzzStep, scope *ScanScope, scopeTargetID,
	reqFile, outFile string) RenderedFuzzStep {

	out := RenderedFuzzStep{Warnings: []string{}, Errors: []string{}}
	mode := strings.ToLower(strings.TrimSpace(step.FFUFMode))
	if mode == "" {
		mode = "clusterbomb"
	}

	// The flow's settings, with this step's own options laid over them. Applied HERE rather than when
	// the step is loaded, so the stored step keeps saying exactly what the operator typed: the preview
	// and the run both go through this function, so what is shown is what is sent either way, and a
	// default changed tomorrow changes every step that never overrode it instead of having been
	// frozen into each one at save time.
	if scopeTargetID != "" {
		step.Options = effectiveFuzzOptions(loadFuzzDefaults(ctx, scopeTargetID), step.Options)
	}

	// --- tokens present in the text, which is the authority, not the stored position rows -------
	found := map[string]bool{}
	for _, m := range fuzzTokenRe.FindAllString(step.RawRequest, -1) {
		found[m] = true
	}
	if len(found) == 0 {
		out.Errors = append(out.Errors, "No position is marked. Select a value and click Mark position, "+
			"or write {{p01}} in the request.")
	}
	declared := map[string]FuzzPosition{}
	for _, p := range step.Positions {
		declared[p.Token] = p
	}
	for tok := range found {
		if _, ok := declared[tok]; !ok {
			out.Errors = append(out.Errors, fmt.Sprintf(
				"%s is in the request but has no word list. Choose one or remove it from the request.", tok))
		}
	}
	for tok := range declared {
		if !found[tok] {
			out.Warnings = append(out.Warnings, fmt.Sprintf(
				"%s is no longer in the request, so its word list is not used.", tok))
		}
	}

	// --- render the text into the dialect this mode speaks --------------------------------------
	raw := step.RawRequest
	var wordlists []struct {
		keyword string
		path    string
		encoder string
		length  int64
	}

	active := make([]FuzzPosition, 0, len(step.Positions))
	for _, p := range step.Positions {
		if found[p.Token] {
			active = append(active, p)
		}
	}

	for _, p := range active {
		switch mode {
		case "sniper":
			// The text between the marks is what is sent while another position is being fuzzed,
			// so the resting value has to be the endpoint's real value, not a placeholder.
			raw = strings.ReplaceAll(raw, p.Token, "§"+p.RestingValue+"§")
		default:
			raw = strings.ReplaceAll(raw, p.Token, keywordForToken(p.Token))
		}
	}

	// Current credentials, when the step asks for them, BEFORE anything reads the bytes: the scope
	// check, the expiry check and the command all have to see what will actually be sent.
	if v, ok := step.Options["useSessionTokens"].(bool); ok && v {
		substituted, notes := applySessionTokens(raw, scopeTargetID)
		raw = substituted
		out.Warnings = append(out.Warnings, notes...)
	}

	target, err := LoadTargetHTTP(scopeTargetID)
	if err != nil {
		out.Errors = append(out.Errors, err.Error())
	}
	raw = target.addToRawRequest(raw)

	out.Raw = raw
	out.Host = HostFromRawRequest(raw)

	// --- scope, read from the FINAL bytes -------------------------------------------------------
	//
	// The destination has to be UNAMBIGUOUS before it is worth checking: an absolute-form request line
	// or a second Host header makes ffuf connect somewhere the check never looked.
	out.Errors = append(out.Errors, FuzzRequestTargetErrors(raw)...)
	out.Errors = append(out.Errors, unsupportedFuzzOptionErrors(step.Options)...)
	// A dead credential is the difference between a scan and 5000 identical auth errors recorded as
	// findings, so it blocks the step rather than merely colouring the result.
	credErrs, credWarnings := fuzzCredentialProblems(raw, time.Now())
	out.Errors = append(out.Errors, credErrs...)
	out.Warnings = append(out.Warnings, credWarnings...)
	deciding, hostMarked := decidingPositions(step, out.Host, scope)
	if out.Host == "" {
		out.Errors = append(out.Errors, "The request has no Host header. Add one.")
	} else if hostMarked || len(deciding) > 0 {
		// Which address this is depends on the wordlist, so each of its values is checked below.
	} else if scope != nil && !scope.AllowsURL(fuzzRequestURL(raw, step.Scheme)) {
		out.OutOfScope = true
		out.Errors = append(out.Errors, notSentTo(scope, out.Host, fuzzRequestURL(raw, step.Scheme)))
	}

	if v, ok := step.Options["followRedirects"].(bool); ok && v {
		step.Options = effectiveFuzzOptions(step.Options, map[string]any{"followRedirects": false})
		out.Warnings = append(out.Warnings, "Redirects are not followed, because ffuf cannot check them "+
			"against the scope. A result shows the address it redirects to.")
	}

	// --- wordlists ------------------------------------------------------------------------------
	for _, p := range active {
		if strings.TrimSpace(p.Wordlist) == "" {
			out.Errors = append(out.Errors, fmt.Sprintf(
				"%s has no word list. Choose one.", p.Token))
			continue
		}
		path, err := resolveWordlist(p.Wordlist, "")
		if err != nil {
			out.Errors = append(out.Errors, fmt.Sprintf("%s: %v", p.Token, err))
			continue
		}
		n, err := wordlistLength(ctx, path)
		if err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf(
				"%s: the words in %s could not be counted, so the number of requests is too low.", p.Token, path))
		}
		wordlists = append(wordlists, struct {
			keyword string
			path    string
			encoder string
			length  int64
		}{keywordForToken(p.Token), path, p.Encoder, n})
	}

	// --- mode specific rules --------------------------------------------------------------------
	switch mode {
	case "sniper":
		// ffuf refuses more than one wordlist in sniper mode outright.
		distinct := map[string]bool{}
		for _, w := range wordlists {
			distinct[w.path] = true
		}
		if len(distinct) > 1 {
			out.Errors = append(out.Errors, "Sniper needs the same word list for every position, and this step "+
				"uses "+strconv.Itoa(len(distinct))+". Choose one list for all, or use clusterbomb.")
		}
	case "pitchfork":
		// ffuf WRAPS a short list modulo rather than stopping, so unequal lengths silently produce
		// pairings that were never in the data. That is the opposite of what pitchfork is used for.
		lengths := map[int64]bool{}
		for _, w := range wordlists {
			if w.length > 0 {
				lengths[w.length] = true
			}
		}
		if len(lengths) > 1 {
			out.Errors = append(out.Errors, "Pitchfork needs word lists of the same length. Use lists with "+
				"the same number of words, or clusterbomb.")
		}
	}

	// Every position has its wordlist here, or there would be an error by now.
	if scope != nil && len(deciding) > 0 && len(out.Errors) == 0 {
		paths := make([]string, len(wordlists))
		for i, w := range wordlists {
			paths[i] = w.path
		}
		checked, err := checkFuzzLists(ctx, step, mode, active, deciding, paths, scope, reqFile)
		if err != nil {
			out.OutOfScope = checked.outOfScope
			out.Errors = append(out.Errors, err.Error())
		}
		for i := range checked.paths {
			if words, ok := checked.lists[checked.paths[i]]; ok {
				wordlists[i].path, wordlists[i].length = checked.paths[i], int64(len(words))
			}
		}
		if checked.refused > 0 {
			warning := fmt.Sprintf("%d of %d values in the wordlist lead to an address that is not in scope, so "+
				"they are left out.", checked.refused, checked.total)
			if hostMarked {
				warning += " " + scope.howToAllowNames()
			}
			out.Warnings = append(out.Warnings, warning)
		}
		out.Lists = checked.lists
	}

	out.Estimate = estimateFuzzRequests(mode, wordlists, len(active))
	if out.Estimate > fuzzRequestCeiling {
		out.Acknowledge = true
		out.Warnings = append(out.Warnings, fmt.Sprintf(
			"This step sends %s requests. Use shorter word lists or fewer positions to send less.", formatCount(out.Estimate)))
	}

	// --- argv ------------------------------------------------------------------------------------
	args := []string{"-request", reqFile, "-request-proto", step.Scheme}
	for _, w := range wordlists {
		args = append(args, "-w", w.path+":"+w.keyword)
	}
	if mode == "sniper" {
		// Sniper reads § pairs out of the request and takes a bare -w.
		args = []string{"-request", reqFile, "-request-proto", step.Scheme}
		for _, w := range wordlists {
			args = append(args, "-w", w.path)
			break
		}
	}
	args = append(args, "-mode", mode)
	for _, w := range wordlists {
		if enc := strings.TrimSpace(w.encoder); enc != "" && mode != "sniper" {
			args = append(args, "-enc", w.keyword+":"+enc)
		}
	}
	// The first position's keyword, so -ac has something real to calibrate against.
	acKeyword := ""
	if len(wordlists) > 0 {
		acKeyword = wordlists[0].keyword
	}
	args = append(args, fuzfOptionArgs(step.Options, acKeyword)...)
	args = append(args, "-o", outFile, "-of", "json")
	// -od makes ffuf write the real request and response bytes for each matched result. Verified in
	// this composer's own mode (-request with a FUZZPnn keyword): it works, it writes one file per
	// MATCH rather than per request, and the file holds the request ffuf actually sent, including the
	// headers it adds itself, then a separator line, then the full response. That is the difference
	// between a finding an operator can act on and four numbers.
	if fuzzCaptureEvidenceFor(step) {
		args = append(args, "-od", FuzzEvidenceDirFor(outFile))
	}

	// Header NAME fuzzing races above one thread: at -t 40 ffuf has been observed transmitting the
	// unsubstituted marker instead of a payload. Forcing a single thread is the only way that
	// position type produces trustworthy results.
	if hasHeaderNamePosition(active) {
		args = append(args, "-t", "1")
		out.Warnings = append(out.Warnings, "This step sends one request at a time, because "+
			"it changes the name of a header.")
	}

	// ignoreBody makes ffuf skip downloading the response content, so every measurement taken FROM the
	// content stops meaning anything: size and word counts collapse, the matchers and filters built on
	// them match nothing, the noise guard has no signature to group on, and the captured evidence has
	// no response to show. Warned rather than refused, because status-only fuzzing is a legitimate and
	// much cheaper thing to want; it just cannot be combined with the rest.
	if v, ok := step.Options["ignoreBody"].(bool); ok && v {
		var broken []string
		for _, k := range []string{"matchSize", "matchWords", "filterSize", "filterWords"} {
			if s, ok := step.Options[k].(string); ok && strings.TrimSpace(s) != "" {
				broken = append(broken, fuzzOptionName(k))
			}
		}
		sort.Strings(broken)
		msg := "\"Do not download the body\" is on, so response sizes and word counts are 0 and no " +
			"response is stored."
		if len(broken) > 0 {
			msg += " These settings have no effect with it: " + strings.Join(broken, ", ") + "."
		}
		out.Warnings = append(out.Warnings, msg)
	}

	out.Args = withFfufRate(args, target.MaxRPS)
	out.Command = "docker exec " + ffufContainer + " ffuf " + strings.Join(out.Args, " ")
	return out
}

func hasHeaderNamePosition(positions []FuzzPosition) bool {
	for _, p := range positions {
		if p.Role == "header_name" {
			return true
		}
	}
	return false
}

// estimateFuzzRequests is the count ffuf will actually make, per mode.
//
// Taken from ffuf's own input.Total(): clusterbomb multiplies, pitchfork takes the MAXIMUM (it
// recycles short lists rather than stopping), sniper runs positions x list length as separate jobs.
func estimateFuzzRequests(mode string, lists []struct {
	keyword string
	path    string
	encoder string
	length  int64
}, positions int) int64 {

	if len(lists) == 0 {
		return 0
	}
	switch mode {
	case "pitchfork":
		var max int64
		for _, w := range lists {
			if w.length > max {
				max = w.length
			}
		}
		return max
	case "sniper":
		return int64(positions) * lists[0].length
	default:
		total := int64(1)
		for _, w := range lists {
			if w.length <= 0 {
				continue
			}
			total *= w.length
			if total > 1e15 {
				return int64(1e15) // saturate rather than overflow
			}
		}
		return total
	}
}

func formatCount(n int64) string {
	switch {
	case n >= 1e12:
		return fmt.Sprintf("%.1f trillion", float64(n)/1e12)
	case n >= 1e9:
		return fmt.Sprintf("%.1f billion", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f million", float64(n)/1e6)
	default:
		return strconv.FormatInt(n, 10)
	}
}

// FuzzOptionKeys documents every option key a step honours, with a line on each.
//
// It is exported and returned by the step API because the alternative has already cost real scans:
// options is a free-form jsonb blob that fuzfOptionArgs reads a fixed set of keys out of, so
// {"match_status": "200"} or {"mc": "200"} saves cleanly, changes nothing, and reports success. A
// caller that can see the list can be told which of its keys did nothing.
var FuzzOptionKeys = map[string]string{
	"threads":                 "Requests sent at the same time. Lower it for a fragile target.",
	"rate":                    "The most requests per second, for all threads together. Empty uses the rate of the target, then the one from Settings.",
	"timeout":                 "How long to wait for each answer, in seconds.",
	"delay":                   "Pause between requests in seconds. A range such as 0.1-2.0 picks a random pause.",
	"matchStatus":             "Status codes that count as a result. If you leave it empty, ffuf uses 200-299, 301, 302, 307, 401, 403, 405 and 500. If you set another matcher, set this too, because ffuf then drops its default list. \"all\" accepts every status.",
	"matchSize":               "Response sizes in bytes that count as a result.",
	"matchWords":              "Numbers of words in the response that count as a result.",
	"matchLines":              "Numbers of lines in the response that count as a result.",
	"matchRegexp":             "Text or pattern that the response must contain.",
	"matcherMode":             "How several matchers work together. \"or\" needs one of them, \"and\" needs all of them.",
	"filterStatus":            "Leaves out responses with these status codes, such as the 403 of a login wall.",
	"filterSize":              "Leaves out responses of these sizes in bytes. Use it if missing pages return 200 with the same page every time.",
	"filterWords":             "Leaves out responses with these numbers of words.",
	"filterLines":             "Leaves out responses with these numbers of lines.",
	"filterRegexp":            "Leaves out responses that contain this text or pattern.",
	"filterMode":              "How several filters work together. \"or\" leaves out a response that fits one filter, \"and\" only one that fits all of them.",
	"autocalibration":         "ffuf looks at the page for missing files and leaves out similar responses. It can also hide real files, so a filter by status or size is safer.",
	"followRedirects":         "Not available here. A result shows the address it redirects to. Add a step for that address.",
	"extensions":              "Not available here. Add the variants to the word list, such as main.js and main.js.map.",
	"recursion":               "Not available here. Add another step for the folder you found.",
	"recursionDepth":          "Not available here. Add another step for the folder you found.",
	"maxTime":                 "Stops the step after this many seconds, even if words are left.",
	"ignoreComments":          "Skips lines of the word list that start with #.",
	"captureEvidence":         "Stores the request and the response of every result, so you can read them and send them again. On by default.",
	"useSessionTokens":        "Replaces the login headers in the request with the current ones from the Session Manager. Off by default. The preview shows the headers that are sent.",
	"noiseGuard":              "If most results look the same, they count as the normal answer of the page and are not stored as findings. On by default. Turn it off if you look for exactly that answer.",
	"maxTimeJob":              "Stops the current job after this many seconds. A step has one job, so this works like the time limit for the step.",
	"proxyURL":                "Sends every request through this HTTP or SOCKS5 proxy, for example to watch the step in Burp or Caido.",
	"replayProxy":             "Sends only the results through this proxy, once each. Good for large steps.",
	"clientCert":              "Certificate for sites that ask for one. Set the client key too. The file must be inside the ffuf container.",
	"clientKey":               "Key of the client certificate. The file must be inside the ffuf container.",
	"http2":                   "Uses HTTP/2. Some sites answer differently or only accept HTTP/2.",
	"sni":                     "Host name for the TLS connection, if it differs from the Host header.",
	"rawURI":                  "Sends words in the URL as they are, without encoding spaces and special characters. Some servers refuse such requests.",
	"ignoreBody":              "Faster, because only the headers are read. Size, word and line matchers and filters then stop working, and no response is stored.",
	"matchTime":               "Response times in milliseconds that count as a result, such as >100. Useful for blind injection that makes the server wait.",
	"filterTime":              "Leaves out responses by time in milliseconds, such as >100 or <100.",
	"autocalibrationPerHost":  "Calibrates for each host. It matters only for steps with more than one host.",
	"autocalibrationStrategy": "Name of a calibration strategy, or a list of them. Turns calibration on.",
	"autocalibrationString":   "Word that calibration sends to find the page for missing files. Turns calibration on.",
	"stopOnAll":               "Stops the step at the first error, also when requests are blocked. A firewall can end the step within seconds.",
	"stopOnErrors":            "Stops the step at the first unexpected error. On an unstable site this can end it early.",
	"stopOn403":               "Stops when more than 95% of the responses are 403, which usually means that the target blocks you.",
	"scrapers":                "Groups of rules that read extra details from the results.",
	"scraperFile":             "File with your own rules for extra details. It must be inside the ffuf container.",
	"recursionStrategy":       "Not available here. Add another step for the folder you found.",
	"dirsearchMode":           "Not available here. Add the variants to the word list.",
	"inputCmd":                "Not available here. Use a word list for each position.",
	"inputNum":                "Not available here. Use a word list for each position.",
	"inputShell":              "Not available here. Use a word list for each position.",
}

// FuzzOwnedFlags are ffuf's remaining flags: the ones the framework sets itself, and which are
// therefore not settings.
//
// They are listed rather than omitted because "the modal does not show it" and "the tool cannot do
// it" look identical from the outside, and an operator comparing this screen against ffuf's help
// deserves an answer for every line of it. Each says what does decide the value.
var FuzzOwnedFlags = map[string]string{
	"-u, -request, -request-proto": "The request of the step.",
	"-w":                           "The word list of each position.",
	"-mode":                        "The mode of the step: clusterbomb, pitchfork or sniper.",
	"-H, -X, -b, -d":               "Part of the request text.",
	"-enc":                         "Set for each position as its encoder.",
	"-ack":                         "Set by the framework when calibration is on.",
	"-o, -of, -od":                 "The report and the stored responses, which the framework reads.",
	"-s":                           "Always on, so the output stays short.",
	"-json, -c, -v, -V":            "Not needed, because the framework reads the report file.",
	"-config":                      "Not used, because a file could replace the settings you see here.",
	"-or":                          "Not used, so the report always exists.",
	"-search, -noninteractive":     "Not used, because the scan runs without a terminal.",
	"-debug-log":                   "Not needed, because the output of the step is stored.",
}

// FuzzOptionMeta is the same vocabulary again, typed and grouped, so a form can be BUILT from it
// rather than hand-written beside it.
//
// The Settings modal renders whatever this says, which is the point: a UI that hard-codes its own
// list of ffuf settings is a second copy of this file, and the two only have to disagree once for an
// operator to set something in the UI that no scan ever reads. Same reason the option documentation
// and the triage vocabulary are served rather than duplicated.
//
// Kinds are what the control has to be, not what ffuf receives: "int" is a spinner, "bool" a switch,
// "string" a text field, "enum" a select. "unsupported" renders disabled with the reason from
// FuzzOptionKeys, because a setting that is refused needs to be visible as refused rather than absent
// and quietly wished for.
type FuzzOptionMeta struct {
	Kind    string   `json:"kind"`
	Group   string   `json:"group"`
	Label   string   `json:"label"`
	Flag    string   `json:"flag,omitempty"`
	Choices []string `json:"choices,omitempty"`
	// Placeholder is what ffuf or the framework does when the option is not set.
	Placeholder string `json:"placeholder,omitempty"`
}

// FuzzOptionGroups is the order the groups are shown in, coarse to fine: how hard to hit the target,
// then what counts as a finding, then what to throw away, then how the framework itself behaves.
var FuzzOptionGroups = []string{"Pacing", "Connection", "Matchers", "Filters", "Calibration",
	"Behaviour", "Stop conditions", "Framework", "Refused"}

var FuzzOptionMetas = map[string]FuzzOptionMeta{
	"threads":    {Kind: "int", Group: "Pacing", Label: "Requests at the same time", Flag: "-t", Placeholder: "40"},
	"rate":       {Kind: "int", Group: "Pacing", Label: "Rate limit", Flag: "-rate", Placeholder: "From Settings"},
	"delay":      {Kind: "string", Group: "Pacing", Label: "Pause between requests", Flag: "-p", Placeholder: "0.1 or 0.1-2.0"},
	"timeout":    {Kind: "int", Group: "Pacing", Label: "Request timeout", Flag: "-timeout", Placeholder: "10 seconds"},
	"maxTime":    {Kind: "int", Group: "Pacing", Label: "Time limit for the step", Flag: "-maxtime", Placeholder: "no limit, in seconds"},
	"maxTimeJob": {Kind: "int", Group: "Pacing", Label: "Time limit for each job", Flag: "-maxtime-job", Placeholder: "no limit, in seconds"},

	"proxyURL":    {Kind: "string", Group: "Connection", Label: "Proxy", Flag: "-x", Placeholder: "http://127.0.0.1:8080"},
	"replayProxy": {Kind: "string", Group: "Connection", Label: "Proxy for results only", Flag: "-replay-proxy", Placeholder: "http://127.0.0.1:8080"},
	"clientCert":  {Kind: "string", Group: "Connection", Label: "Client certificate", Flag: "-cc", Placeholder: "path in the ffuf container"},
	"clientKey":   {Kind: "string", Group: "Connection", Label: "Client key", Flag: "-ck", Placeholder: "path in the ffuf container"},
	"http2":       {Kind: "bool", Group: "Connection", Label: "HTTP/2", Flag: "-http2"},
	"sni":         {Kind: "string", Group: "Connection", Label: "TLS host name", Flag: "-sni", Placeholder: "same as the Host header"},

	"matchStatus": {Kind: "string", Group: "Matchers", Label: "Status", Flag: "-mc", Placeholder: "200,301 or all"},
	"matchSize":   {Kind: "string", Group: "Matchers", Label: "Size", Flag: "-ms"},
	"matchWords":  {Kind: "string", Group: "Matchers", Label: "Words", Flag: "-mw"},
	"matchLines":  {Kind: "string", Group: "Matchers", Label: "Lines", Flag: "-ml"},
	"matchRegexp": {Kind: "string", Group: "Matchers", Label: "Text or pattern", Flag: "-mr"},
	"matchTime":   {Kind: "string", Group: "Matchers", Label: "Response time", Flag: "-mt", Placeholder: ">100 or <100"},
	"matcherMode": {Kind: "enum", Group: "Matchers", Label: "Combine matchers", Flag: "-mmode",
		Choices: []string{"or", "and"}, Placeholder: "or"},

	"filterStatus": {Kind: "string", Group: "Filters", Label: "Status", Flag: "-fc", Placeholder: "404"},
	"filterSize":   {Kind: "string", Group: "Filters", Label: "Size", Flag: "-fs"},
	"filterWords":  {Kind: "string", Group: "Filters", Label: "Words", Flag: "-fw"},
	"filterLines":  {Kind: "string", Group: "Filters", Label: "Lines", Flag: "-fl"},
	"filterRegexp": {Kind: "string", Group: "Filters", Label: "Text or pattern", Flag: "-fr"},
	"filterTime":   {Kind: "string", Group: "Filters", Label: "Response time", Flag: "-ft", Placeholder: ">100 or <100"},
	"filterMode": {Kind: "enum", Group: "Filters", Label: "Combine filters", Flag: "-fmode",
		Choices: []string{"or", "and"}, Placeholder: "or"},

	"ignoreComments": {Kind: "bool", Group: "Behaviour", Label: "Skip comments in the word list", Flag: "-ic"},
	"rawURI":         {Kind: "bool", Group: "Behaviour", Label: "Send the URL without encoding", Flag: "-raw"},
	"ignoreBody":     {Kind: "bool", Group: "Behaviour", Label: "Do not download the body", Flag: "-ignore-body"},
	"scrapers":       {Kind: "string", Group: "Behaviour", Label: "Rules for extra details", Flag: "-scrapers", Placeholder: "all"},
	"scraperFile":    {Kind: "string", Group: "Behaviour", Label: "File with your own rules", Flag: "-scraperfile", Placeholder: "path in the ffuf container"},

	"autocalibration":         {Kind: "bool", Group: "Calibration", Label: "Calibrate automatically", Flag: "-ac"},
	"autocalibrationPerHost":  {Kind: "bool", Group: "Calibration", Label: "Calibrate for each host", Flag: "-ach"},
	"autocalibrationStrategy": {Kind: "string", Group: "Calibration", Label: "Calibration strategy", Flag: "-acs"},
	"autocalibrationString":   {Kind: "string", Group: "Calibration", Label: "Calibration word", Flag: "-acc"},

	"stopOnAll":    {Kind: "bool", Group: "Stop conditions", Label: "Stop on any error", Flag: "-sa"},
	"stopOnErrors": {Kind: "bool", Group: "Stop conditions", Label: "Stop on unexpected errors", Flag: "-se"},
	"stopOn403":    {Kind: "bool", Group: "Stop conditions", Label: "Stop when most responses are 403", Flag: "-sf"},

	"captureEvidence":  {Kind: "bool", Group: "Framework", Label: "Store requests and responses", Placeholder: "on"},
	"useSessionTokens": {Kind: "bool", Group: "Framework", Label: "Use current session tokens", Placeholder: "off"},
	"noiseGuard":       {Kind: "bool", Group: "Framework", Label: "Leave out identical results", Placeholder: "on"},

	"followRedirects":   {Kind: "unsupported", Group: "Refused", Label: "Follow redirects", Flag: "-r"},
	"extensions":        {Kind: "unsupported", Group: "Refused", Label: "Extensions", Flag: "-e"},
	"recursion":         {Kind: "unsupported", Group: "Refused", Label: "Recursion", Flag: "-recursion"},
	"recursionDepth":    {Kind: "unsupported", Group: "Refused", Label: "Recursion depth", Flag: "-recursion-depth"},
	"recursionStrategy": {Kind: "unsupported", Group: "Refused", Label: "Recursion strategy", Flag: "-recursion-strategy"},
	"dirsearchMode":     {Kind: "unsupported", Group: "Refused", Label: "DirSearch mode", Flag: "-D"},
	"inputCmd":          {Kind: "unsupported", Group: "Refused", Label: "Input command", Flag: "-input-cmd"},
	"inputNum":          {Kind: "unsupported", Group: "Refused", Label: "Input count", Flag: "-input-num"},
	"inputShell":        {Kind: "unsupported", Group: "Refused", Label: "Input shell", Flag: "-input-shell"},
}

// fuzzOptionName is the name of an option on the screen. Matchers and filters share their labels, so the
// flag is added.
func fuzzOptionName(key string) string {
	m, ok := FuzzOptionMetas[key]
	if !ok {
		return key
	}
	return m.Label + " (" + m.Flag + ")"
}

// UnrecognisedFuzzOptions names the keys in a step's options that nothing reads, so a caller is told
// rather than left believing a setting took effect.
func UnrecognisedFuzzOptions(opts map[string]any) []string {
	var out []string
	for k := range opts {
		if _, ok := FuzzOptionKeys[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// fuzfOptionArgs turns the step's stored options into ffuf flags. Only options that map to a real
// flag are emitted; an unknown key is ignored rather than guessed at, and UnrecognisedFuzzOptions is
// what tells the caller that happened.
func fuzfOptionArgs(opts map[string]any, acKeyword string) []string {
	var args []string
	num := func(k string) (int, bool) {
		v, ok := opts[k]
		if !ok {
			return 0, false
		}
		switch t := v.(type) {
		case float64:
			return int(t), t > 0
		case int:
			return t, t > 0
		}
		return 0, false
	}
	str := func(k string) (string, bool) {
		if v, ok := opts[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
		return "", false
	}

	if n, ok := num("threads"); ok {
		args = append(args, "-t", strconv.Itoa(n))
	}
	if n, ok := num("rate"); ok {
		args = append(args, "-rate", strconv.Itoa(n))
	}
	if n, ok := num("timeout"); ok {
		args = append(args, "-timeout", strconv.Itoa(n))
	}
	if s, ok := str("delay"); ok {
		args = append(args, "-p", s)
	}
	// Matchers and filters decide what counts as a finding at all. Without at least one matcher
	// ffuf's default is status-based, which on a soft-404 target reports everything.
	for key, flag := range map[string]string{
		"matchStatus": "-mc", "matchSize": "-ms", "matchWords": "-mw",
		"matchLines": "-ml", "matchRegexp": "-mr",
		"filterStatus": "-fc", "filterSize": "-fs", "filterWords": "-fw",
		"filterLines": "-fl", "filterRegexp": "-fr",
	} {
		if s, ok := str(key); ok {
			args = append(args, flag, s)
		}
	}
	if s, ok := str("matcherMode"); ok {
		args = append(args, "-mmode", s)
	}
	if s, ok := str("filterMode"); ok {
		args = append(args, "-fmode", s)
	}
	if v, ok := opts["autocalibration"].(bool); ok && v {
		args = append(args, "-ac")
		// ffuf calibrates by substituting probe strings into its AutoCalibrationKeyword, which defaults
		// to "FUZZ". This composer names its keywords FUZZP01 upward, so without -ack there is nothing
		// for ffuf to substitute into: every calibration request is a byte-identical repeat of whatever
		// payload happened to be in flight, the responses trivially agree, and ffuf installs a filter
		// for THAT payload's own size. Measured on a controlled target with six real files, that
		// filtered .env out of the results entirely.
		if acKeyword != "" {
			args = append(args, "-ack", acKeyword)
		}
	}
	// -e and -recursion are deliberately NOT emitted. Both were added here on the assumption that a
	// missing flag was the only thing standing between an operator and a file hunt, and both were then
	// measured against ffuf 2.2.1 in this composer's own mode:
	//
	//   -e         applies extensions to the FUZZ keyword only. With -request and a named keyword,
	//              three words produced three requests instead of nine: the extensions were silently
	//              dropped, so a step would cover a quarter of what its operator believed.
	//   -recursion refuses outright: "When using -recursion the URL (-u) must end with FUZZ keyword",
	//              and there is no -u in request mode. It prints that and EXITS 0.
	//
	// RenderFuzzStep turns either option into a blocking error instead, because silently ignoring a
	// setting is how a scan comes to be trusted for coverage it never had.
	if n, ok := num("maxTime"); ok {
		args = append(args, "-maxtime", strconv.Itoa(n))
	}
	if n, ok := num("maxTimeJob"); ok {
		args = append(args, "-maxtime-job", strconv.Itoa(n))
	}
	if v, ok := opts["ignoreComments"].(bool); ok && v {
		args = append(args, "-ic")
	}

	// Connection, matching and stop behaviour. These are one-for-one with ffuf's own flags: there is
	// nothing clever to do with them, and leaving them out was the only reason an operator could not
	// point a step at a proxy or use a client certificate from here.
	for key, flag := range map[string]string{
		"proxyURL": "-x", "replayProxy": "-replay-proxy", "clientCert": "-cc", "clientKey": "-ck",
		"sni": "-sni", "matchTime": "-mt", "filterTime": "-ft",
		"scrapers": "-scrapers", "scraperFile": "-scraperfile",
	} {
		if s, ok := str(key); ok {
			args = append(args, flag, s)
		}
	}
	for key, flag := range map[string]string{
		"http2": "-http2", "rawURI": "-raw", "ignoreBody": "-ignore-body",
		"stopOnAll": "-sa", "stopOnErrors": "-se", "stopOn403": "-sf",
		"autocalibrationPerHost": "-ach",
	} {
		if v, ok := opts[key].(bool); ok && v {
			args = append(args, flag)
		}
	}
	// -acs and -acc may be given more than once, so a list is accepted as well as a single value.
	// Both imply -ac on ffuf's side, which is why they sit in the same group as it.
	for key, flag := range map[string]string{
		"autocalibrationStrategy": "-acs", "autocalibrationString": "-acc",
	} {
		switch v := opts[key].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				args = append(args, flag, strings.TrimSpace(v))
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					args = append(args, flag, strings.TrimSpace(s))
				}
			}
		}
	}
	// The JSON report is the output that matters and stdout is stored in a database column, so the
	// progress bar redrawing 5000 times is noise an operator has to scroll past.
	args = append(args, "-s")
	return args
}

// FuzzEvidenceDirFor is where a step's -od capture goes, derived from its own output file so it is
// unique per run per step and lands in the run directory that is removed afterwards.
func FuzzEvidenceDirFor(outFile string) string {
	return strings.TrimSuffix(outFile, ".json") + ".evidence"
}

// fuzzCaptureEvidence reports whether this step should record the bytes it sends and receives.
//
// On by default. Without it a finding is four numbers and no body, which is the single reason
// results were unreadable, and the cost is bounded in the way that matters: measured against ffuf
// 2.2.1, -od writes ONE FILE PER MATCHED RESULT, not per request. A 20 word list matching 6 wrote 6
// files totalling 28K, and the directory is deleted with the run.
//
// It cannot be switched off for a multi-position sniper step, because there it is not an attachment
// but the step's IDENTITY. ffuf reports every sniper slot under one keyword, so the slot is recovered
// from the captured bytes and folded into the finding key. Turning capture off would make the same
// request hash differently: the two slots would collapse back into one row, and turning it on again
// would insert permanent duplicates alongside the collapsed ones.
func fuzzCaptureEvidence(opts map[string]any) bool {
	if v, ok := opts["captureEvidence"].(bool); ok {
		return v
	}
	return true
}

// fuzzCaptureEvidenceFor answers the same question for a specific step.
func fuzzCaptureEvidenceFor(step FuzzStep) bool {
	if strings.EqualFold(step.FFUFMode, "sniper") && len(step.Positions) > 1 {
		return true
	}
	return fuzzCaptureEvidence(step.Options)
}

// wordlistLength counts entries inside the ffuf container, because that is the filesystem the file
// lives on. Counting it from the API container would be counting a different machine.
func wordlistLength(ctx context.Context, path string) (int64, error) {
	if !IsSafeContainerPath(path) {
		return 0, fmt.Errorf("unsafe wordlist path: %q", path)
	}
	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "docker", "exec", ffufContainer,
		"grep", "-vc", "^[[:space:]]*$", "--", path).Output()
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0, err
	}
	return n, nil
}
