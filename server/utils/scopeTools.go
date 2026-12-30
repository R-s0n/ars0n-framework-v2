package utils

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// What each kind of tool needs from the scan scope besides a filtered list of addresses: a redirect rule
// for an http client, an exclude list for a tool that finds its own addresses, and a line for the run.

// Client is a copy of an http client that sends no request to an address out of scope, for code that picks
// its own addresses.
func (s *ScanScope) Client(client *http.Client) *http.Client {
	if s == nil {
		return client
	}
	inside := *client
	inside.Transport = scopeTransport{scope: s, next: WrapTransportWithEgressGuard(client.Transport)}
	return &inside
}

type scopeTransport struct {
	scope *ScanScope
	next  http.RoundTripper
}

func (t scopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.scope.AllowsURL(req.URL.String()) {
		return nil, errors.New("out of scope")
	}
	return t.next.RoundTrip(req)
}

// FollowInScope is the CheckRedirect of an http client. The client stops at the answer that points out of
// scope, or after limit redirects, and returns that answer.
func (s *ScanScope) FollowInScope(limit int) func(*http.Request, []*http.Request) error {
	return func(next *http.Request, via []*http.Request) error {
		if len(via) >= limit || !s.AllowsURL(next.URL.String()) {
			return http.ErrUseLastResponse
		}
		return nil
	}
}

// NoteLeftOut puts on a finished run how many addresses scope kept from it. Defer it: the runners write
// their own message with the final status.
func NoteLeftOut(kindKey, runID string, leftOut int) {
	noteOnRun(kindKey, runID, LeftOutOfScope(leftOut))
}

func noteOnRun(kindKey, runID, note string) {
	addNote(kindKey, runID, note, "%[1]s = "+withNote("%[1]s"))
}

// noteOnResult is noteOnRun for a run whose result is a sentence. A text in the error column makes a run
// that went well read as failed, so the note goes there only when the run has no result.
func noteOnResult(kindKey, runID, note string) {
	addNote(kindKey, runID, note, "result = CASE WHEN COALESCE(result, '') = '' THEN result ELSE "+withNote("result")+" END, "+
		"%[1]s = CASE WHEN COALESCE(result, '') = '' THEN "+withNote("%[1]s")+" ELSE %[1]s END")
}

// withNote is SQL for the text of a column with the sentence $1 after it.
func withNote(column string) string {
	return `TRIM(REGEXP_REPLACE(COALESCE(` + column + `, ''), '([^.!?\s])\s*$', '\1.') || ' ' || $1)`
}

// addNote runs an update of one run, in which %[1]s stands for the column its errors go to.
func addNote(kindKey, runID, note, set string) {
	kind, ok := ScanKindByKey(kindKey)
	if note == "" || !ok || kind.Table == "" || dbPool == nil {
		return
	}
	if _, err := dbPool.Exec(context.Background(), fmt.Sprintf(
		`UPDATE `+kind.Table+` SET `+set+` WHERE `+kind.idCol()+`::text = $2`, kind.errorCol()), note, runID); err != nil {
		log.Printf("[SCOPE] %s %s: could not record what was left out: %v", kindKey, runID, err)
	}
}

// hostsLeftOut counts, for each host that is not in scope, what a run left out because of that. A host that
// somebody shut out or keeps for signing in is not counted: nobody has to decide about it again.
type hostsLeftOut map[string]int

func (h hostsLeftOut) add(scope *ScanScope, address string) {
	if host := hostOf(address); !scope.AllowsURL(address) && scope.undecided(host) {
		h[host]++
	}
}

// undecided reports whether host is out of scope only because nobody opened or allowed it, or because no
// allow rule names it.
func (s *ScanScope) undecided(host string) bool {
	if s.RefusesAll() || host == "" {
		return false
	}
	state := s.HostState(host)
	return state == hostStateWaiting || state == hostStateOutsideRules
}

func (s *ScanScope) sameDomain(host string) bool {
	return s.describeHost(CrawlHost{Host: host}).SameDomain
}

// ranked lists the hosts, those of the target's own domain first and then the ones with the most.
func (h hostsLeftOut) ranked(scope *ScanScope) []string {
	hosts := slices.Sorted(maps.Keys(h))
	own := map[string]bool{}
	for _, host := range hosts {
		own[host] = scope.sameDomain(host)
	}
	slices.SortStableFunc(hosts, func(a, b string) int {
		if own[a] != own[b] {
			if own[a] {
				return -1
			}
			return 1
		}
		return h[b] - h[a]
	})
	return hosts
}

// sentence is what a run says about them. what names one of the things and done says what did not happen to
// it: "3 scripts were not read because their host is not in scope: static.example.com. ..."
func (h hostsLeftOut) sentence(scope *ScanScope, what, done string) string {
	hosts, total := h.ranked(scope), 0
	if len(hosts) == 0 {
		return ""
	}
	for _, count := range h {
		total += count
	}
	verb, reason := "were", "their hosts are"
	switch {
	case total == 1:
		verb, reason = "was", "its host is"
	case len(hosts) == 1:
		reason = "their host is"
	}
	if strings.HasSuffix(what, "host") {
		reason = strings.NewReplacer("its host is", "it is", "their hosts are", "they are").Replace(reason)
	}
	if total != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s %s %s because %s not in scope: %s. %s", total, what, verb, done, reason,
		h.names(scope), scope.HowToAllow(hosts[0]))
}

// names lists the first three hosts, each with its count when that says something.
func (h hostsLeftOut) names(scope *ScanScope) string {
	hosts := h.ranked(scope)
	var names []string
	for _, host := range hosts[:min(3, len(hosts))] {
		if len(hosts) > 1 && h[host] > 1 {
			host = fmt.Sprintf("%s (%d)", host, h[host])
		}
		names = append(names, host)
	}
	if more := len(hosts) - len(names); more > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(names, ", "), more)
	}
	return strings.Join(names, ", ")
}

// redirectNote is what a run says when a page sends it to an address that scope refuses.
func (s *ScanScope) redirectNote(from, refused string) string {
	if refused == "" {
		return ""
	}
	to := hostOf(refused)
	if to == hostOf(from) {
		to = untilQuery(refused)
	}
	return hostOf(from) + " redirects to " + to + ", which is " + s.notInScope(refused)
}

// notInScope ends a sentence about an address that scope refuses: why, and what the user can do.
func (s *ScanScope) notInScope(address string) string {
	return "not in scope, because " + strings.TrimSuffix(s.WhyNot(address), ".") + ". " + s.HowToAllow(address)
}

// LiveWebServersInScope is LatestLiveWebServers for a tool that sends requests to them.
func LiveWebServersInScope(ctx context.Context, scopeTargetID string) (kept []string, leftOut int, err error) {
	live, err := LatestLiveWebServers(ctx, scopeTargetID)
	if err != nil {
		return nil, 0, err
	}
	scope := LoadScanScope(scopeTargetID)
	if kept, leftOut = scope.Keep(live); len(kept) == 0 {
		return nil, leftOut, nothingInScope{scope}
	}
	return kept, leftOut, nil
}

// nothingInScope is the error of a run that scope leaves without an address.
type nothingInScope struct{ scope *ScanScope }

var errNothingInScope = errors.New("nothing is in scope")

func (e nothingInScope) Error() string        { return e.scope.NothingInScope() }
func (e nothingInScope) Is(target error) bool { return target == errNothingInScope }

// deniedNames lists the hosts that deny rules shut out whole.
func (s *ScanScope) deniedNames() (names []string) {
	if s == nil {
		return nil
	}
	for _, r := range s.rules {
		if r.Enabled && r.Effect == EffectDeny && r.Port == 0 && r.Path == "" && r.Within == "" &&
			(r.Kind == KindHost || r.Kind == KindSubtree) && !slices.Contains(names, r.Value) {
			names = append(names, r.Value)
		}
	}
	return names
}

// shutsOutDomain reports whether deny rules leave neither domain nor a name below it.
func (s *ScanScope) shutsOutDomain(domain string) bool {
	return !slices.ContainsFunc(ownAddresses("Wildcard", domain), func(address string) bool {
		return s.Decide(address).Reason != "rule_deny"
	})
}

// amassScopeArgs is Amass's own list of names it must not look into.
func amassScopeArgs(scope *ScanScope) []string {
	var args []string
	for _, name := range scope.deniedNames() {
		if net.ParseIP(name) == nil {
			args = append(args, "-bl", name)
		}
	}
	return args
}

// maxNamesToResolve bounds the lookups before an address range is scanned.
const maxNamesToResolve = 1000

var lookupHostAddrs = net.DefaultResolver.LookupHost

// addressesOfDeniedNames resolves the hosts that a deny rule names, and the known hosts of the target that
// one covers. A scan of an address range would otherwise reach them by number.
func addressesOfDeniedNames(ctx context.Context, scopeTargetID string, scope *ScanScope) map[string]bool {
	shutOut := map[string]bool{}
	names := scope.deniedNames()
	if !slices.ContainsFunc(scope.rules, func(r ScopeRule) bool { return r.Enabled && r.Effect == EffectDeny }) {
		return shutOut
	}
	rows, err := dbPool.Query(ctx, `
		SELECT lower(domain) FROM consolidated_company_domains WHERE scope_target_id = $1 AND domain IS NOT NULL
		UNION
		SELECT lower(fqdn) FROM consolidated_attack_surface_assets WHERE scope_target_id = $1 AND fqdn IS NOT NULL`,
		scopeTargetID)
	if err != nil {
		log.Printf("[SCOPE] target %s: could not read its known hosts: %v", scopeTargetID, err)
	} else {
		for rows.Next() {
			var name string
			if rows.Scan(&name) == nil && scope.Decide(name).Reason == "rule_deny" && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		rows.Close()
	}
	if len(names) > maxNamesToResolve {
		log.Printf("[SCOPE] target %s: %d hosts are denied, only the first %d are looked up", scopeTargetID, len(names), maxNamesToResolve)
		names = names[:maxNamesToResolve]
	}

	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var mu sync.Mutex
	var lookups sync.WaitGroup
	slots := make(chan struct{}, 20)
	for _, name := range names {
		lookups.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; lookups.Done() }()
			addresses, err := lookupHostAddrs(ctx, name)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, address := range addresses {
				shutOut[address] = true
			}
		}()
	}
	lookups.Wait()
	return shutOut
}

// hasPathRules reports whether a rule about a path can decide about an address on host. An empty host
// stands for any.
func (s *ScanScope) hasPathRules(host string) bool {
	return len(s.pathRulesOn(host)) > 0
}

func (s *ScanScope) pathRulesOn(host string) (rules []ScopeRule) {
	if s == nil {
		return nil
	}
	subject, known := NormalizeAuthority(host, "")
	for _, r := range s.rules {
		if !r.Enabled || r.Path == "" || r.Effect == EffectAuth {
			continue
		}
		anywhere := r
		anywhere.Path, anywhere.Port = "", 0
		if host == "" || !known || anywhere.Matches(subject) {
			rules = append(rules, r)
		}
	}
	return rules
}

// deciding is the address of several that a check has to ask about: the first one out of scope, or any.
func (s *ScanScope) deciding(addresses []string) string {
	for _, address := range addresses {
		if !s.AllowsAddress(address) {
			return address
		}
	}
	return addresses[0]
}

// ffufWordlistInScope is the wordlist for a run of fuzzURL: the same file, or a copy without the words that
// lead out of scope. endings are the extensions that ffuf tries with every word.
func ffufWordlistInScope(ctx context.Context, scope *ScanScope, fuzzURL, keyword, endings, wordlist, copyPath string) (path string, leftOut int, err error) {
	site := strings.SplitAfterN(fuzzURL, "/", 4)
	inHost := len(site) > 2 && strings.Contains(site[2], keyword)
	if !inHost && (!strings.Contains(untilQuery(fuzzURL), keyword) || !scope.hasPathRules(extractDomain(fuzzURL))) {
		if !scope.AllowsURL(strings.ReplaceAll(fuzzURL, keyword, "")) {
			return "", 0, nothingInScope{scope}
		}
		return wordlist, 0, nil
	}
	words, err := readFuzzWordlist(ctx, wordlist)
	if err != nil {
		return "", 0, fmt.Errorf("the wordlist could not be checked against the scope rules: %w", err)
	}
	kept, leftOut := KeepInScope(scope, words, func(word string) string {
		var addresses []string
		for _, ending := range append([]string{""}, strings.Split(endings, ",")...) {
			addresses = append(addresses, strings.ReplaceAll(fuzzURL, keyword, strings.ReplaceAll(word+ending, " ", "%20")))
		}
		return scope.deciding(addresses)
	})
	if len(kept) == 0 {
		return "", leftOut, nothingInScope{scope}
	}
	if leftOut == 0 {
		return wordlist, 0, nil
	}
	return copyPath, leftOut, writeContainerFile(ctx, ffufContainer, copyPath, strings.Join(kept, "\n")+"\n")
}

// siteInScope is address on the scheme and host its first page redirects to, when that is in scope. It is
// for a tool that must not follow redirects, because it cannot check them against the scope.
func siteInScope(ctx context.Context, address string, scope *ScanScope) string {
	site, _ := siteAndNote(ctx, address, scope)
	return site
}

// siteAndNote is siteInScope with what the run has to say when the first page leads out of scope.
func siteAndNote(ctx context.Context, address string, scope *ScanScope) (site, note string) {
	start, _, refused := crawlStart(ctx, address, scope, func(string) crawlAuth { return crawlAuth{} })
	note = scope.redirectNote(start, refused)
	from, err := url.Parse(address)
	if err != nil {
		return address, note
	}
	to, err := url.Parse(start)
	if err != nil || (to.Scheme == from.Scheme && to.Host == from.Host) {
		return address, note
	}
	from.Scheme, from.Host = to.Scheme, to.Host
	if !scope.AllowsURL(from.String()) {
		return address, note
	}
	return from.String(), note
}

// requestPatterns is the scope as two patterns for a tool that checks every address itself.
func (s *ScanScope) requestPatterns(address string) (allow, deny string) {
	allow, deny, exact := s.URLPatterns()
	if !exact {
		allow = s.HostURLPattern(extractDomain(address))
	}
	return allow, deny
}

// replayRefusal says why a recorded request may not be sent again, or "" when it may. A sign-in may also
// use the hosts that were marked for it.
func replayRefusal(scope *ScanScope, rawRequest, baseURL string) string {
	_, address := replayRequestTarget(rawRequest, replayEffectiveOrigin(rawRequest, baseURL))
	if scope.AllowsForAuth(address) {
		return ""
	}
	return fmt.Sprintf(replayRefused+"%s is not in scope, because %s. %s",
		untilQuery(address), strings.TrimSuffix(scope.WhyNot(address), "."), scope.howToSignIn(address))
}

// replayRefused starts the error of a step that scope did not let out, as opposed to one that failed.
const replayRefused = "Not sent: "

// howToSignIn says what the user can do when a sign-in may not use an address, to put after WhyNot.
func (s *ScanScope) howToSignIn(address string) string {
	verdict := s.Decide(address)
	switch {
	case s.RefusesAll() || (verdict.Reason == "rule_deny" && verdict.Rule.From != fromHostList):
		return s.HowToAllow(address)
	case s.authHosts == nil:
		return "If signing in needs this host, add a sign-in rule for it to the scope of this target."
	}
	return "If only signing in needs this host, mark it for signing in. " + s.HowToAllow(address)
}

// signsInOnceSaved reports whether saving a login on this address is enough to sign in there, the way
// AuthHosts decides it: it is on the target's own domain, and nobody denied the host or switched it off.
func (s *ScanScope) signsInOnceSaved(address string) bool {
	if s.RefusesAll() || s.authHosts == nil {
		return false
	}
	domain, host := s.domain(), hostOf(address)
	return domain != "" && hostWithinDomain(host, domain) && IsValidHostname(host) &&
		s.Decide(address).Reason != "rule_deny"
}

// repeaterScope checks what a person sends by hand. warning is set when the request leaves the scope of the
// target: they typed it, so it goes out once they confirm. refuse is asked about every redirect after it,
// which nobody typed.
func repeaterScope(scopeTargetID, rawRequest, baseURL string, confirmed bool) (warning string, refuse func(address string) string) {
	if scopeTargetID == "" {
		return "", func(string) string { return "" }
	}
	scope := LoadScanScope(scopeTargetID)
	_, first := replayRequestTarget(rawRequest, replayEffectiveOrigin(rawRequest, baseURL))
	if !confirmed && !scope.AllowsForAuth(first) {
		warning = fmt.Sprintf("Not sent: %s is not in scope, because %s. Sending it can break the rules of the program.",
			untilQuery(first), strings.TrimSuffix(scope.WhyNot(first), "."))
	}
	return warning, func(address string) string {
		if scope.AllowsForAuth(address) || (confirmed && extractDomain(address) == extractDomain(first)) {
			return ""
		}
		return "The chain stops here, because this redirect leads to an address that is " +
			strings.TrimSuffix(scope.notInScope(address), ".")
	}
}

// sendInScope is sendRawRequestFor for a request that was recorded or saved for a target.
func sendInScope(scope *ScanScope, scopeTargetID, rawRequest, baseURL string, jar http.CookieJar) (int, map[string][]string, string, float64, error) {
	if why := replayRefusal(scope, rawRequest, baseURL); why != "" {
		return 0, nil, "", 0, errors.New(why)
	}
	status, headers, body, _, ms, err := sendStoredRequest(scopeTargetID, rawRequest, baseURL, jar)
	return status, headers, body, ms, err
}

// cewlScopeArgs keeps CeWL out of the denied paths. It stays on the host it is started on by itself, and
// takes one pattern for the paths it may follow, so one typed for this target is joined to it.
func cewlScopeArgs(scope *ScanScope, siteURL, typed string) []string {
	var denied, allowed []string
	paths, all := scope.allowedPathsOn(extractDomain(siteURL))
	for _, r := range scope.pathRulesOn(extractDomain(siteURL)) {
		if r.Effect == EffectDeny {
			denied = append(denied, scopePathPattern(r.Path, false))
		}
	}
	for _, path := range paths {
		allowed = append(allowed, scopePathPattern(path, true))
	}
	if all && len(denied) == 0 {
		return nil
	}
	pattern := `\A`
	if len(denied) > 0 {
		pattern += `(?!(?i:` + strings.Join(denied, "|") + `))`
	}
	if typed != "" {
		pattern += `(?=.*?(?:` + typed + `))`
	}
	if !all {
		pattern += `(?:` + strings.Join(allowed, "|") + `)`
	}
	return []string{"--allowed", pattern}
}

// nucleiDeniedPaths is the pattern for the lines of a template that ask for a denied path of one of these
// targets, or "" when no rule names a path. A template writes its paths after the address of the target,
// after the method of a raw request, or in a list of its own.
func nucleiDeniedPaths(scope *ScanScope, targets []string) string {
	var alternatives []string
	add := func(pattern string) {
		if !slices.Contains(alternatives, pattern) {
			alternatives = append(alternatives, pattern)
		}
	}
	for _, target := range targets {
		if !strings.Contains(target, "://") {
			target = "https://" + target
		}
		u, err := url.Parse(target)
		if err != nil {
			continue
		}
		base := strings.TrimSuffix(NormalizeScopePath(u.EscapedPath()), "/")
		for _, r := range scope.pathRulesOn(u.Hostname()) {
			if r.Effect == EffectAllow {
				// These skip the path of the target, so they would leave the part that is allowed.
				add(`(RootURL|Hostname|Host)\}\}/|disable-path-automerge: *true`)
				continue
			}
			paths := []string{r.Path}
			if rest := r.Path[min(len(base), len(r.Path)):]; base != "" && strings.EqualFold(r.Path[:len(r.Path)-len(rest)], base) && strings.HasPrefix(rest, "/") {
				paths = append(paths, rest)
			}
			for _, path := range paths {
				path = strings.ReplaceAll(regexp.QuoteMeta(path), "/", "/+")
				add(`(\}\}|(GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS) |^ *(- *)?([a-z_-]+: *)?["']?)` + path + `([]/?#;"' ]|$)`)
			}
		}
	}
	return strings.Join(alternatives, "|")
}

// nucleiTemplateOutOfScope reports whether an uploaded template asks for a denied path.
func nucleiTemplateOutOfScope(scope *ScanScope, targets []string, content string) bool {
	pattern := nucleiDeniedPaths(scope, targets)
	if pattern == "" {
		return false
	}
	denied, err := regexp.Compile("(?im)" + pattern)
	return err != nil || denied.MatchString(strings.ReplaceAll(content, "\r\n", "\n"))
}

// nucleiScopeArgs is what keeps Nuclei in scope once it runs: redirects only on the host that answered, no
// template that asks for a denied path, and none of the denied hosts inside an address range. outOfScope
// are the files of those templates. A run that names a template with -it has to leave it out itself.
func nucleiScopeArgs(ctx context.Context, scope *ScanScope, scopeTargetID string, targets []string, listPath string) (args, outOfScope []string, err error) {
	args = []string{"-fhr"}
	if slices.ContainsFunc(targets, isAddressRange) {
		shutOut := addressesOfDeniedNames(ctx, scopeTargetID, scope)
		for _, name := range scope.deniedNames() {
			shutOut[name] = true
		}
		for name := range shutOut {
			args = append(args, "-eh", name)
		}
	}
	pattern := nucleiDeniedPaths(scope, targets)
	if pattern == "" {
		return args, nil, nil
	}
	out, err := exec.CommandContext(ctx, "docker", "exec", nucleiContainer,
		"grep", "-rliE", "--include=*.yaml", "--include=*.yml", "-e", pattern, nucleiTemplateRoot).Output()
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 1) { // 1 is "no match"
		return nil, nil, fmt.Errorf("the Nuclei templates could not be checked against the scope rules: %w", err)
	}
	outOfScope = strings.Fields(string(out))
	if len(outOfScope) == 0 {
		return args, nil, nil
	}
	// The folder is a link. Nuclei compares the text of a path, and uses the real folder for a category, so
	// each file is listed with the path a command names and with its path inside the folder.
	var list strings.Builder
	for _, file := range outOfScope {
		list.WriteString(file + "\n" + strings.TrimPrefix(file, nucleiTemplateRoot) + "\n")
	}
	if err := writeContainerFile(ctx, nucleiContainer, listPath, list.String()); err != nil {
		return nil, nil, fmt.Errorf("the list of templates to leave out could not be sent to Nuclei: %w", err)
	}
	return append(args, "-et", listPath), outOfScope, nil
}

// nucleiBrowserScopeArgs keeps the browser of Nuclei off the hosts that deny rules shut out. A browser
// follows every redirect, whatever the redirect flags say, and loads what a page names.
func nucleiBrowserScopeArgs(scope *ScanScope, more ...string) []string {
	rules := slices.Clone(more)
	if scope == nil {
		scope = &ScanScope{}
	}
	for _, r := range scope.rules {
		if !r.Enabled || r.Effect != EffectDeny || r.Port != 0 || r.Path != "" || r.Within != "" {
			continue
		}
		if r.Kind == KindHost || r.Kind == KindSubtree {
			rules = append(rules, "MAP "+r.Value+" ~NOTFOUND")
		}
		if r.Kind == KindSubdomains || r.Kind == KindSubtree {
			rules = append(rules, "MAP *."+r.Value+" ~NOTFOUND")
		}
	}
	if len(rules) == 0 {
		return nil
	}
	// Without the quotes Nuclei splits the value at its commas.
	return []string{"-ho", `"--host-resolver-rules=` + strings.Join(rules, ",") + `"`}
}

// isAddressRange recognises the two targets that Nuclei turns into many addresses itself.
func isAddressRange(target string) bool {
	_, _, err := net.ParseCIDR(target)
	return err == nil || asNumber.MatchString(target)
}

var asNumber = regexp.MustCompile(`(?i)^AS[0-9]+$`)

// goSpiderScopeArgs adds the scope to a finished GoSpider command. A pattern typed for this target stays
// in force next to it. Redirects are not followed, so seedURL is where the first ones end, see crawlStart.
func goSpiderScopeArgs(argv []string, seedURL string, scope *ScanScope) []string {
	out := []string{}
	var typed GoSpiderURLConfig
	for i := 0; i < len(argv); i++ {
		name, value, joined := strings.Cut(argv[i], "=")
		field := map[string]*string{
			"--blacklist": &typed.Blacklist, "--whitelist": &typed.Whitelist, "--whitelist-domain": &typed.WhitelistDomain,
		}[name]
		if field == nil {
			out = append(out, argv[i])
			continue
		}
		if !joined && i+1 < len(argv) {
			i++
			value = argv[i]
		}
		*field = value
	}
	auth := crawlAuth{}
	allow, _, exact := scope.URLPatterns()
	narrowed := typed.Whitelist != "" || typed.WhitelistDomain != ""
	cfg, _ := confineGoSpider(typed, seedURL, &auth, scope)
	if narrowed {
		cfg.Whitelist, cfg.WhitelistDomain = typed.Whitelist, typed.WhitelistDomain
	} else if exact {
		// Nothing secret is sent, so the crawl may go on to the other hosts of the target.
		cfg.Whitelist = allow
	}
	for _, f := range [][2]string{
		{"--blacklist", cfg.Blacklist}, {"--whitelist", cfg.Whitelist}, {"--whitelist-domain", cfg.WhitelistDomain},
	} {
		if f[1] != "" {
			out = append(out, f[0], f[1])
		}
	}
	return append(out, "--no-redirect")
}

// dnsNamesOutOfScope is a grep pattern for the names below domain that deny rules shut out.
func dnsNamesOutOfScope(scope *ScanScope, domain string) string {
	if scope == nil {
		return ""
	}
	var patterns []string
	for _, r := range scope.rules {
		if !r.Enabled || r.Effect != EffectDeny || r.Port != 0 || r.Path != "" {
			continue
		}
		value := regexp.QuoteMeta(r.Value)
		below := hostWithinDomain(r.Value, domain)
		switch {
		case r.Within != "" && !hostWithinDomain(domain, r.Within):
		case r.Kind == KindHost && below:
			patterns = append(patterns, value)
		case r.Kind == KindSubtree && below:
			patterns = append(patterns, `(.*\.)?`+value)
		case r.Kind == KindSubdomains && below:
			patterns = append(patterns, `.*\.`+value)
		case r.Kind == KindContains:
			patterns = append(patterns, `.*`+value+`.*`)
		}
	}
	if len(patterns) == 0 {
		return ""
	}
	return "^(" + strings.Join(patterns, "|") + ")$"
}

// shuffleDNSWordlistInScope is the wordlist for a brute force of domain: the same file, or a copy without
// the names that a deny rule shuts out. It fails when the whole domain is shut out.
func shuffleDNSWordlistInScope(ctx context.Context, scope *ScanScope, domain, wordlist, copyPath string) (path string, leftOut int, err error) {
	if scope.shutsOutDomain(domain) {
		return "", 0, nothingInScope{scope}
	}
	pattern := dnsNamesOutOfScope(scope, domain)
	if pattern == "" {
		return wordlist, 0, nil
	}
	if !IsSafeContainerPath(wordlist) || !IsSafeContainerPath(copyPath) {
		return "", 0, fmt.Errorf("unsafe wordlist path: %q", wordlist)
	}
	const script = `sed "s/[[:space:]]*$/.$1/" "$3" | grep -viE -e "$2" | sed "s/.$1\$//" > "$4"; ` +
		`echo $(($(wc -l < "$3") - $(wc -l < "$4")))`
	out, err := exec.CommandContext(ctx, "docker", "exec", shuffleDNSContainer, "sh", "-c", script, "_",
		domain, pattern, wordlist, copyPath).Output()
	if err != nil {
		return "", 0, fmt.Errorf("the wordlist could not be checked against the scope rules: %w", err)
	}
	fmt.Sscan(strings.TrimSpace(string(out)), &leftOut)
	return copyPath, max(leftOut, 0), nil
}

const shuffleDNSContainer = "ars0n-framework-v2-shuffledns-1"

// keepShuffleDNSInScope puts the checked wordlist into a finished ShuffleDNS command.
func keepShuffleDNSInScope(ctx context.Context, scope *ScanScope, domain string, argv []string, copyPath string) (leftOut int, err error) {
	at := slices.Index(argv, "-w") + 1
	if at == 0 || at >= len(argv) {
		return 0, errors.New("the ShuffleDNS command has no wordlist")
	}
	argv[at], leftOut, err = shuffleDNSWordlistInScope(ctx, scope, domain, argv[at], copyPath)
	return leftOut, err
}

func shuffleDNSScope(ctx context.Context, scanID string) *ScanScope {
	return LoadScanScope(wildcardScopeTargetID(ctx,
		`SELECT scope_target_id::text FROM shuffledns_scans WHERE scan_id = $1`, scanID))
}

func removeShuffleDNSFile(ctx context.Context, path string) {
	rmCtx, cancel := scanHousekeepingCtx(ctx)
	defer cancel()
	_ = exec.CommandContext(rmCtx, "docker", "exec", shuffleDNSContainer, "rm", "-f", path).Run()
}

func namesLeftOut(leftOut int) string {
	switch leftOut {
	case 0:
		return ""
	case 1:
		return "1 name in the wordlist was left out because it is not in scope."
	}
	return fmt.Sprintf("%d names in the wordlist were left out because they are not in scope.", leftOut)
}
