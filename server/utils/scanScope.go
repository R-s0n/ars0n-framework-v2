package utils

import (
	"fmt"
	"log"
	"maps"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Which hosts a request-issuing scan is allowed to contact.
//
// This exists because of a live incident, not as a precaution. A validation run against
// mobile.prod-one.fabrikam.example contacted 112 distinct hosts, 91 of them unrelated to the target:
// irs.gov, adatum.example, experian.com, github.com, w3.org, moneygram.com, auth0.com, klarna.com,
// launchdarkly.com, googleapis.com, play.google.com. It did not merely fetch them. Validate created
// a per-directory not-found control for each, which means it sent synthetic /ars0nprobe-<random>
// requests into third-party directories, and Tier 1 requested robots.txt, security.txt and
// sitemap.xml from every one of them.
//
// Two independent holes caused it, which is why the enforcement point is here rather than in either
// of them. buildQueue selected every consolidated row regardless of is_direct, and Tier 1's host
// probes took hostOf(t.URL) with no check at all. Fixing both call sites would leave the next one
// unprotected, exactly like the verb allowlist did before it moved into ScanClient.
//
// An adjacent endpoint still belongs in the corpus: knowing the application loads scripts from a
// third party is worth recording, and it is how the third-party attack surface gets found. What is
// never acceptable is *sending requests* there under an engagement that did not authorize it.
//
// The boundary of a URL target is its own host, the hosts of its domain the user opened while recording and
// the hosts they allowed. Being too narrow costs coverage the user can see and widen with one click, while being too
// wide sends unauthorized traffic to somebody who never agreed to it.
//
// Being recorded is not enough. The extension records the whole domain, in every tab, down to images and
// background requests, so that allowing a host later needs no second recording. adatum.example and
// w3.org, by contrast, reached the corpus from an archive crawler reading links off a page. Neither is a
// decision by anybody. The user makes one by opening a page on the host or by allowing it, and
// scope_targets.whole_domain covers the rest of the domain for a program that allows all of it.

type ScanScope struct {
	// The scope target's own host, and the same name with or without www. in front, because one of the
	// two usually redirects to the other.
	primary string
	twin    string
	// others are more addresses of the very same server: the one behind the target's name, or the name that
	// leads to its address and nowhere else. See serverIdentity.go.
	others []string
	// urlTarget tells a URL target, which covers single hosts, from a Wildcard or Company target.
	urlTarget bool
	// Domains whose subdomains are in scope: that of a Wildcard target, or of a URL target that includes
	// its whole domain.
	domains map[string]bool
	// Single hosts, and nothing below them: true for one the user allowed, false for one they opened.
	extra map[string]bool

	// The header, User-Agent and rate for this target, which every request through this scope carries.
	http *targetHTTPSource

	// Set when the boundary could not be established at all. Refusing everything is the safe
	// failure: a scan that measures nothing is recoverable, unauthorized traffic is not.
	refuseAll bool

	// The rules of this target and of the targets above it. Its own allow rules take the place of the
	// three fields above. Without one, the fields stay the boundary, less what the rules deny.
	rules []ScopeRule

	// A Company target has no host of its own: what its lists hold is in scope until a rule says
	// otherwise.
	open bool

	// Hosts the operator classified as auth hosts: reachable to establish or refresh a session, never
	// scanned. Consulted ONLY by AllowsForAuth, never by Allows, so it can never widen the scan
	// boundary - it can only add these hosts to what the automated refresh guards may reach.
	authHosts map[string]bool

	mu      sync.Mutex
	refused map[string]int
}

// denyPatternWithSignIn is the deny half of URLPatterns for a browser that also signs in: a host that was
// switched off in the host list and marked for signing in stays reachable.
func (s *ScanScope) denyPatternWithSignIn() string {
	rules := slices.DeleteFunc(slices.Clone(s.rules), func(r ScopeRule) bool {
		return r.From == fromHostList && IsAuthFlowHost(s.authHosts, r.Value)
	})
	_, deny, _ := (&ScanScope{primary: s.primary, twin: s.twin, others: s.others, domains: s.domains, extra: s.extra, rules: rules}).URLPatterns()
	return deny
}

// fromHostList marks the deny rules that stand for hosts switched off by hand.
const fromHostList = "the host list"

// ErrOutOfScope is returned rather than silently succeeding, so a call site that reaches for a host
// it should not have is a visible failure rather than quiet unauthorized traffic.
var ErrOutOfScope = fmt.Errorf("scanHTTP: host is outside the scope of this target")

// LoadScanScope builds the boundary for a scope target.
func LoadScanScope(scopeTargetID string) *ScanScope {
	s := loadScanScopeWith(scopeTargetID)
	s.http = newTargetHTTPSource(scopeTargetID)
	return s
}

// loadScanScopeWith is LoadScanScope as it would be with more rules on the target.
func loadScanScopeWith(scopeTargetID string, more ...ScopeRule) *ScanScope {
	refuseAll := func(why error) *ScanScope {
		log.Printf("[SCOPE] target %s: the boundary could not be read, refusing everything: %v", scopeTargetID, why)
		return &ScanScope{
			domains: map[string]bool{}, extra: map[string]bool{}, refused: map[string]int{},
			refuseAll: true,
		}
	}
	// A target whose rules will not load is refused entirely rather than silently falling back to the
	// wider boundary. Falling back is the failure mode where an operator writes a deny, it fails to
	// load, and traffic goes out anyway.
	targetType, rules, err := loadScopeRuleTree(scopeTargetID)
	if err != nil {
		return refuseAll(err)
	}
	rules = append(rules, more...)

	host := scopeTargetHost(scopeTargetID)
	if targetType != "URL" {
		return scopeOfTarget(targetType, host, rules)
	}

	known, err := loadKnownHosts(scopeTargetID)
	if err != nil {
		return refuseAll(err)
	}
	// A host that was switched off by hand stays off, whatever else would cover it.
	for h, below := range known.off {
		kind := KindHost
		if below {
			kind = KindSubtree
		}
		rules = append(rules, ScopeRule{
			Effect: EffectDeny, Kind: kind, Value: h, Enabled: true, From: fromHostList,
		})
	}
	// Opening a page puts a host in scope on the target's own domain only, and not when the host is there
	// for signing in. Elsewhere it is the page of a login or a payment service that somebody else runs.
	domain := ownDomain(host, known.others)
	opened := slices.DeleteFunc(known.opened, func(h string) bool {
		_, off := known.off[h]
		return off || domain == "" || !hostWithinDomain(h, domain) || onlyForSigningIn(rules, h)
	})
	s := newScanScope(host, nil, rules)
	s.others = known.others
	s.addOpened(opened)
	for _, h := range known.allowed {
		if !s.isOwnHost(h) {
			s.extra[h] = true
		}
	}
	if known.wholeDomain {
		s.coverDomain(domain)
	}

	// Auth hosts are a permission list, so they load fail-closed to granting NOTHING: a read error
	// leaves the set empty and AllowsForAuth collapses to Allows, which refuses an out-of-scope auth
	// host rather than admitting one the read could not confirm. This is the opposite fail direction
	// from the deny lists, and that asymmetry is deliberate (see AuthHosts).
	if authHosts, aerr := AuthHosts(scopeTargetID); aerr != nil {
		log.Printf("[SCOPE] target %s: auth-host list unreadable, no host will be admitted for auth: %v",
			scopeTargetID, aerr)
	} else {
		s.authHosts = authHosts
	}
	return s
}

// scopeOfTarget is what a target covers by its type and host alone, before anybody browsed it.
func scopeOfTarget(targetType, host string, rules []ScopeRule) *ScanScope {
	switch targetType {
	case "Company":
		s := newScanScope("", nil, rules)
		s.open = true
		return s
	case "Wildcard":
		// *.eu.example.com is eu.example.com and what is below it, not all of example.com.
		s := newScanScope(strings.TrimPrefix(host, "*."), nil, rules)
		s.urlTarget, s.twin = false, ""
		s.coverDomain(s.primary)
		return s
	}
	return newScanScope(host, nil, rules)
}

// newScanScope assembles the boundary from inputs already read, and is where the ORDER of assembly
// lives. Split out from LoadScanScope so the boundary can be constructed in a test without a
// database: anything that judges scope against a real target must be testable against the same code
// the scanner runs, not against a re-implementation of it.
func newScanScope(primaryHost string, hosts []string, rules []ScopeRule) *ScanScope {
	s := &ScanScope{
		domains: map[string]bool{},
		extra:   map[string]bool{},
		refused: map[string]int{},
		rules:   rules,
	}
	primaryHost = strings.ToLower(strings.Trim(strings.TrimSpace(primaryHost), "."))
	if primaryHost == "" {
		return s
	}
	if strings.Contains(primaryHost, ":") {
		// One spelling for an IPv6 address, the one every question is asked in.
		if ip, ok := NormalizeAuthority("["+primaryHost+"]", ""); ok {
			primaryHost = ip.Host
		}
	}
	s.primary = primaryHost
	s.urlTarget = true
	s.twin = wwwTwin(primaryHost)
	s.addOpened(hosts)
	return s
}

// addOpened puts the hosts in scope that the user opened a page on.
func (s *ScanScope) addOpened(hosts []string) {
	if s.primary == "" {
		return
	}
	for _, h := range hosts {
		if h = strings.ToLower(strings.Trim(strings.TrimSpace(h), ".")); h != "" && !s.isOwnHost(h) {
			s.extra[h] = false
		}
	}
}

// coverDomain puts a domain and everything below it in scope. An address has nothing below it.
func (s *ScanScope) coverDomain(domain string) {
	if domain != "" && !isIPLiteralHost(domain) {
		s.domains[domain] = true
	}
}

// isOwnHost reports whether host is the target itself: with or without www, or by its other address.
func (s *ScanScope) isOwnHost(host string) bool {
	return host != "" && (host == s.primary || host == s.twin || slices.Contains(s.others, host))
}

// domain is the domain the target's own server belongs to.
func (s *ScanScope) domain() string { return ownDomain(s.primary, s.others) }

// wwwTwin is the same name with or without www. in front, or "" when that is somebody else's or nobody's.
func wwwTwin(host string) string {
	domain := WholeDomainOf(host)
	if bare, ok := strings.CutPrefix(host, "www."); ok && domain != "" && bare != "" && WholeDomainOf(bare) == domain {
		return bare
	}
	if domain != "" && domain == host {
		return "www." + host
	}
	return ""
}

// WholeDomainOf is the domain that including the whole domain of a host would open, or "" when there is
// none to offer: for an address, for a name without a dot and for a hosting service, where the hosts next
// to this one belong to its other customers.
func WholeDomainOf(host string) string {
	host = strings.ToLower(strings.Trim(host, "."))
	if isIPLiteralHost(host) || onSharedHosting(host) {
		return ""
	}
	return companyRegistrableDomain(host)
}

// onlyForSigningIn reports whether a rule marks this host as one to sign in on.
func onlyForSigningIn(rules []ScopeRule, host string) bool {
	subject, ok := NormalizeAuthority(host, "")
	return ok && slices.ContainsFunc(rules, func(r ScopeRule) bool {
		return r.Enabled && r.Effect == EffectAuth && r.Matches(subject)
	})
}

// Decide is the whole answer for one address: a URL, or a host with or without a port. Everything that
// asks whether a request may go out asks here.
//
// A question about a host alone is not answered by a rule about a path: DENY app.example.com/logout keeps
// the host in scope, and an allow of app.example.com/shop does not open it. Whoever knows the URL has to
// ask about the URL.
func (s *ScanScope) Decide(address string) ScopeVerdict {
	if s == nil {
		return ScopeVerdict{Allowed: true, Reason: "unscoped"} // the behaviour of callers that opt out
	}
	if s.refuseAll {
		return ScopeVerdict{Reason: "boundary_unknown"}
	}
	subject, ok := s.subject(address)
	return DecideScope(s.rules, subject, ok, ScopeDecisionInput{Boundary: s.ownBoundary})
}

// subject reads an address. A host that a rule cannot be written about, such as juice-shop:3000 or a name
// with a stray hyphen, still counts when the target's own boundary covers it, so the denies are asked too.
func (s *ScanScope) subject(address string) (ScopeAuthority, bool) {
	if strings.Contains(address, ":") && net.ParseIP(address) != nil {
		address = "[" + address + "]"
	}
	subject, ok := NormalizeAuthority(address, "")
	if ok {
		return subject, true
	}
	hasScheme := strings.Contains(address, "://")
	if !hasScheme {
		address = "//" + address
	}
	u, err := url.Parse(address)
	if err != nil || !s.ownBoundary(u.Hostname()) {
		return subject, false
	}
	subject = ScopeAuthority{Host: strings.ToLower(strings.Trim(u.Hostname(), "."))}
	subject.Port, _ = strconv.Atoi(u.Port())
	if hasScheme {
		subject.Path = NormalizeScopePath(u.EscapedPath())
	}
	return subject, true
}

// ownBoundary is what this target covers without any allow rule: its own host, the single hosts that were
// opened or allowed, and its domain when that is included.
func (s *ScanScope) ownBoundary(host string) bool {
	host = strings.ToLower(strings.Trim(host, "."))
	if host == "" {
		return false
	}
	if _, named := s.extra[host]; s.open || named || s.isOwnHost(host) {
		return true
	}
	for d := range s.domains {
		if hostWithinDomain(host, d) {
			return true
		}
	}
	return false
}

// Allows reports whether this scan may send a request to host. Use AllowsURL when the URL is known,
// because a rule can name a port or a path and only the whole address can answer it.
func (s *ScanScope) Allows(host string) bool {
	return s.Decide(host).Allowed
}

// AllowsURL is the form the call sites want.
func (s *ScanScope) AllowsURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return s.Decide(rawURL).Allowed
}

// AllowsAddress answers for a line of a tool's input list, which can be a URL, a host or host:port.
func (s *ScanScope) AllowsAddress(address string) bool {
	if strings.Contains(address, "://") {
		return s.AllowsURL(address)
	}
	return s.Decide(address).Allowed
}

// Keep returns the addresses that are in scope, and how many were left out.
func (s *ScanScope) Keep(addresses []string) (kept []string, leftOut int) {
	return KeepInScope(s, addresses, func(address string) string { return address })
}

// KeepInScope is ScanScope.Keep for a list of anything that has an address.
func KeepInScope[T any](s *ScanScope, items []T, address func(T) string) (kept []T, leftOut int) {
	kept = make([]T, 0, len(items))
	for _, item := range items {
		if s.AllowsAddress(address(item)) {
			kept = append(kept, item)
		}
	}
	return kept, len(items) - len(kept)
}

// LeftOutOfScope is the sentence a run shows when addresses were left out, or "" when none were.
func LeftOutOfScope(leftOut int) string {
	switch leftOut {
	case 0:
		return ""
	case 1:
		return "1 address was left out because it is not in scope."
	}
	return fmt.Sprintf("%d addresses were left out because they are not in scope.", leftOut)
}

// NothingInScope is what a run says when scope leaves it nothing to do.
func (s *ScanScope) NothingInScope() string {
	return "Everything this scan would request is out of scope, so nothing was sent. The scope is: " + s.Describe()
}

// WhyNot says why scope forbids this address, or "" when it is allowed.
func (s *ScanScope) WhyNot(address string) string {
	verdict := s.Decide(address)
	switch {
	case verdict.Allowed:
		return ""
	case verdict.Reason == "rule_deny" && verdict.Rule.From == fromHostList:
		return "it is switched off in the hosts of this target"
	case verdict.Reason == "rule_deny":
		return "a scope rule keeps it out: " + RenderScopeRule(*verdict.Rule) + verdict.Rule.setOn()
	case s.HasAllowRules():
		return "no scope rule allows it"
	case s != nil && s.urlTarget && !s.refuseAll && len(s.domains) == 0:
		subject, ok := s.subject(address)
		if domain := s.domain(); ok && domain != "" && !hostWithinDomain(subject.Host, domain) {
			return "it is on another domain and nobody allowed it yet"
		}
		return "it was not opened while recording and nobody allowed it yet"
	}
	return "it is outside the scope boundary: " + s.Describe()
}

// HowToAllow says what the user can do when scope refuses an address, as a sentence to put after WhyNot.
func (s *ScanScope) HowToAllow(address string) string {
	verdict := s.Decide(address)
	if verdict.Allowed {
		return ""
	}
	if s != nil && s.urlTarget && !s.refuseAll && !s.HasAllowRules() &&
		(verdict.Reason != "rule_deny" || verdict.Rule.From == fromHostList) {
		return "If your program covers it, allow the host in the results of Manual crawling, under Hosts."
	}
	return "Change the scope rules if your program covers it."
}

// HasAllowRules reports whether an allow rule, here or on a target above, narrows the boundary.
func (s *ScanScope) HasAllowRules() bool {
	return s != nil && slices.ContainsFunc(s.rules, func(r ScopeRule) bool {
		return r.Enabled && r.Effect == EffectAllow
	})
}

// AllowsForAuth is Allows widened by the auth-host classification: it ALSO admits a host the operator
// classified as an auth host (reachable to establish or refresh a session). It exists so the
// AUTOMATED refresh guards can reach an auth host while every scanner keeps calling Allows() and
// refuses it.
//
// This can only ever ADD the operator's auth hosts to what Allows already permits. Allows() never
// consults authHosts, so an auth classification cannot remove anything from the scan boundary or
// widen what a scanner may touch; the only thing it changes is what the refresh path may reach. A nil
// receiver matches Allows (true), the opt-out behaviour its callers rely on.
func (s *ScanScope) AllowsForAuth(address string) bool {
	return s == nil || s.IsAuthHost(address) || s.AllowsAddress(address)
}

// keeperHosts is where the headless browser of a session keeper may go. "app.example.com" is that one host,
// "*.example.com" is what is below example.com and not example.com itself. What matches none of the three
// is aborted. What a deny takes out again is in URLPatterns, because a deny can name a path.
type keeperHosts struct {
	// inScope is the boundary: the target's own hosts and domains, or the host-shaped values of enabled
	// ALLOW rules (host/subtree/subdomains kinds) in their place. Only these get the attribution header.
	inScope []string
	// auth is the host-shaped values of enabled AUTH rules and the hosts marked or saved for signing in.
	// The keeper is "using" the IdP, not testing it. A host that is in scope too (a first-party SSO host)
	// is left out here, so it gets the header.
	auth []string
	// page is the own domain of a URL target. The keeper opens one page of the application the way the user's
	// browser does, and that page has to reach its own API to stay signed in.
	page []string
}

func (h keeperHosts) all() []string {
	out := slices.Concat(h.inScope, h.auth, h.page)
	slices.Sort(out)
	return slices.Compact(out)
}

// KeeperHosts leaves wide contains/regex rules out on purpose: they exist to admit unseen hosts for
// SCANNING, while a keeper loads one concrete SPA whose own hosts are named.
func (s *ScanScope) KeeperHosts() (hosts keeperHosts) {
	if s == nil || s.refuseAll {
		return hosts
	}
	allowSet := map[string]bool{}
	authSet := map[string]bool{}
	hostShaped := func(r ScopeRule) bool {
		return r.Kind == KindHost || r.Kind == KindSubtree || r.Kind == KindSubdomains
	}
	add := func(set map[string]bool, r ScopeRule) {
		value := strings.ToLower(r.Value)
		if r.Kind != KindSubdomains {
			set[value] = true
		}
		if r.Kind != KindHost {
			set["*."+value] = true
		}
	}
	allows, _ := s.rulesByLevel()
	for _, level := range allows {
		for _, r := range level {
			// Every level has to cover the host, so an allow rule here cannot open what a parent keeps shut.
			covered := hostShaped(r)
			for _, other := range allows {
				covered = covered && slices.ContainsFunc(other, func(o ScopeRule) bool {
					return !hostShaped(o) || r == o ||
						(o.Kind != KindHost || r.Kind == KindHost && r.Value == o.Value) && WithinDomain(r.Value, o.Value)
				})
			}
			if covered {
				add(allowSet, r)
			}
		}
	}
	for _, r := range s.rules {
		if r.Enabled && r.Effect == EffectAuth && r.Value != "" && hostShaped(r) {
			add(authSet, r)
		}
	}
	for h, below := range s.authHosts {
		kind := KindHost
		if below {
			kind = KindSubtree
		}
		add(authSet, ScopeRule{Kind: kind, Value: h})
	}
	if domain := s.domain(); s.urlTarget && domain != "" && !s.HasAllowRules() {
		hosts.page = []string{"*." + domain, domain}
	}
	for h := range allowSet {
		delete(authSet, h)
	}
	hosts.inScope = slices.Sorted(maps.Keys(allowSet))
	hosts.auth = slices.Sorted(maps.Keys(authSet))
	return hosts
}

// IsAuthHost reports whether this host (or a parent domain of it) was classified as an auth host.
// It is for rendering and for the refresh evidence line, so the operator can see a host was admitted
// BECAUSE it is a classified auth host rather than because it is in scope. It never governs scanning.
func (s *ScanScope) IsAuthHost(address string) bool {
	if s == nil {
		return false
	}
	// The per-host auth_host flag (set from the popup) and an auth-effect scope rule are the two ways
	// a host becomes an auth host; either one admits it for refresh. A deny rule wins over both. A host
	// that was only switched off in the host list stays an auth host, that is how one is kept from scans.
	subject, ok := s.subject(address)
	if !ok {
		subject.Host, ok = hostOf(address), true
	}
	written := slices.DeleteFunc(slices.Clone(s.rules), func(r ScopeRule) bool { return r.From == fromHostList })
	verdict := DecideScope(written, subject, ok, ScopeDecisionInput{})
	return verdict.Auth || (verdict.Reason != "rule_deny" && IsAuthFlowHost(s.authHosts, subject.Host))
}

// hostWithinDomain is a label-boundary check, never a suffix match. "notfabrikam.example" must not be
// treated as inside "fabrikam.example", and strings.HasSuffix would say it is. Host names have no case,
// so neither does the comparison.
func hostWithinDomain(host, domain string) bool {
	host, domain = strings.ToLower(host), strings.ToLower(domain)
	if host == domain {
		return true
	}
	return strings.HasSuffix(host, "."+domain)
}

// RefusesAll reports whether the boundary could not be established at all (no host determinable, or
// rules that failed to compile), in which case Allows() is false for every host. A bulk action keyed
// on "out of scope" - a purge, say - MUST check this first: against a refuse-all boundary, everything
// reads as out of scope, so "delete what is out of scope" would delete everything.
func (s *ScanScope) RefusesAll() bool {
	return s == nil || s.refuseAll
}

// Refuse records a host that was turned away, so the run can report what it declined to touch
// rather than leaving the operator to wonder why a quarter of the corpus has no verdict.
func (s *ScanScope) Refuse(host string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused[strings.ToLower(host)]++
}

// Refused returns the out-of-scope hosts and how many requests were declined for each.
func (s *ScanScope) Refused() map[string]int {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.refused))
	for k, v := range s.refused {
		out[k] = v
	}
	return out
}

// Describe renders the boundary for the operator, so "why was this skipped" has an answer on screen.
//
// It renders what Decide decides on, and nothing else. Active flow detection puts this string in front of
// the operator as the `scope_boundary` of a DRY RUN they are about to approve, next to the list of endpoints
// the run would request. When it named the target's own domain while an authored rule was the boundary, an
// operator reconciling that list against it saw a scanner apparently escaping scope and stopped trusting
// the one control that matters, or approved a run wider than they believed.
func (s *ScanScope) Describe() string {
	if s == nil {
		return "unrestricted"
	}
	if s.refuseAll {
		return "nothing (the scope rules could not be read)"
	}
	allows, denies := s.rulesByLevel()
	texts := func(rules []ScopeRule) string {
		out := make([]string, 0, len(rules))
		for _, r := range rules {
			out = append(out, CanonicalScopeText(r)+r.setOn())
		}
		sort.Strings(out)
		return strings.Join(slices.Compact(out), ", ")
	}
	own := ""
	if s.hasOwnAllowRules() {
		own = "authored scope rules: " + texts(allows[0])
	} else if own = s.describeOwnBoundary(); own == "" {
		return "nothing (no host could be determined for this scope target)"
	} else {
		// A single host that was switched off is not named above, so there is nothing to take back.
		denies = slices.DeleteFunc(denies, func(r ScopeRule) bool {
			return r.From == fromHostList && !s.coversByDomain(r.Value)
		})
	}
	for _, level := range allows[1:] {
		own += ", and only what these rules allow as well: " + texts(level)
	}
	if len(denies) > 0 {
		own += ", without " + texts(denies)
	}
	return own
}

// describedHosts is how many single hosts Describe names. The sentence stands in refusals and dry runs.
const describedHosts = 12

func (s *ScanScope) describeOwnBoundary() string {
	if s.open {
		return "everything in the lists of this company"
	}
	var parts, single []string
	for _, h := range append([]string{s.primary, s.twin}, s.others...) {
		if h != "" {
			parts = append(parts, h)
		}
	}
	for _, d := range slices.Sorted(maps.Keys(s.domains)) {
		parts = append(parts, "*."+d)
	}
	for _, h := range s.singleHosts() {
		if !s.coversByDomain(h) {
			single = append(single, h)
		}
	}
	if more := len(single) - describedHosts; more > 1 {
		single = append(single[:describedHosts], fmt.Sprintf("and %d more hosts", more))
	}
	return strings.Join(append(parts, single...), ", ")
}

// singleHosts are the hosts that were opened or allowed, without those a rule keeps out.
func (s *ScanScope) singleHosts() []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(s.extra)), func(h string) bool {
		return s.Decide(h).Reason == "rule_deny"
	})
}

// coversByDomain reports whether a whole domain puts host in scope, before any rule is asked.
func (s *ScanScope) coversByDomain(host string) bool {
	return slices.ContainsFunc(slices.Collect(maps.Keys(s.domains)), func(d string) bool { return hostWithinDomain(host, d) })
}

// AllowsNarrow is Allows with exactly one difference: a nil receiver is refused rather than admitted. The
// bypass tools send on the order of a thousand deliberately malformed requests per URL, and a caller that
// reaches here without a boundary has not opted out of scoping, it has failed to establish one.
func (s *ScanScope) AllowsNarrow(address string) bool {
	return s != nil && s.Allows(address)
}
