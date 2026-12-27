package utils

import (
	"context"
	"fmt"
	"log"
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
// The default boundary is the scope target's own registrable domain, plus every host the operator's
// own manual crawl observed the application contacting. Being too narrow costs coverage the operator
// can see and widen, while being too wide sends unauthorized traffic to somebody who never agreed to
// it, so the line is drawn at evidence of the application's own behaviour.
//
// That second half is not a widening at all. It is the framework stopping throwing away a decision
// the operator already made. The extension only ever uploads a capture whose host passed
// shouldCapture, and buildScopeHosts admits exactly three things: the target host, its base domain
// when includeSubdomains is on, and hosts the operator typed into the popup by hand. So a capture on
// a host outside the target's registrable domain exists only because somebody explicitly authorized
// that host before recording. mercury-dev-api.contoso.example and dev-partner-auth.contoso.example, where this
// application's API and login actually live, got into the database that way and were then refused
// here as though nobody had ever vouched for them.
//
// adatum.example and w3.org, by contrast, reached the corpus from an archive crawler reading links off
// a page, which is evidence of nothing. Both groups were previously refused identically, and the
// first is the more valuable half of the engagement: 40 endpoints including a POST
// /cookieless/refresh observed 42 times answering 403.
//
// The default is still overridable in both directions, which is why scope_target_scope_hosts stores
// a boolean rather than a list of admitted hosts. An operator who scoped a whole base domain during
// recording can pull an analytics or CDN host back out without re-recording anything.

type ScanScope struct {
	// The scope target's own host, always allowed even if the registrable-domain computation is
	// unusual for its suffix.
	primary string
	// Registrable domains whose subdomains are in scope.
	domains map[string]bool
	// Hosts the operator named explicitly.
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
	_, deny, _ := (&ScanScope{primary: s.primary, domains: s.domains, extra: s.extra, rules: rules}).URLPatterns()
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

	// A host that was switched off by hand stays off, also when it is below the target's own domain.
	switchedOff, err := ExcludedScopeHosts(scopeTargetID)
	if err != nil {
		return refuseAll(err)
	}
	for h := range switchedOff {
		rules = append(rules, ScopeRule{
			Effect: EffectDeny, Kind: KindSubtree, Value: h, Enabled: true, From: fromHostList,
		})
	}
	s := newScanScope(host, InScopeCrawlHosts(scopeTargetID), rules)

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
		s.domains = map[string]bool{}
		if s.primary != "" {
			s.domains[s.primary] = true
		}
		return s
	}
	return newScanScope(host, nil, rules)
}

// newScanScope assembles the boundary from inputs already read, and is where the ORDER of assembly
// lives. Split out from LoadScanScope so the boundary can be constructed in a test without a
// database: anything that judges scope against a real target must be testable against the same code
// the scanner runs, not against a re-implementation of it.
func newScanScope(primaryHost string, crawlHosts []string, rules []ScopeRule) *ScanScope {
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
	// An address target is the exact host and nothing else. RegistrableDomain now returns the
	// address itself rather than the last two labels of it, so widening here would put "10.0.0.18"
	// in domains and Describe() would render the boundary as "*.10.0.0.18, 10.0.0.18". Nothing is
	// admitted that primary does not already admit, so the only thing the entry would add is a
	// wildcard in the operator's answer to "why was this skipped" that does not correspond to
	// anything a subdomain could ever match.
	if rd := RegistrableDomain(s.primary); rd != "" && !isIPLiteralHost(s.primary) {
		s.domains[rd] = true
	}
	// Only record hosts the domain rule does not already cover. Adding one that is already inside
	// the boundary changes nothing about what is allowed but does show up twice in Describe, and
	// that description is the operator's answer to "why was this skipped".
	for _, h := range crawlHosts {
		h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "."))
		if h == "" || s.ownBoundary(h) {
			continue
		}
		s.extra[h] = true
	}
	return s
}

// InScopeCrawlHosts returns the hosts this target's manual crawl observed that the framework may
// contact, after the operator's overrides are applied.
//
// Read by LoadScanScope and by the API that renders the modal, from here rather than duplicated, so
// what the operator is shown as in scope and what the scanner actually sends to cannot drift. That
// is the same reason InScopeHostSQL is a fragment instead of a helper call.
func InScopeCrawlHosts(scopeTargetID string) []string {
	decided := map[string]bool{}
	rows, err := dbPool.Query(context.Background(),
		`SELECT lower(host), in_scope FROM scope_target_scope_hosts WHERE scope_target_id = $1`,
		scopeTargetID)
	if err == nil {
		for rows.Next() {
			var host string
			var inScope bool
			if rows.Scan(&host, &inScope) == nil && host != "" {
				decided[host] = inScope
			}
		}
		rows.Close()
	}

	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}

	// Observed hosts are admitted unless the operator said otherwise.
	crawled, err := dbPool.Query(context.Background(),
		`SELECT DISTINCT capture_host(url) FROM manual_crawl_captures
		 WHERE scope_target_id = $1 AND capture_host(url) <> ''`, scopeTargetID)
	if err == nil {
		for crawled.Next() {
			var host string
			if crawled.Scan(&host) != nil || host == "" {
				continue
			}
			if in, ok := decided[host]; ok && !in {
				continue
			}
			add(host)
		}
		crawled.Close()
	}

	// Hosts the operator named that the crawl never saw, such as one typed in from a program's
	// scope page, still belong in the boundary.
	for host, inScope := range decided {
		if inScope {
			add(host)
		}
	}

	sort.Strings(out)
	return out
}

// Allow adds hosts or domains the operator has explicitly authorized, such as a second domain named
// in the same bug bounty program. A leading "*." is accepted and treated as the domain itself.
func (s *ScanScope) Allow(entries ...string) {
	// Lazily created: a zero-value ScanScope has nil maps, and assigning into one panics. Every
	// production path goes through LoadScanScope, which initialises them, but a panic in the helper
	// that widens a security boundary is not something to leave waiting for the next caller.
	if s.extra == nil {
		s.extra = map[string]bool{}
	}
	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		e = strings.TrimPrefix(e, "*.")
		if e == "" {
			continue
		}
		if strings.Contains(e, "://") {
			if u, err := url.Parse(e); err == nil && u.Hostname() != "" {
				e = strings.ToLower(u.Hostname())
			}
		}
		s.extra[e] = true
	}
}

// Decide is the whole answer for one address: a URL, or a host with or without a port. Everything that
// asks whether a request may go out asks here.
//
// A question about a host alone is not answered by a rule about a path: DENY app.example.com/logout keeps
// the host in scope, and an allow of app.example.com/shop does not open it. Whoever knows the URL has to
// ask about the URL.
func (s *ScanScope) Decide(address string) ScopeVerdict {
	return s.decide(address, s.ownBoundary)
}

func (s *ScanScope) decide(address string, boundary func(host string) bool) ScopeVerdict {
	if s == nil {
		return ScopeVerdict{Allowed: true, Reason: "unscoped"} // the behaviour of callers that opt out
	}
	if s.refuseAll {
		return ScopeVerdict{Reason: "boundary_unknown"}
	}
	subject, ok := s.subject(address)
	return DecideScope(s.rules, subject, ok, ScopeDecisionInput{Boundary: boundary})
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

// ownBoundary is what this target covers without any allow rule: its own host, its domain and the hosts
// seen while browsing it.
func (s *ScanScope) ownBoundary(host string) bool {
	if s.ownBoundaryNarrow(host) {
		return true
	}
	for d := range s.extra {
		if hostWithinDomain(host, d) {
			return true
		}
	}
	return false
}

func (s *ScanScope) ownBoundaryNarrow(host string) bool {
	host = strings.ToLower(strings.Trim(host, "."))
	if host == "" {
		return false
	}
	if s.open || host == s.primary || s.extra[host] {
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
		return "1 address was left out because it is out of scope."
	}
	return fmt.Sprintf("%d addresses were left out because they are out of scope.", leftOut)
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
	case verdict.Reason == "rule_deny":
		return "the scope rule is: " + RenderScopeRule(*verdict.Rule) + verdict.Rule.setOn()
	case s.HasAllowRules():
		return "no scope rule allows it"
	}
	return "it is outside the scope boundary: " + s.Describe()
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

// SuffixesByEffect returns the concrete host suffixes a durable session keeper may let its headless
// browser reach, split into the IN-SCOPE (allow) side and the AUTH-only side. The keeper's egress
// allowlist is the union of the two (fail-closed: anything matching neither is aborted); the
// attribution header is attached only on the in-scope side, never to an auth host, because the keeper
// is "using" the IdP, not testing it.
//
// allow = the hosts of the boundary: the target's own host and domains and the operator-named hosts, or the
// host-shaped values of enabled ALLOW rules (host/subtree/subdomains kinds) in their place. What a deny
// takes out again is in URLPatterns, because a deny can name a path. auth = the host-shaped values of
// enabled AUTH rules plus the per-host auth_host set already loaded into the scope. Wide
// contains/regex rules are omitted on purpose: they exist to admit unseen hosts for SCANNING, while a
// keeper loads one concrete SPA whose own hosts are named. A host that is both allow and auth (a
// first-party SSO host) appears on the allow side, so it correctly gets the header.
func (s *ScanScope) SuffixesByEffect() (allow []string, auth []string) {
	if s == nil {
		return nil, nil
	}
	allowSet := map[string]bool{}
	authSet := map[string]bool{}
	hostShaped := func(r ScopeRule) bool {
		return r.Kind == KindHost || r.Kind == KindSubtree || r.Kind == KindSubdomains
	}
	allows, _ := s.rulesByLevel()
	for _, level := range allows {
		for _, r := range level {
			// Every level has to cover the host, so an allow rule here cannot open what a parent keeps shut.
			covered := hostShaped(r)
			for _, other := range allows {
				covered = covered && slices.ContainsFunc(other, func(o ScopeRule) bool {
					return !hostShaped(o) || WithinDomain(r.Value, o.Value)
				})
			}
			if covered {
				allowSet[strings.ToLower(r.Value)] = true
			}
		}
	}
	for _, r := range s.rules {
		if r.Enabled && r.Effect == EffectAuth && r.Value != "" && hostShaped(r) {
			authSet[strings.ToLower(r.Value)] = true
		}
	}
	for h := range s.authHosts {
		if !allowSet[h] {
			authSet[h] = true
		}
	}
	for h := range allowSet {
		allow = append(allow, h)
	}
	for h := range authSet {
		auth = append(auth, h)
	}
	sort.Strings(allow)
	sort.Strings(auth)
	return allow, auth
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
	}
	for _, level := range allows[1:] {
		own += ", and only what these rules allow as well: " + texts(level)
	}
	if len(denies) > 0 {
		own += ", without " + texts(denies)
	}
	return own
}

func (s *ScanScope) describeOwnBoundary() string {
	if s.open {
		return "everything in the lists of this company"
	}
	var parts []string
	if s.primary != "" {
		parts = append(parts, s.primary)
	}
	for d := range s.domains {
		parts = append(parts, "*."+d)
	}
	for d := range s.extra {
		parts = append(parts, d)
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// LoadConfiguredScopeDomains returns the registrable domains of every other scope target the
// operator has configured. Offered as an opt-in widening, never applied automatically: owning two
// programs does not mean traffic for one belongs in the results of the other.
func LoadConfiguredScopeDomains() []string {
	rows, err := dbPool.Query(context.Background(),
		`SELECT type, scope_target FROM scope_targets WHERE type IN ('Wildcard','URL')`)
	if err != nil {
		return nil
	}
	defer rows.Close()

	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var kind, raw string
		if rows.Scan(&kind, &raw) != nil {
			continue
		}
		raw = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "*.")
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "://") {
			u, err := url.Parse(raw)
			if err != nil || u.Hostname() == "" {
				continue
			}
			raw = u.Hostname()
		}
		if d := RegistrableDomain(raw); d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// AllowsNarrow is Allows with exactly one difference: a host the operator named explicitly matches
// EXACTLY and is not promoted to a wildcard over its registrable domain.
//
// Allows walks `extra` a second time with hostWithinDomain. That is load-bearing for its own callers,
// because Allow("example.com") is used across the codebase to mean the domain and its subdomains, and
// narrowing it there breaks the crawler and the detected-flow runner. But it means naming ONE host
// admits every sibling under its registrable domain, including hosts nobody has observed, and for a
// caller that is deciding whether to OFFER a host to a mutation tool that is the wrong default: the
// bypass tools send on the order of a thousand deliberately malformed requests per URL.
//
// So this is the same boundary, minus that one promotion. The rules still decide, the wildcard half (`domains`) is untouched so a Wildcard scope target is unaffected,
// and a nil receiver is refused rather than admitted, which is the opposite of Allows and is
// deliberate: a caller that reaches here without a boundary has not opted out of scoping, it has
// failed to establish one.
func (s *ScanScope) AllowsNarrow(address string) bool {
	return s != nil && s.decide(address, s.ownBoundaryNarrow).Allowed
}
