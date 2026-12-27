package utils

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"sort"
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

	// Set when the boundary could not be established at all. Refusing everything is the safe
	// failure: a scan that measures nothing is recoverable, unauthorized traffic is not.
	refuseAll bool

	// Authored pattern rules. When non-empty these REPLACE the three fields above as the boundary,
	// rather than adding to them, so a deny cannot be overridden by a legacy list.
	rules []ScopeRule

	// Hosts the operator classified as auth hosts: reachable to establish or refresh a session, never
	// scanned. Consulted ONLY by AllowsForAuth, never by Allows, so it can never widen the scan
	// boundary - it can only add these hosts to what the automated refresh guards may reach.
	authHosts map[string]bool

	mu      sync.Mutex
	refused map[string]int
}

// ErrOutOfScope is returned rather than silently succeeding, so a call site that reaches for a host
// it should not have is a visible failure rather than quiet unauthorized traffic.
var ErrOutOfScope = fmt.Errorf("scanHTTP: host is outside the scope of this target")

// LoadScanScope builds the boundary for a scope target.
func LoadScanScope(scopeTargetID string) *ScanScope {
	host := scopeTargetHost(scopeTargetID)
	if host == "" {
		// No host means no boundary can be established. Refusing everything is the safe failure:
		// a run that measures nothing is recoverable, unauthorized traffic is not.
		return newScanScope("", nil, nil)
	}

	crawled := InScopeCrawlHosts(scopeTargetID)

	rules, err := LoadScopeRules(scopeTargetID)
	if err != nil {
		// A target whose rules will not compile is refused entirely rather than silently falling
		// back to the wider legacy boundary. Falling back is the failure mode where an operator
		// writes a deny, it fails to load, and traffic goes out anyway.
		log.Printf("[SCOPE] target %s: rules failed to load, refusing everything: %v", scopeTargetID, err)
		return &ScanScope{
			domains: map[string]bool{}, extra: map[string]bool{}, refused: map[string]int{},
			refuseAll: true,
		}
	}
	s := newScanScope(host, crawled, rules)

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

// newScanScope assembles the boundary from inputs already read, and is where the ORDER of assembly
// lives. Split out from LoadScanScope so the boundary can be constructed in a test without a
// database: anything that judges scope against a real target must be testable against the same code
// the scanner runs, not against a re-implementation of it.
func newScanScope(primaryHost string, crawlHosts []string, rules []ScopeRule) *ScanScope {
	s := &ScanScope{
		domains: map[string]bool{},
		extra:   map[string]bool{},
		refused: map[string]int{},
	}
	primaryHost = strings.ToLower(strings.Trim(strings.TrimSpace(primaryHost), "."))
	if primaryHost == "" {
		return s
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
		if h == "" || s.Allows(h) {
			continue
		}
		s.extra[h] = true
	}

	// Assign authored rules LAST, after the legacy boundary is fully built, because Allows() above
	// must still be answering with the legacy logic while that boundary is being assembled.
	// Assigning s.rules earlier would make those calls consult a half-built ruleset.
	if len(rules) > 0 {
		s.rules = rules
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

// Allows reports whether this scan may send a request to host.
func (s *ScanScope) Allows(host string) bool {
	if s == nil {
		return true // an unscoped client is the pre-existing behaviour for callers that opt out
	}
	if s.refuseAll {
		return false
	}

	// Authored rules, when there are any, are the WHOLE boundary. Neither the host lists below nor
	// the crawl's observed hosts are admitted alongside them.
	//
	// That is a deliberate narrowing and it is the point: a deny is meaningless if some other list
	// can still allow past it. An operator who authors rules is taking control of the boundary, and
	// coverage they lose is visible before they commit, because the preview endpoint reports
	// newly_denied for exactly this.
	//
	// A target with no authored rules never reaches this branch, so its behaviour is byte-for-byte
	// what it was before rules existed.
	if len(s.rules) > 0 {
		auth, ok := NormalizeAuthority(host, "")
		return DecideScope(s.rules, auth, ok, ScopeDecisionInput{}).Allowed
	}

	host = strings.ToLower(strings.Trim(host, "."))
	if host == "" {
		return false
	}
	if host == s.primary {
		return true
	}
	if s.extra[host] {
		return true
	}
	for d := range s.domains {
		if hostWithinDomain(host, d) {
			return true
		}
	}
	for d := range s.extra {
		if hostWithinDomain(host, d) {
			return true
		}
	}
	return false
}

// AllowsURL is the form the call sites want.
func (s *ScanScope) AllowsURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return s.Allows(u.Hostname())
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
func (s *ScanScope) AllowsForAuth(host string) bool {
	if s == nil {
		return true
	}
	if s.IsAuthHost(host) {
		return true
	}
	return s.Allows(host)
}

// SuffixesByEffect returns the concrete host suffixes a durable session keeper may let its headless
// browser reach, split into the IN-SCOPE (allow) side and the AUTH-only side. The keeper's egress
// allowlist is the union of the two (fail-closed: anything matching neither is aborted); the
// attribution header is attached only on the in-scope side, never to an auth host, because the keeper
// is "using" the IdP, not testing it.
//
// allow = the scope target's own host and domains, operator-named in-scope hosts, and the host-shaped
// values of enabled ALLOW rules (host/subtree/subdomains kinds). auth = the host-shaped values of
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
	if s.primary != "" {
		allowSet[s.primary] = true
	}
	for d := range s.domains {
		allowSet[d] = true
	}
	for d := range s.extra {
		allowSet[d] = true
	}
	for _, r := range s.rules {
		if !r.Enabled || r.Value == "" {
			continue
		}
		if r.Kind != KindHost && r.Kind != KindSubtree && r.Kind != KindSubdomains {
			continue
		}
		switch r.Effect {
		case EffectAllow:
			allowSet[strings.ToLower(r.Value)] = true
		case EffectAuth:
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
func (s *ScanScope) IsAuthHost(host string) bool {
	if s == nil {
		return false
	}
	// The per-host auth_host flag (set from the popup) and an auth-effect scope rule are the two ways
	// a host becomes an auth host; either one admits it for refresh. Authored rules are consulted the
	// same way Allows consults them, so the two answers come from the same evaluator on the same rules.
	if IsAuthFlowHost(s.authHosts, host) {
		return true
	}
	if len(s.rules) > 0 {
		if auth, ok := NormalizeAuthority(host, ""); ok {
			return DecideScope(s.rules, auth, ok, ScopeDecisionInput{}).Auth
		}
	}
	return false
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
// AUTHORED RULES ARE RENDERED FIRST AND ALONE when there are any, because that is what Allows()
// actually decides on: rules REPLACE primary/domains/extra rather than adding to them (see the
// struct comment on the rules field, and the early return in Allows). Rendering the replaced fields
// while the rules are the live boundary describes a boundary that is not in force.
//
// That is not cosmetic. Active flow detection puts this string in front of the operator as the
// `scope_boundary` of a DRY RUN they are about to approve, next to the list of endpoints the run
// would request. On a real target here, one authored rule (~wingtip, blast wide) admits
// account.wingtip-staging.example, while the old rendering claimed the boundary was "*.wingtip.example,
// app.wingtip.example". An operator reconciling that list against that boundary sees a scanner
// apparently escaping scope and stops trusting the one control that matters, or - worse - assumes
// the narrower string is real and approves a run wider than they believe.
func (s *ScanScope) Describe() string {
	if s == nil {
		return "unrestricted"
	}
	if len(s.rules) > 0 {
		// Only ENABLED rules, because DecideScope skips the rest. Listing a disabled rule here would
		// be the same defect this branch exists to fix, one level down.
		texts := make([]string, 0, len(s.rules))
		for _, r := range s.rules {
			if r.Enabled {
				texts = append(texts, CanonicalScopeText(r))
			}
		}
		if len(texts) == 0 {
			// Rules exist but every one is switched off. Allows() still takes the rules branch and
			// DecideScope matches nothing, so the boundary really is empty - which is worth saying
			// out loud rather than falling through to a legacy list that is no longer consulted.
			return "nothing (every authored scope rule is disabled)"
		}
		sort.Strings(texts)
		return "authored scope rules: " + strings.Join(texts, ", ")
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
	if len(parts) == 0 {
		return "nothing (no host could be determined for this scope target)"
	}
	return strings.Join(parts, ", ")
}

// InScopeHostSQL is the predicate that keeps out-of-scope rows out of a work queue.
//
// It is a fragment rather than a helper call so the queue and the counts that describe it cannot
// disagree, which is the same reason InvestigationEligibility is a const.
func (s *ScanScope) InScopeHostSQL(column string) string {
	if s == nil || s.primary == "" {
		return "TRUE"
	}
	var conds []string
	add := func(d string) {
		d = strings.ReplaceAll(d, "'", "''")
		conds = append(conds,
			fmt.Sprintf("lower(%s) = '%s'", column, d),
			fmt.Sprintf("lower(%s) LIKE '%%.%s'", column, d))
	}
	add(s.primary)
	for d := range s.domains {
		add(d)
	}
	for d := range s.extra {
		add(d)
	}
	return "(" + strings.Join(conds, " OR ") + ")"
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
// So this is the same boundary, minus that one promotion. Authored rules still decide on their own
// when present, the wildcard half (`domains`) is untouched so a Wildcard scope target is unaffected,
// and a nil receiver is refused rather than admitted, which is the opposite of Allows and is
// deliberate: a caller that reaches here without a boundary has not opted out of scoping, it has
// failed to establish one.
func (s *ScanScope) AllowsNarrow(host string) bool {
	if s == nil || s.refuseAll {
		return false
	}
	if len(s.rules) > 0 {
		auth, ok := NormalizeAuthority(host, "")
		return DecideScope(s.rules, auth, ok, ScopeDecisionInput{}).Allowed
	}
	host = strings.ToLower(strings.Trim(host, "."))
	if host == "" {
		return false
	}
	if host == s.primary || s.extra[host] {
		return true
	}
	for d := range s.domains {
		if hostWithinDomain(host, d) {
			return true
		}
	}
	return false
}
