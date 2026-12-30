package utils

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// The adjacent hosts a manual crawl observed, and what the operator has decided about them.
//
// An adjacent host is any host other than the scope target's own that the application contacted
// while the operator was browsing it. Those are usually where the real API lives: in one recording
// of a single-page app the target host served static assets and every meaningful call went to
// mercury-dev-api.contoso.example and dev-partner-auth.contoso.example, on a different registrable domain entirely.
//
// "Adjacent" is not the same question as "out of scope", and neither is "recorded". The extension records
// the whole domain so that nothing has to be recorded twice, and one page loads from a dozen hosts. A host
// is in scope when the user opened a page there or allowed it. The others are listed and wait: no tool
// sends them anything until the user decides.

// The state of a host, for the lists the user decides in.
const (
	hostStateOwn          = "own"           // the target itself, with or without www
	hostStateVisited      = "visited"       // the user opened a page there while recording
	hostStateAllowed      = "allowed"       // allowed by hand
	hostStateWholeDomain  = "whole_domain"  // covered because the target includes its whole domain
	hostStateByRule       = "rule"          // a scope rule allows it
	hostStateSignIn       = "sign_in"       // for signing in only, never scanned
	hostStateOff          = "off"           // switched off by hand
	hostStateDenied       = "denied"        // a scope rule denies it
	hostStateOutsideRules = "outside_rules" // the allow rules decide, and none of them names it
	hostStateWaiting      = "waiting"       // found, and nobody decided yet
)

// HostState says why a host is in scope or not.
func (s *ScanScope) HostState(host string) string {
	host = strings.ToLower(strings.Trim(host, "."))
	verdict := s.Decide(host)
	if verdict.Allowed {
		byHand, named := s.extra[host]
		switch {
		case s.hasOwnAllowRules():
			return hostStateByRule
		case s.isOwnHost(host):
			return hostStateOwn
		case named && byHand:
			return hostStateAllowed
		case named:
			return hostStateVisited
		}
		return hostStateWholeDomain
	}
	switch {
	case s.IsAuthHost(host):
		return hostStateSignIn
	case verdict.Reason == "rule_deny" && verdict.Rule.From == fromHostList:
		return hostStateOff
	case verdict.Reason == "rule_deny":
		return hostStateDenied
	case s.HasAllowRules():
		return hostStateOutsideRules
	}
	return hostStateWaiting
}

type CrawlHost struct {
	Host      string `json:"host"`
	Requests  int    `json:"requests"`
	Endpoints int    `json:"endpoints"`
	IsDirect  bool   `json:"is_direct"`
	Scheme    string `json:"scheme"`
	// PagesOpened counts the pages the user opened there, as opposed to what other pages loaded from it.
	PagesOpened int `json:"pages_opened"`

	// InScope is what the scanner will actually do, and State why. Decided marks a host with an explicit
	// choice of the user.
	InScope bool   `json:"in_scope"`
	State   string `json:"state"`
	Decided bool   `json:"decided"`

	// AuthHost marks a host that may be used for signing in: reachable to establish or refresh a session
	// (an OAuth/SSO/token-mint host). It is independent of InScope: a first-party login host can be both.
	AuthHost   bool   `json:"auth_host"`
	AuthReason string `json:"auth_reason,omitempty"`

	// WithinTargetDomain marks hosts that are in scope without a decision about them.
	WithinTargetDomain bool `json:"within_target_domain"`
	// SameDomain marks the hosts of the target's own domain, in scope or not.
	SameDomain bool `json:"same_domain"`

	// Where a host that was never recorded was seen, and one address there.
	FoundBy []string `json:"found_by,omitempty"`
	Example string   `json:"example,omitempty"`

	// Set when a URL scope target already exists for this host, so the UI offers "open" rather
	// than "add" and a second click cannot create a duplicate.
	ExistingTargetID string `json:"existing_target_id,omitempty"`
}

// targetBoundary is what a URL target covers, in parts a screen can show.
type targetBoundary struct {
	Host    string `json:"host"`
	WWWHost string `json:"www_host,omitempty"`
	// OtherHosts are more addresses of the same server.
	OtherHosts  []string `json:"other_hosts,omitempty"`
	WholeDomain bool     `json:"whole_domain"`
	// Domain is what including the whole domain would open. Empty when there is nothing to include.
	Domain string `json:"domain,omitempty"`
	// RulesDecide is set when the target has allow rules. They replace the hosts and the domain.
	RulesDecide bool `json:"rules_decide"`
}

func (s *ScanScope) boundary() targetBoundary {
	domain := s.domain()
	return targetBoundary{Host: s.primary, WWWHost: s.twin, OtherHosts: s.others, WholeDomain: domain != "" && s.domains[domain],
		Domain: domain, RulesDecide: s.hasOwnAllowRules()}
}

// version changes whenever the boundary does, so the extension knows when to read it again.
func (s *ScanScope) version() string {
	allows, denies := s.rulesByLevel()
	var parts []string
	for i, level := range append(allows, denies) {
		for _, r := range level {
			parts = append(parts, fmt.Sprintf("%d%s", i, CanonicalScopeText(r)))
		}
	}
	for _, r := range s.rules {
		if r.Enabled && r.Effect == EffectAuth {
			parts = append(parts, fmt.Sprintf("%d%s", r.Level, CanonicalScopeText(r)))
		}
	}
	for h := range s.authHosts {
		parts = append(parts, "@"+h)
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:8])
}

// GetManualCrawlHosts lists the hosts of a URL target with their state. ?found=1 adds the hosts that were
// only seen in a link, an archive, a script or by the extension. That reads every found address, so it is
// not part of what a screen polls.
func GetManualCrawlHosts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	scopeTargetID := mux.Vars(r)["scope_target_id"]
	if scopeTargetID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_target", "scope_target_id is required")
		return
	}

	scope := LoadScanScope(scopeTargetID)
	if scope.refuseAll {
		writeJSONError(w, http.StatusInternalServerError, "scope_unreadable",
			"The scope of this target could not be read, so nothing is in scope until it can. The API log says why.")
		return
	}
	hosts, err := loadCrawlHosts(scopeTargetID, scope)
	if err == nil && r.URL.Query().Get("found") != "" {
		hosts, err = addFoundHosts(scopeTargetID, scope, hosts)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	adjacent, inScope, authHosts, waiting := 0, 0, 0, 0
	targets := visibleURLTargets(r.Context())
	for i, h := range hosts {
		hosts[i].ExistingTargetID = targets[h.Host]
		if !h.IsDirect {
			adjacent++
		}
		if h.InScope {
			inScope++
		}
		if h.AuthHost {
			authHosts++
		}
		// Third parties such as a font service are listed too, but nobody has to decide about them.
		if h.State == hostStateWaiting && h.SameDomain {
			waiting++
		}
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"hosts":           hosts,
		"total":           len(hosts),
		"adjacent_count":  adjacent,
		"in_scope_count":  inScope,
		"auth_host_count": authHosts,
		"waiting_count":   waiting,
		"scope":           scope.Describe(),
		"boundary":        scope.boundary(),
		"scope_version":   scope.version(),
	})
}

// addFoundHosts adds the hosts that no recording holds, with where they were seen.
func addFoundHosts(scopeTargetID string, scope *ScanScope, hosts []CrawlHost) ([]CrawlHost, error) {
	at := map[string]int{}
	for i, h := range hosts {
		at[h.Host] = i
	}
	add := func(host, source, example string, count int) {
		if !hostIsSyntacticallyValid(host) {
			return
		}
		i, known := at[host]
		if !known {
			i = len(hosts)
			at[host] = i
			hosts = append(hosts, scope.describeHost(CrawlHost{Host: host, Scheme: "https"}))
		}
		h := &hosts[i]
		h.FoundBy = append(h.FoundBy, source)
		if h.Example == "" && example != "" {
			h.Example = example
			if !known {
				h.Scheme, _, _ = strings.Cut(example, "://")
			}
		}
		if h.Requests == 0 {
			h.Endpoints += count
		}
	}

	rows, err := dbPool.Query(context.Background(), `
		SELECT capture_host(url), scan_type, count(DISTINCT url), min(url)
		  FROM discovered_endpoints
		 WHERE scope_target_id = $1 AND url ~* '^https?://' AND capture_host(url) <> ''
		 GROUP BY 1, 2 ORDER BY 1, 2`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to read found hosts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var host, source, example string
		var count int
		if err := rows.Scan(&host, &source, &count, &example); err != nil {
			return nil, err
		}
		add(host, source, example, count)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	seen, err := dbPool.Query(context.Background(), `
		SELECT lower(o.host), sum(o.requests::numeric)::bigint
		  FROM manual_crawl_sessions s,
		       jsonb_each_text(COALESCE(NULLIF(s.observed_out_of_scope, 'null'), '{}')) o(host, requests)
		 WHERE s.scope_target_id = $1 AND o.requests ~ '^[0-9]+$'
		 GROUP BY 1 ORDER BY 2 DESC`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to read the hosts the extension left out: %w", err)
	}
	defer seen.Close()
	for seen.Next() {
		var host string
		var requests int64
		if err := seen.Scan(&host, &requests); err != nil {
			return nil, err
		}
		add(host, "extension", "", 0)
	}
	return hosts, seen.Err()
}

// describeHost fills in what the scope says about a host.
func (s *ScanScope) describeHost(h CrawlHost) CrawlHost {
	h.State = s.HostState(h.Host)
	h.InScope = s.Allows(h.Host)
	h.WithinTargetDomain = h.State == hostStateOwn || h.State == hostStateWholeDomain
	h.AuthHost = s.IsAuthHost(h.Host)
	domain := s.domain()
	h.SameDomain = s.isOwnHost(h.Host) || domain != "" && hostWithinDomain(h.Host, domain)
	return h
}

func loadCrawlHosts(scopeTargetID string, scope *ScanScope) ([]CrawlHost, error) {
	ctx := context.Background()

	rows, err := dbPool.Query(ctx, `
		SELECT capture_host(url) AS host,
		       count(*) AS requests,
		       count(DISTINCT (endpoint, method)) AS endpoints,
		       bool_or(COALESCE(is_direct, false)) AS is_direct,
		       count(*) FILTER (WHERE page_opened) AS pages_opened,
		       bool_or(url LIKE 'https://%') AS has_https
		FROM manual_crawl_captures
		WHERE scope_target_id = $1 AND capture_host(url) <> ''
		GROUP BY 1
		ORDER BY 2 DESC`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to read crawl hosts: %w", err)
	}
	defer rows.Close()

	out := []CrawlHost{} // a list also when it is empty: the screens and the extension walk it
	for rows.Next() {
		var h CrawlHost
		var hasHTTPS bool
		if err := rows.Scan(&h.Host, &h.Requests, &h.Endpoints, &h.IsDirect, &h.PagesOpened, &hasHTTPS); err != nil {
			return nil, err
		}
		h.Scheme = "http"
		if hasHTTPS {
			h.Scheme = "https"
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Hosts with a decision that the crawl never saw still belong in the list, otherwise it would show a
	// boundary narrower than the one the scanner enforces.
	decided := map[string]string{}
	dr, err := dbPool.Query(ctx, `
		SELECT lower(host), COALESCE(auth_reason, '') FROM scope_target_scope_hosts
		 WHERE scope_target_id = $1 ORDER BY 1`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to read the decisions about hosts: %w", err)
	}
	defer dr.Close()
	seen := map[string]bool{}
	for _, h := range out {
		seen[h.Host] = true
	}
	for dr.Next() {
		var host, reason string
		if err := dr.Scan(&host, &reason); err != nil {
			return nil, err
		}
		decided[host] = reason
		if !seen[host] {
			out = append(out, CrawlHost{Host: host, Scheme: "https"})
		}
	}
	if err := dr.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		h := scope.describeHost(out[i])
		h.AuthReason, h.Decided = decided[h.Host]
		h.IsDirect = h.IsDirect || h.Host == scope.twin || slices.Contains(scope.others, h.Host)
		out[i] = h
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsDirect != out[j].IsDirect {
			return out[i].IsDirect // the target's own host first
		}
		return out[i].Requests > out[j].Requests
	})
	return out, nil
}

// visibleURLTargets maps host to scope target id for every URL target the caller can see. One that is
// hidden from the caller stays out: its id, or a refusal to add the host, would reveal it.
func visibleURLTargets(ctx context.Context) map[string]string {
	out := map[string]string{}
	allowed, err := AccessibleScopeTargetIDSet(ctx, AuthUserFromContext(ctx))
	if err != nil {
		return out
	}
	rows, err := dbPool.Query(ctx,
		`SELECT id, scope_target, other_hosts FROM scope_targets WHERE type = 'URL' ORDER BY created_at DESC`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, target string
		var others []string
		if rows.Scan(&id, &target, &others) != nil || (allowed != nil && !allowed[id]) {
			continue
		}
		if h := hostFromScopeTarget(target); h != "" {
			out[h] = id
		}
		for _, h := range others {
			if out[h] == "" {
				out[h] = id
			}
		}
	}
	return out
}

func hostFromScopeTarget(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

type crawlHostScopeRequest struct {
	Hosts      []string `json:"hosts"`
	InScope    *bool    `json:"in_scope"`
	Note       string   `json:"note"`
	AuthHost   *bool    `json:"auth_host"`
	AuthReason string   `json:"auth_reason"`
	// Clear forgets the decision, so the host waits again, or is in scope because the user opened it.
	Clear bool `json:"clear"`
	// ConfirmHosts is how an assistant says that the user agreed to these hosts.
	ConfirmHosts []string `json:"confirm_hosts"`
}

type hostOutcome struct {
	Host    string `json:"host"`
	State   string `json:"state"`
	InScope bool   `json:"in_scope"`
	// Reason says why the host is still out of scope.
	Reason string `json:"reason,omitempty"`
}

// SetManualCrawlHostScope records whether the framework may send requests to these hosts (in_scope)
// and/or whether they are auth hosts (auth_host): reachable to establish or refresh a session but
// never scanned. The two flags are independent and set independently, so "add as auth host" never
// changes in_scope and an in-scope/out-of-scope decision never changes the auth classification.
//
// Writes a row either way rather than deleting on exclude, so "the operator decided no" and "the
// operator has not looked at it" stay distinguishable. clear deletes it.
//
// PARTIAL UPDATE: an unspecified field is left as it was, so a call that sets only auth_host cannot wipe
// a prior in_scope decision and a call that sets only in_scope cannot wipe an auth classification. For a
// host without a row, a call that sets only auth_host keeps what holds now: it never opens the host.
//
// The answer says what holds after the call for each host, because a scope rule or an exclusion further up
// can still keep a host out.
func SetManualCrawlHostScope(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	scopeTargetID := mux.Vars(r)["scope_target_id"]

	var req crawlHostScopeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "Invalid request body")
		return
	}
	if len(req.Hosts) == 0 {
		writeJSONError(w, http.StatusBadRequest, "missing_hosts", "`hosts` is required")
		return
	}
	if req.InScope == nil && req.AuthHost == nil && !req.Clear {
		writeJSONError(w, http.StatusBadRequest, "nothing_to_set",
			"Provide in_scope, auth_host or clear. A call that sets none of them would change nothing.")
		return
	}

	scope := LoadScanScope(scopeTargetID)
	var hosts, opens []string
	notAccepted := []string{}
	for _, raw := range req.Hosts {
		host := normalizeScopeHost(raw)
		if host == "" && scope.isOwnHost(strings.ToLower(strings.TrimSpace(raw))) {
			host = strings.ToLower(strings.TrimSpace(raw)) // localhost has no dot
		}
		switch {
		case strings.HasPrefix(strings.TrimSpace(raw), "*."):
			writeJSONError(w, http.StatusBadRequest, "one_host_at_a_time",
				"This list takes one host at a time. To cover every host of the domain, include the whole domain "+
					"in the scope rules of the target.")
			return
		case host == "":
			notAccepted = append(notAccepted, raw)
			continue
		case host == scope.primary && req.InScope != nil && !*req.InScope && (req.AuthHost == nil || !*req.AuthHost):
			writeJSONError(w, http.StatusBadRequest, "own_host",
				host+" is the target itself. Delete the target if you no longer test it.")
			return
		}
		hosts = append(hosts, host)
		allowed := scope.Allows(host)
		if req.InScope != nil && *req.InScope && !allowed || req.Clear && scope.HostState(host) == hostStateOff ||
			req.AuthHost != nil && *req.AuthHost && !allowed && !scope.IsAuthHost(host) {
			opens = append(opens, host)
		}
	}
	if fromAssistant(r.Context()) && !containsAll(req.ConfirmHosts, opens) {
		askTheUserFirst(w, "This lets tools send requests to "+strings.Join(opens, ", ")+".", "confirm_hosts", opens)
		return
	}

	// A reason travels with an auth classification so a later operator can see why refresh may reach a
	// host every scanner refuses. It is NOT hard-refused when blank, because that would break the
	// one-click classify the UI is built around; a sensible default is stored instead. The reason is
	// only written when the host is being marked an auth host, so toggling scope never disturbs it.
	var authReasonArg interface{}
	if req.AuthHost != nil && *req.AuthHost {
		reason := strings.TrimSpace(req.AuthReason)
		if reason == "" {
			reason = "classified as an auth host by the operator"
		}
		authReasonArg = reason
	}
	source := "manual_crawl"
	if fromAssistant(r.Context()) {
		source = "assistant"
	}

	for _, host := range hosts {
		var err error
		if req.Clear {
			_, err = dbPool.Exec(context.Background(),
				`DELETE FROM scope_target_scope_hosts WHERE scope_target_id = $1 AND lower(host) = $2`, scopeTargetID, host)
		} else {
			inScope := req.InScope
			if scope.isOwnHost(host) && req.AuthHost != nil && *req.AuthHost {
				inScope = nil // signing in on the target itself says nothing against testing it
			}
			_, err = dbPool.Exec(context.Background(), `
				INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, auth_host, source, note, auth_reason)
				VALUES ($1, $2, COALESCE($3::boolean, $4::boolean), COALESCE($5::boolean, FALSE), $6, $7, $8)
				ON CONFLICT (scope_target_id, host)
				DO UPDATE SET
				  in_scope    = COALESCE($3, scope_target_scope_hosts.in_scope),
				  auth_host   = COALESCE($5, scope_target_scope_hosts.auth_host),
				  note        = COALESCE($7, scope_target_scope_hosts.note),
				  auth_reason = COALESCE($8, scope_target_scope_hosts.auth_reason)`,
				scopeTargetID, host, inScope, scope.Allows(host), req.AuthHost, source, nullIfEmpty(req.Note), authReasonArg)
		}
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
	}

	scope = LoadScanScope(scopeTargetID)
	outcomes := make([]hostOutcome, 0, len(hosts))
	for _, host := range hosts {
		outcomes = append(outcomes, hostOutcome{Host: host, State: scope.HostState(host), InScope: scope.Allows(host),
			Reason: scope.WhyNot(host)})
	}
	resp := map[string]interface{}{
		"updated":       len(hosts),
		"hosts":         outcomes,
		"not_accepted":  notAccepted,
		"scope":         scope.Describe(),
		"scope_version": scope.version(),
	}
	if req.InScope != nil {
		resp["in_scope"] = *req.InScope
	}
	if req.AuthHost != nil {
		resp["auth_host"] = *req.AuthHost
	}
	json.NewEncoder(w).Encode(resp)
}

// fromAssistant reports whether an AI assistant made this request.
func fromAssistant(ctx context.Context) bool {
	user := AuthUserFromContext(ctx)
	return user != nil && user.AuthMethod == "token" && user.TokenClientType == "mcp"
}

// askTheUserFirst answers an assistant that would widen the scope. The server cannot see whether a person
// agreed, so it has the assistant name exactly what it was given a yes for.
func askTheUserFirst(w http.ResponseWriter, what, field string, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusPreconditionRequired)
	json.NewEncoder(w).Encode(map[string]any{
		"error": "ask_the_user",
		"message": what + " Nothing has been changed. Tell the user what it opens and wait for a yes. Then send the " +
			"same call again with " + field + ".",
		"confirm": map[string]any{field: value},
	})
}

func containsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.ContainsFunc(have, func(h string) bool { return strings.EqualFold(strings.TrimSpace(h), w) }) {
			return false
		}
	}
	return true
}

// PromoteManualCrawlHosts creates a URL scope target for each host so it can be worked in its own
// right. That says nothing about the target it was seen from: whether its tools may reach the host is a
// decision of its own. A host that is excluded there is not added either.
//
// Skips hosts that already have a target instead of erroring on the batch: the "add all" button is
// the normal way to use this, and a run that refuses everything because one host was already added
// would be useless.
func PromoteManualCrawlHosts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	ctx := r.Context()
	scopeTargetID := mux.Vars(r)["scope_target_id"]

	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "Invalid request body")
		return
	}
	if len(req.Hosts) == 0 {
		writeJSONError(w, http.StatusBadRequest, "missing_hosts", "`hosts` is required")
		return
	}

	scope := LoadScanScope(scopeTargetID)
	observed := map[string]string{}
	if hosts, err := loadCrawlHosts(scopeTargetID, scope); err == nil {
		for _, h := range hosts {
			observed[h.Host] = h.Scheme
		}
	}

	// The new targets are as visible as the one the hosts were seen from, or a restricted target's
	// hosts would show up in everyone's list. They also belong below the same Wildcard, so its rules hold
	// for them.
	var visibility, parentID, parentDomain string
	if err := dbPool.QueryRow(ctx, `
		SELECT COALESCE(t.visibility, 'workspace'), COALESCE(p.id::text, ''), COALESCE(p.scope_target, '')
		  FROM scope_targets t LEFT JOIN scope_targets p ON p.id = t.parent_id AND p.type = 'Wildcard'
		 WHERE t.id = $1`, scopeTargetID).Scan(&visibility, &parentID, &parentDomain); err != nil {
		log.Printf("[CRAWL-HOSTS] read target %s: %v", scopeTargetID, err)
		writeJSONError(w, http.StatusInternalServerError, "internal_error", "Could not read this target. Try again.")
		return
	}
	user := AuthUserFromContext(ctx)
	createdBy := ""
	if user != nil {
		createdBy = user.ID
	}

	existing := visibleURLTargets(ctx)
	created := []string{}
	skipped := []string{}
	failed := map[string]string{}

	for _, raw := range req.Hosts {
		host := normalizeScopeHost(raw)
		if host == "" {
			failed[raw] = "This is not a host name."
			continue
		}
		if _, ok := existing[host]; ok {
			skipped = append(skipped, host)
			continue
		}
		if state := scope.HostState(host); state == hostStateOff || state == hostStateDenied {
			failed[host] = "It is excluded: " + scope.WhyNot(host) + "."
			continue
		}

		scheme := observed[host]
		if scheme == "" {
			scheme = "https"
		}
		target, err := NormalizeScopeTargetValue("URL", scheme+"://"+host)
		if err != nil {
			failed[host] = err.Error()
			continue
		}

		below := ""
		if parentID != "" && hostWithinDomain(host, strings.TrimPrefix(strings.ToLower(parentDomain), "*.")) {
			below = parentID
		}
		newID, exists, err := insertScopeTarget(ctx, user, newScopeTarget{
			Type:       "URL",
			Mode:       "Passive",
			ParentID:   below,
			Value:      target,
			Visibility: visibility,
			CreatedBy:  createdBy,
			AccessFrom: scopeTargetID,
		})
		if err != nil {
			log.Printf("[CRAWL-HOSTS] add %s: %v", target, err)
			failed[host] = "Could not be added. Try again."
			continue
		}
		if exists {
			skipped = append(skipped, host)
			continue
		}
		existing[host] = newID
		created = append(created, target)
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"created":       created,
		"created_count": len(created),
		"skipped":       skipped,
		"failed":        failed,
		"scope":         scope.Describe(),
	})
}

// normalizeScopeHost accepts what the UI and an MCP caller each naturally send: a bare host or a full URL.
func normalizeScopeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "*.")
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil || !hostIsSyntacticallyValid(u.Hostname()) {
			return ""
		}
		return u.Hostname()
	}
	// Trim a port or a stray path if one came through.
	h = strings.TrimSuffix(h, ".")
	if i := strings.IndexAny(h, "/:"); i >= 0 {
		h = h[:i]
	}
	if !strings.Contains(h, ".") || !hostIsSyntacticallyValid(h) {
		return ""
	}
	return h
}

func nullIfEmpty(s string) interface{} {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

// PurgeOutOfScopeCaptures deletes the manual-crawl captures (and their consolidated endpoints) for
// hosts that were excluded: by a deny rule, in the host list, or because allow rules name other hosts. A
// host that only waits for a decision, or that is there for signing in, keeps its recordings. It is the
// non-destructive counterpart to deleting the whole scope target: the target, its scope rules, its notes
// and every other capture survive. What is excluded is decided by the framework's own LoadScanScope(), never by a guess or a hand-written host list that could drift from
// the real boundary. A URL goes only when its host and the URL itself are both refused: an allow rule
// for app.example.com/shop does not open the host, but what was recorded below /shop is in scope.
//
// dry_run (the DEFAULT when the field is omitted) reports what WOULD be deleted and touches nothing,
// so the operator sees the hosts and row counts before committing. Two guards make a mistaken
// delete-everything impossible: a target whose boundary could not be established is refused outright
// (LoadScanScope refuses all, so every capture would read as out of scope), and a real delete is
// refused when the boundary admits NONE of the captured hosts (all rules disabled, or all denies) -
// a 100%-purge is a misconfigured boundary, not a legitimate cleanup.
func PurgeOutOfScopeCaptures(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	scopeTargetID := mux.Vars(r)["scope_target_id"]
	if scopeTargetID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_target", "scope_target_id is required")
		return
	}

	var req struct {
		DryRun *bool `json:"dry_run"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}

	scope := LoadScanScope(scopeTargetID)
	if scope.RefusesAll() {
		writeJSONError(w, http.StatusBadRequest, "no_boundary",
			"This target has no usable scope boundary, so every capture would count as out of scope. "+
				"Set the target's scope (its host, or scope rules) before purging.")
		return
	}

	rows, err := dbPool.Query(context.Background(), `
		SELECT capture_host(url), url, count(*)
		FROM manual_crawl_captures
		WHERE scope_target_id = $1 AND capture_host(url) <> ''
		GROUP BY 1, 2`, scopeTargetID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	type hostCount struct {
		Host     string `json:"host"`
		Captures int    `json:"captures"`
	}
	var outOfScope []hostCount
	var outURLs []string
	perHost := map[string]int{}
	totalCaptures := 0
	inScopeURLs := 0
	for rows.Next() {
		var h, u string
		var c int
		if rows.Scan(&h, &u, &c) != nil {
			continue
		}
		if !scope.excludes(h) || !scope.excludes(u) {
			inScopeURLs++
			continue
		}
		perHost[strings.ToLower(h)] += c
		outURLs = append(outURLs, u)
		totalCaptures += c
	}
	for h, c := range perHost {
		outOfScope = append(outOfScope, hostCount{Host: h, Captures: c})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	sort.Slice(outOfScope, func(i, j int) bool { return outOfScope[i].Captures > outOfScope[j].Captures })

	if dryRun || len(outURLs) == 0 {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"dry_run":            dryRun,
			"boundary":           scope.Describe(),
			"out_of_scope_hosts": outOfScope,
			"host_count":         len(outOfScope),
			"captures_to_delete": totalCaptures,
			"deleted_captures":   0,
			"deleted_endpoints":  0,
		})
		return
	}

	// Second guard: refuse a purge that would take every capture. That is not a cleanup, it is
	// a boundary that admits nothing (all rules disabled, or all denies), and deleting the whole
	// corpus over a misconfiguration is exactly the destructive outcome this feature exists to avoid.
	if inScopeURLs == 0 {
		writeJSONError(w, http.StatusBadRequest, "boundary_admits_nothing",
			fmt.Sprintf("No captured host is inside the current scope (%s), so this would delete every "+
				"capture. Nothing was deleted. Check the scope rules first. They may all be off or all "+
				"set to deny.", scope.Describe()))
		return
	}

	capTag, err := dbPool.Exec(context.Background(), `
		DELETE FROM manual_crawl_captures
		WHERE scope_target_id = $1 AND url = ANY($2)`, scopeTargetID, outURLs)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	// The derived surface of the same hosts, by the same rule. Scope already keeps these out of every
	// scan, so removing them changes nothing about what is tested; it only keeps the Endpoints view
	// honest. Parameters cascade on endpoint_id.
	outHosts := make([]string, 0, len(perHost))
	for h := range perHost {
		outHosts = append(outHosts, h)
	}
	sort.Strings(outHosts)
	deletedEndpoints, epErr := purgeEndpointsOutOfScope(scopeTargetID, scope, outHosts)
	if epErr != nil {
		log.Printf("[SCOPE] target %s: purged captures but consolidated-endpoint cleanup failed: %v", scopeTargetID, epErr)
	}

	log.Printf("[SCOPE] target %s: purged %d out-of-scope capture(s) across %d host(s): %v",
		scopeTargetID, capTag.RowsAffected(), len(outHosts), outHosts)

	json.NewEncoder(w).Encode(map[string]interface{}{
		"dry_run":            false,
		"boundary":           scope.Describe(),
		"out_of_scope_hosts": outOfScope,
		"host_count":         len(outOfScope),
		"deleted_captures":   capTag.RowsAffected(),
		"deleted_endpoints":  deletedEndpoints,
	})
}

// excludes reports whether somebody decided against an address, as opposed to nobody having decided yet.
func (s *ScanScope) excludes(address string) bool {
	verdict := s.Decide(address)
	return !verdict.Allowed && (verdict.Reason == "rule_deny" || s.HasAllowRules()) && !s.IsAuthHost(address)
}

// purgeEndpointsOutOfScope deletes the consolidated endpoints on these hosts that the scope excludes.
func purgeEndpointsOutOfScope(scopeTargetID string, scope *ScanScope, hosts []string) (int64, error) {
	rows, err := dbPool.Query(context.Background(), `
		SELECT DISTINCT url FROM consolidated_url_endpoints
		WHERE scope_target_id = $1 AND lower(capture_host(url)) = ANY($2)`, scopeTargetID, hosts)
	if err != nil {
		return 0, err
	}
	urls, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	refused := slices.DeleteFunc(urls, func(u string) bool { return !scope.excludes(u) })
	tag, err := dbPool.Exec(context.Background(), `
		DELETE FROM consolidated_url_endpoints WHERE scope_target_id = $1 AND url = ANY($2)`, scopeTargetID, refused)
	return tag.RowsAffected(), err
}
