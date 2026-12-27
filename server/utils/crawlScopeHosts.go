package utils

import (
	"context"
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
// "Adjacent" is not the same question as "out of scope", and conflating them is what made this
// confusing. is_direct on a capture means "not the target's own host", so api.dev.fabrikam.example is
// adjacent while already being inside the target's registrable domain and therefore always in
// scope. The two flags answer different questions and both are reported here.

type CrawlHost struct {
	Host      string `json:"host"`
	Requests  int    `json:"requests"`
	Endpoints int    `json:"endpoints"`
	IsDirect  bool   `json:"is_direct"`
	Scheme    string `json:"scheme"`

	// InScope is what the scanner will actually do. Decided distinguishes an operator's explicit
	// choice from the default, so the UI can show which hosts were deliberately set rather than
	// implying every one of them was reviewed.
	InScope bool `json:"in_scope"`
	Decided bool `json:"decided"`

	// AuthHost marks a host classified as an auth host: reachable to establish or refresh a session
	// (an OAuth/SSO/token-mint host) but NEVER scanned. It is independent of InScope, so the UI can
	// render all four states: a normal scanned host (in_scope, not auth), an auth-only host
	// (auth, not in_scope: the scanner refuses it, refresh may reach it), a dual-role first-party SSO
	// host (both), and an out-of-scope host (neither). AuthReason records why, for the handover.
	AuthHost   bool   `json:"auth_host"`
	AuthReason string `json:"auth_reason,omitempty"`

	// WithinTargetDomain marks hosts that are in scope regardless of any decision here, because
	// they sit inside the scope target's own registrable domain.
	WithinTargetDomain bool `json:"within_target_domain"`

	// Set when a URL scope target already exists for this host, so the UI offers "open" rather
	// than "add" and a second click cannot create a duplicate.
	ExistingTargetID string `json:"existing_target_id,omitempty"`
}

// GetManualCrawlHosts lists every host this target's crawl observed, with its scope decision.
func GetManualCrawlHosts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	scopeTargetID := mux.Vars(r)["scope_target_id"]
	if scopeTargetID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_target", "scope_target_id is required")
		return
	}

	hosts, err := loadCrawlHosts(scopeTargetID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}

	adjacent := 0
	inScope := 0
	authHosts := 0
	targets := visibleURLTargets(r.Context())
	for i, h := range hosts {
		hosts[i].ExistingTargetID = targets[h.Host]
		if !h.IsDirect {
			adjacent++
		}
		if h.InScope || h.WithinTargetDomain {
			inScope++
		}
		if h.AuthHost {
			authHosts++
		}
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"hosts":           hosts,
		"total":           len(hosts),
		"adjacent_count":  adjacent,
		"in_scope_count":  inScope,
		"auth_host_count": authHosts,
		"scope":           LoadScanScope(scopeTargetID).Describe(),
	})
}

func loadCrawlHosts(scopeTargetID string) ([]CrawlHost, error) {
	ctx := context.Background()

	rows, err := dbPool.Query(ctx, `
		SELECT capture_host(url) AS host,
		       count(*) AS requests,
		       count(DISTINCT (endpoint, method)) AS endpoints,
		       bool_or(COALESCE(is_direct, false)) AS is_direct,
		       bool_or(url LIKE 'https://%') AS has_https
		FROM manual_crawl_captures
		WHERE scope_target_id = $1 AND capture_host(url) <> ''
		GROUP BY 1
		ORDER BY 2 DESC`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to read crawl hosts: %w", err)
	}
	defer rows.Close()

	var out []CrawlHost
	for rows.Next() {
		var h CrawlHost
		var hasHTTPS bool
		if rows.Scan(&h.Host, &h.Requests, &h.Endpoints, &h.IsDirect, &hasHTTPS) != nil {
			continue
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

	// Explicit decisions override the default in either direction. auth_host and auth_reason are read
	// alongside in_scope so the modal can render the auth classification next to the scan decision.
	decided := map[string]bool{}
	authHostOf := map[string]bool{}
	authReasonOf := map[string]string{}
	if dr, err := dbPool.Query(ctx,
		`SELECT lower(host), in_scope, COALESCE(auth_host, false), COALESCE(auth_reason, '')
		   FROM scope_target_scope_hosts WHERE scope_target_id = $1`,
		scopeTargetID); err == nil {
		for dr.Next() {
			var host, reason string
			var in, auth bool
			if dr.Scan(&host, &in, &auth, &reason) == nil {
				decided[host] = in
				authHostOf[host] = auth
				authReasonOf[host] = reason
			}
		}
		dr.Close()
	}

	// Hosts the operator named that the crawl never saw still belong in the list, otherwise the
	// modal would show a boundary narrower than the one the scanner enforces. An auth-only host (an
	// OAuth/SSO host the extension observed but did not capture) lives here: it has a decision row but
	// no capture, so it is added from the decided set rather than from the crawl.
	seen := map[string]bool{}
	for _, h := range out {
		seen[h.Host] = true
	}
	for host, in := range decided {
		if !seen[host] {
			out = append(out, CrawlHost{Host: host, Scheme: "https", InScope: in,
				AuthHost: authHostOf[host], AuthReason: authReasonOf[host]})
		}
	}

	primary := strings.ToLower(scopeTargetHost(scopeTargetID))
	primaryDomain := RegistrableDomain(primary)

	for i := range out {
		h := &out[i]
		if in, ok := decided[h.Host]; ok {
			h.InScope, h.Decided = in, true
		} else {
			// Observed means admitted. The extension never uploads a host that was not already in
			// its own capture scope, so a row being here is itself the operator's authorization.
			h.InScope = true
		}
		// The auth classification is independent of the scan decision, so it is applied for every
		// host that has a decision row, including a dual-role host that is both in scope and auth.
		if authHostOf[h.Host] {
			h.AuthHost = true
		}
		if r := authReasonOf[h.Host]; r != "" {
			h.AuthReason = r
		}
		h.WithinTargetDomain = h.Host == primary ||
			(primaryDomain != "" && hostWithinDomain(h.Host, primaryDomain))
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
		`SELECT id, scope_target FROM scope_targets WHERE type = 'URL'`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, target string
		if rows.Scan(&id, &target) != nil || (allowed != nil && !allowed[id]) {
			continue
		}
		if h := hostFromScopeTarget(target); h != "" {
			out[h] = id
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
}

// SetManualCrawlHostScope records whether the framework may send requests to these hosts (in_scope)
// and/or whether they are auth hosts (auth_host): reachable to establish or refresh a session but
// never scanned. The two flags are independent and set independently, so "add as auth host" never
// changes in_scope and an in-scope/out-of-scope decision never changes the auth classification.
//
// Writes a row either way rather than deleting on exclude, so "the operator decided no" and "the
// operator has not looked at it" stay distinguishable. Deleting would silently re-admit the host on
// the next run, which is the failure mode that matters here.
//
// PARTIAL UPDATE: an unspecified field is left as it was (COALESCE over the existing row), so a call
// that sets only auth_host cannot wipe a prior in_scope decision and a call that sets only in_scope
// cannot wipe an auth classification. A brand-new row takes the column defaults (in scope, not auth)
// for anything not named, so the caller must send in_scope=false explicitly to make a never-seen host
// auth-only rather than dual-role.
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
	if req.InScope == nil && req.AuthHost == nil {
		writeJSONError(w, http.StatusBadRequest, "nothing_to_set",
			"Provide in_scope and/or auth_host. A call that sets neither would change nothing.")
		return
	}

	// Insert defaults for a brand-new row. An unspecified flag takes the column default.
	inScopeInsert := true
	if req.InScope != nil {
		inScopeInsert = *req.InScope
	}
	authHostInsert := false
	if req.AuthHost != nil {
		authHostInsert = *req.AuthHost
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

	updated := 0
	for _, raw := range req.Hosts {
		host := normalizeScopeHost(raw)
		if host == "" {
			continue
		}
		if _, err := dbPool.Exec(context.Background(), `
			INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, auth_host, source, note, auth_reason)
			VALUES ($1, $2, $3, $4, 'manual_crawl', $5, $6)
			ON CONFLICT (scope_target_id, host)
			DO UPDATE SET
			  in_scope    = COALESCE($7, scope_target_scope_hosts.in_scope),
			  auth_host   = COALESCE($8, scope_target_scope_hosts.auth_host),
			  note        = COALESCE($9, scope_target_scope_hosts.note),
			  auth_reason = COALESCE($10, scope_target_scope_hosts.auth_reason)`,
			scopeTargetID, host, inScopeInsert, authHostInsert, nullIfEmpty(req.Note), authReasonArg,
			req.InScope, req.AuthHost, nullIfEmpty(req.Note), authReasonArg); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		updated++
	}

	resp := map[string]interface{}{
		"updated": updated,
		"scope":   LoadScanScope(scopeTargetID).Describe(),
	}
	if req.InScope != nil {
		resp["in_scope"] = *req.InScope
	}
	if req.AuthHost != nil {
		resp["auth_host"] = *req.AuthHost
	}
	json.NewEncoder(w).Encode(resp)
}

// PromoteManualCrawlHosts creates a URL scope target for each host so it can be worked in its own
// right, and marks it in scope for the target it was observed from.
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

	observed := map[string]string{}
	if hosts, err := loadCrawlHosts(scopeTargetID); err == nil {
		for _, h := range hosts {
			observed[h.Host] = h.Scheme
		}
	}

	// The new targets are as visible as the one the hosts were seen from, or a restricted target's
	// hosts would show up in everyone's list.
	var visibility string
	if err := dbPool.QueryRow(ctx, `SELECT COALESCE(visibility, 'workspace') FROM scope_targets WHERE id = $1`,
		scopeTargetID).Scan(&visibility); err != nil {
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
			continue
		}
		if _, ok := existing[host]; ok {
			skipped = append(skipped, host)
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

		newID, exists, err := insertScopeTarget(ctx, user, newScopeTarget{
			Type:       "URL",
			Mode:       "Passive",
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

		// A host worth its own target is a host worth probing from the one that found it.
		_, _ = dbPool.Exec(context.Background(), `
			INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, source, note)
			VALUES ($1, $2, TRUE, 'manual_crawl', 'promoted to its own URL scope target')
			ON CONFLICT (scope_target_id, host) DO UPDATE SET in_scope = TRUE`,
			scopeTargetID, host)
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"created":       created,
		"created_count": len(created),
		"skipped":       skipped,
		"failed":        failed,
		"scope":         LoadScanScope(scopeTargetID).Describe(),
	})
}

// normalizeScopeHost accepts what the UI and an MCP caller each naturally send: a bare host, a full
// URL, or a "*.domain" wildcard.
func normalizeScopeHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "*.")
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		return u.Hostname()
	}
	// Trim a port or a stray path if one came through.
	h = strings.TrimSuffix(h, ".")
	if i := strings.IndexAny(h, "/:"); i >= 0 {
		h = h[:i]
	}
	if h == "" || !strings.Contains(h, ".") {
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
// hosts the target's CURRENT scan boundary refuses. It is the non-destructive counterpart to deleting
// the whole scope target: the target, its scope rules, its notes and every IN-scope capture survive,
// and only what the boundary calls out of scope is removed. "Out of scope" is decided by the
// framework's own LoadScanScope(), never by a guess or a hand-written host list that could drift from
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
		if scope.Allows(h) || scope.AllowsURL(u) {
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

// purgeEndpointsOutOfScope deletes the consolidated endpoints on these hosts that the scope refuses.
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
	refused := slices.DeleteFunc(urls, scope.AllowsURL)
	tag, err := dbPool.Exec(context.Background(), `
		DELETE FROM consolidated_url_endpoints WHERE scope_target_id = $1 AND url = ANY($2)`, scopeTargetID, refused)
	return tag.RowsAffected(), err
}
