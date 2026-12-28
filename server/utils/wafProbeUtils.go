package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// Target Behaviour Probe (still routed under /waf-probe for compatibility).
//
// The probe characterises how a target routes requests, handles volume, and behaves in ways that
// corrupt automated scanning. This file is the transport between the API and the probe container.
//
// Three v1 bugs are fixed here, all of which cost the operator real results:
//
//  1. The timeout was hardcoded to 5 minutes and, on expiry, wrote status=error with an EMPTY
//     result, so a long run lost everything it had learned. The timeout is now derived from the
//     config's own deadline, and on expiry the partial checkpoint is recovered and stored.
//  2. Apply used "the latest successful scan" regardless of which scan the operator was looking
//     at, so browsing an older result and clicking Apply silently applied a different one.
//  3. Apply overwrote operator-set fields unconditionally with no record and no way back.

const wafProbeContainer = "ars0n-framework-v2-waf-probe-1"

// Grace on top of the probe's own wall-clock deadline: enough for container startup, wafw00f, and
// the final JSON write. The probe refuses to start if its deadline does not fit inside this.
const probeTimeoutGraceSeconds = 90

type probeConfigEnvelope struct {
	Global struct {
		WallClockSeconds     int `json:"wall_clock_seconds"`
		GoContextTimeoutSecs int `json:"go_context_timeout_seconds"`
		RequestBudget        int `json:"request_budget"`
	} `json:"global"`
}

// RunWAFProbeScan handles POST /waf-probe/run.
func RunWAFProbeScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		URL           string          `json:"url"`
		ScopeTargetID string          `json:"scope_target_id"`
		Config        json.RawMessage `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.URL == "" || payload.ScopeTargetID == "" {
		http.Error(w, "Invalid request body. `url` and `scope_target_id` are required.", http.StatusBadRequest)
		return
	}

	query := `SELECT id FROM scope_targets WHERE type = 'URL' AND scope_target = $1 AND id = $2`
	var foundID string
	if err := dbPool.QueryRow(context.Background(), query, payload.URL, payload.ScopeTargetID).Scan(&foundID); err != nil {
		log.Printf("[PROBE] No matching URL scope target for %s (id %s)", payload.URL, payload.ScopeTargetID)
		http.Error(w, "This target was not found. Reload the page.", http.StatusBadRequest)
		return
	}

	cfgJSON, err := resolveProbeConfig(payload.ScopeTargetID, payload.URL, payload.Config)
	if err != nil {
		http.Error(w, "The settings of the probe could not be read: "+err.Error(), http.StatusInternalServerError)
		return
	}

	scanID := uuid.New().String()
	insert := `INSERT INTO waf_probe_scans (scan_id, url, status, scope_target_id, config, schema_version)
	           VALUES ($1, $2, $3, $4, $5, 2)`
	if _, err := dbPool.Exec(context.Background(), insert, scanID, payload.URL, "pending",
		payload.ScopeTargetID, cfgJSON); err != nil {
		log.Printf("[PROBE] Failed to create scan record: %v", err)
		http.Error(w, "The scan could not be started. Try again.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseWAFProbeScan(scanID, payload.URL, payload.ScopeTargetID, cfgJSON)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

// resolveProbeConfig merges, in order: probe defaults, the target's saved config, an inline
// override from the request, and the target's saved FFUF auth material.
func resolveProbeConfig(scopeTargetID, url string, inline json.RawMessage) ([]byte, error) {
	return resolveProbeConfigForRun(scopeTargetID, url, inline, 1)
}

// resolveProbeConfigForRun is resolveProbeConfig with the run's endpoint count, so the budgets can be
// divided before the config reaches the container.
//
// WHY THE DIVISION EXISTS. request_budget and trip_budget are enforced only inside the probe
// container, by a Governor constructed fresh for each `docker exec`. Nothing in Go reads them. So
// before fan-out, one configured budget meant one scan's worth of cost and the numbers in the modal
// were true. After fan-out they would silently mean "per endpoint": a 10-endpoint run on the Standard
// preset would spend 9000 requests and 40 deliberate blocks rather than 900 and 4.
//
// Trips are the half that actually matters. A deliberate block is charged against the egress IP's
// reputation across EVERY target, not just this one, and that cost outlives the run. Multiplying it
// by the number of endpoints without saying so would spend something the operator cannot get back.
//
// So the configured budget is treated as a budget for the RUN and sliced between the endpoints. That
// matches what an operator means when they type a number into a box marked "budget", and it keeps the
// figure on screen honest without asking them to do arithmetic.
func resolveProbeConfigForRun(scopeTargetID, url string, inline json.RawMessage, endpointCount int) ([]byte, error) {
	cfg := map[string]interface{}{}

	var saved []byte
	if err := dbPool.QueryRow(context.Background(),
		`SELECT config FROM waf_probe_configs WHERE scope_target_id = $1`, scopeTargetID).Scan(&saved); err == nil {
		_ = json.Unmarshal(saved, &cfg)
	}

	if len(inline) > 0 {
		var override map[string]interface{}
		if err := json.Unmarshal(inline, &override); err == nil {
			mergeMaps(cfg, override)
		}
	}

	target, _ := cfg["target"].(map[string]interface{})
	if target == nil {
		target = map[string]interface{}{}
		cfg["target"] = target
	}
	target["url"] = url
	// The probe asks paths of its own, such as /admin, so it gets the scope as patterns.
	allow, deny := LoadScanScope(scopeTargetID).requestPatterns(url)
	target["scope"] = map[string]interface{}{"allow": allow, "deny": deny}

	if endpointCount > 1 {
		divideRunBudgets(cfg, endpointCount)
	}

	attachFFUFAuth(scopeTargetID, target)
	attachSavedSession(scopeTargetID, target)

	engagement, err := LoadTargetHTTP(scopeTargetID)
	if err != nil {
		return nil, err
	}
	target["http"] = map[string]interface{}{
		"header_name":  engagement.HeaderName,
		"header_value": engagement.HeaderValue,
		"user_agent":   engagement.UserAgent,
		"max_rps":      engagement.MaxRPS,
	}

	return json.Marshal(cfg)
}

// divideRunBudgets slices the run-level budgets into one endpoint's share. Integer division floors,
// which is the direction that errs towards spending less than the operator authorised rather than
// more. planProbeRun refuses the run outright when a share would floor to something unusable, so this
// never has to invent a minimum of its own.
func divideRunBudgets(cfg map[string]interface{}, endpointCount int) {
	global, _ := cfg["global"].(map[string]interface{})
	if global == nil {
		return
	}
	for _, key := range []string{"request_budget", "trip_budget"} {
		if n, ok := numberFromConfig(global[key]); ok {
			global[key] = n / endpointCount
		}
	}
}

// numberFromConfig reads a config number that may have arrived as a JSON float, an int, or a string.
// JSON decoding into interface{} always produces float64, but a config hand-edited or round-tripped
// through the MCP layer can carry either of the other two.
func numberFromConfig(v interface{}) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return i, true
		}
	}
	return 0, false
}

// probeRunEndpoint is one selected endpoint in a multi-endpoint run.
type probeRunEndpoint struct {
	URL   string `json:"url"`
	Label string `json:"label"`
	Host  string `json:"host"`
}

// probeEstimate is what the container's --dry-run reports a single scan will cost.
type probeEstimate struct {
	Requests     int `json:"requests"`
	Seconds      int `json:"seconds"`
	TestsEnabled int `json:"tests_enabled"`
	// How many of the enabled tests deliberately provoke a block, reported by the container because
	// that is where the knowledge lives: a test needs a trip when its implementation calls
	// governor.take_trip(), and re-deriving that list in Go is exactly the mistake that made an
	// earlier version of planProbeRun invent a request floor the container disagreed with.
	//
	// Zero is the common and correct case. The passive and safe presets both ship trip_budget 0 AND
	// disable every trip-taking test, so for them a budget of zero has nothing to skip.
	TripsRequired int `json:"trips_required"`
}

// estimateProbeCost asks the probe container what one scan of this config would cost, and whether
// it would accept it at all.
//
// The server deliberately does not reimplement these rules. The container's validate_config refuses
// a run for reasons that live entirely in its own schema: the request estimate exceeding
// request_budget, the seconds estimate exceeding wall_clock_seconds, wall clock not fitting inside
// the backend timeout, no tests enabled, an enabled-but-empty attribution header. An earlier version
// of this function guessed a flat floor of 60 requests per endpoint; the Standard preset actually
// needs 667, so every scan in a divided run was refused with "enabled tests need about 667 requests
// but the budget is 200" while the planner reported the run as fine. Asking the component that
// enforces the rules is the only version of this check that cannot drift from them.
//
// Pass the config exactly as the scan will receive it, budget division included, or this validates
// something the run will not use.
func estimateProbeCost(cfgJSON []byte) (probeEstimate, []string, error) {
	var est struct {
		Estimate probeEstimate `json:"estimate"`
		Problems []string      `json:"problems"`
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", wafProbeContainer,
		"python", "/app/waf_probe.py", "--config", "-", "--dry-run")
	cmd.Stdin = bytes.NewReader(cfgJSON)

	out, err := cmd.Output()
	if err != nil {
		return probeEstimate{}, nil, fmt.Errorf("the probe container does not answer: %w", err)
	}
	if err := json.Unmarshal(out, &est); err != nil {
		return probeEstimate{}, nil, fmt.Errorf("the estimate could not be read: %w", err)
	}
	return est.Estimate, est.Problems, nil
}

// tripBudgetProblem decides whether a run's trip budget leaves it unable to do what it was
// configured to do, returning the operator-facing reason or "" when the run is fine.
//
// Pure, and separated from planProbeRun for the same reason BuildFlowEndpointList is: the alternative
// is a rule that can only be exercised by starting a real probe against a live bug bounty target,
// which is a rule nobody will ever check. Its whole test matrix is in wafProbeUtils_test.go.
//
// perScanTrips is the share ONE scan receives, already divided. totalTrips is the operator's
// undivided figure, needed only so the message can quote what they actually typed.
//
// A BUDGET OF ZERO IS NOT AN ERROR BY ITSELF, and treating it as one was a bug that made the two
// presets most appropriate for a live bug bounty target impossible to run at all. Zero is a
// deliberate instruction to provoke no blocks, which is the correct posture when a block is charged
// against the egress IP's reputation across every target and outlives the run. It is also exactly
// what the passive and safe presets ship: each sets trip_budget 0 AND disables every trip-taking
// test, so nothing is skipped and the config is entirely coherent. The container agrees, returning no
// problems and running the scan happily. The old guard refused all of it, and on a single endpoint it
// did so while claiming the budget had been "split across 1 endpoints" and advising the operator to
// select fewer than one endpoint.
func tripBudgetProblem(perScanTrips, totalTrips, endpointCount, tripsRequired, testsEnabled int) string {
	if perScanTrips >= 1 {
		return ""
	}

	// The division surprise: deliberate blocks were authorised and the split floored the share to
	// nothing. Only reachable above one endpoint, because with a single endpoint nothing is divided
	// and the share IS the total, so the "split across" wording is always true when it prints.
	if totalTrips >= 1 {
		return fmt.Sprintf(
			"the limit of %d blocked requests for %d endpoints gives 0 each, so some tests would be "+
				"skipped. Raise it to at least %d or select fewer endpoints",
			totalTrips, endpointCount, endpointCount)
	}

	// The incoherent config: no blocks authorised, yet tests enabled whose entire purpose is to
	// provoke one. Each would skip itself and the run would report them as untested rather than as
	// unaffordable, which is the silent-nothing result worth refusing. Kept separate from the case
	// above because the remedy differs: raise the budget, or turn those tests off and accept that this
	// run cannot classify the WAF.
	if tripsRequired > 0 {
		return fmt.Sprintf(
			"the limit of blocked requests is 0, but %d of the %d selected tests need to be blocked to "+
				"measure anything. Raise it to at least %d, or turn these tests off. The firewall then "+
				"cannot be identified",
			tripsRequired, testsEnabled, endpointCount)
	}

	return ""
}

// planProbeRun validates the selected endpoints and works out what the run will cost.
//
// Two checks, both of which exist because the failure they prevent is expensive and silent.
//
// FIRST, every endpoint must be one the manual crawl actually recorded returning 200. This replaces the
// old guard, which required the url to equal the scope target's own url exactly and therefore made
// adjacent hosts unprobeable - the single thing this feature is for. Sourcing from the crawl is a
// stronger check than the one it replaces, not a weaker one: an arbitrary url can no longer be posted to
// this endpoint at all. Endpoints that are not in scope are left out, as in the picker, which does not
// show them: a saved selection can hold one whose host was in scope when it was chosen.
//
// SECOND, the run-level budget has to divide into shares that can still do something. Refusing here
// with a number the operator can act on is better than running ten scans that each give up early.
func planProbeRun(scopeTargetID string, requested []probeRunEndpoint, inline json.RawMessage) ([]probeRunEndpoint, probeEstimate, error) {
	var est probeEstimate
	if len(requested) == 0 {
		return nil, est, fmt.Errorf("no endpoints selected")
	}

	rows, err := dbPool.Query(context.Background(), `
		SELECT DISTINCT c.url, capture_host(c.url) AS host
		FROM manual_crawl_captures c
		WHERE c.scope_target_id = $1
		  AND c.status_code = 200
		  AND UPPER(c.method) <> 'OPTIONS'`, scopeTargetID)
	if err != nil {
		return nil, est, fmt.Errorf("the endpoints could not be read: %w", err)
	}
	defer rows.Close()

	scope := LoadScanScope(scopeTargetID)
	recorded := map[string]string{}
	notInScope := ""
	for rows.Next() {
		var u, host string
		if err := rows.Scan(&u, &host); err == nil {
			recorded[u] = host
		}
	}

	planned := make([]probeRunEndpoint, 0, len(requested))
	seen := map[string]bool{}
	for _, ep := range requested {
		if ep.URL == "" || seen[ep.URL] {
			continue
		}
		if !scope.AllowsURL(ep.URL) {
			notInScope = ep.URL
			continue
		}
		host, ok := recorded[ep.URL]
		if !ok {
			return nil, est, fmt.Errorf("this endpoint did not answer 200 while you recorded: %s. Record it again, or choose another one", ep.URL)
		}
		seen[ep.URL] = true
		ep.Host = host
		if ep.Label == "" {
			ep.Label = host
		}
		planned = append(planned, ep)
	}
	if len(planned) == 0 {
		if notInScope != "" {
			return nil, est, fmt.Errorf("nothing was sent. %s is %s", notInScope, scope.notInScope(notInScope))
		}
		return nil, est, fmt.Errorf("none of the selected endpoints can be used")
	}

	n := len(planned)

	// Resolve the config exactly as the first scan will receive it, budget division included, and
	// let the container rule on that. Validating an undivided config would pass a run whose scans
	// are then refused one by one, which is the failure this replaced.
	effective, err := resolveProbeConfigForRun(scopeTargetID, planned[0].URL, inline, n)
	if err != nil {
		return nil, est, err
	}
	var probe struct {
		Global map[string]interface{} `json:"global"`
	}
	_ = json.Unmarshal(effective, &probe)

	// The undivided config, read only so the error messages can quote the totals the operator
	// actually set. Multiplying a share back up does not recover them: integer division floors, so
	// a trip_budget of 3 across 6 endpoints is a share of 0, and 0*6 would report the total as 0.
	totals := map[string]interface{}{}
	if undivided, err := resolveProbeConfigForRun(scopeTargetID, planned[0].URL, inline, 1); err == nil {
		var whole struct {
			Global map[string]interface{} `json:"global"`
		}
		if json.Unmarshal(undivided, &whole) == nil {
			totals = whole.Global
		}
	}

	est, problems, err := estimateProbeCost(effective)
	if err != nil {
		return nil, est, err
	}
	if len(problems) > 0 {
		// The container's own words, which name the failing knob and its numbers. What the operator
		// still cannot see from those is that the number being complained about is a share: they set
		// a total and the run divided it. So name the division and the total that would clear it.
		msg := strings.Join(problems, "; ")
		if n == 1 {
			return nil, est, fmt.Errorf("the probe cannot start: %s", msg)
		}
		detail := fmt.Sprintf(
			"the request limit is shared by the %d selected endpoints, so each one gets 1/%d of it",
			n, n)
		perScan, okShare := numberFromConfig(probe.Global["request_budget"])
		if total, ok := numberFromConfig(totals["request_budget"]); ok && okShare && est.Requests > 0 {
			detail = fmt.Sprintf(
				"the request limit of %d is shared by the %d selected endpoints, so each one gets %d. The %d "+
					"selected tests need about %d each, so set the limit to at least %d",
				total, n, perScan, est.TestsEnabled, est.Requests, est.Requests*n)
		}
		return nil, est, fmt.Errorf("the probe cannot start: %s. %s. Raise the limit, turn tests off or select fewer endpoints", msg, detail)
	}

	// Not a container rule: trip_budget is not one of the things validate_config refuses over, and the
	// container handles a budget of zero perfectly well - take_trip returns False, the test skips
	// itself, and the run reports it as skipped. This is a framework guard against a run that would
	// come back having measured nothing it was asked to measure.
	//
	// A TRIP BUDGET OF ZERO IS NOT BY ITSELF AN ERROR, and treating it as one was a bug that made the
	// two presets most appropriate for a live bug bounty target impossible to run at all. Zero is a
	// deliberate instruction to provoke no blocks, which is the right posture when a block is charged
	// against the egress IP's reputation across every target and outlives the run. It is also what
	// passive and safe both ship: each sets trip_budget 0 and disables every trip-taking test, so
	// there is nothing left to skip and the config is entirely coherent. The old guard refused all of
	// them, and on a single endpoint it did so while claiming the budget had been "split across 1
	// endpoints" and advising the operator to select fewer than one.
	//
	// probe.Global is the resolved config for ONE scan, so its value is already the per-scan share.
	// Dividing by n here would divide a second time.
	if perScanTrips, ok := numberFromConfig(probe.Global["trip_budget"]); ok {
		totalTrips, hasTotal := numberFromConfig(totals["trip_budget"])
		if !hasTotal {
			totalTrips = perScanTrips
		}
		if problem := tripBudgetProblem(perScanTrips, totalTrips, n, est.TripsRequired, est.TestsEnabled); problem != "" {
			return nil, est, fmt.Errorf("%s", problem)
		}
	}

	return planned, est, nil
}

// probeTargetsLeftOut is what a run says about the selected endpoints that planProbeRun left out.
func probeTargetsLeftOut(scope *ScanScope, requested []probeRunEndpoint) string {
	left := hostsLeftOut{}
	for _, ep := range requested {
		left.add(scope, ep.URL)
	}
	return left.sentence(scope, "endpoint", "left out")
}

// RunWAFProbeMultiScan handles POST /waf-probe/run-multi. It creates one scan per selected endpoint,
// all sharing a run_id, and works through them ONE AT A TIME.
//
// Sequential is not a simplification, it is a correctness requirement. The probe measures latency
// baselines, a load ramp and a rate ceiling; a second probe running against the same host at the same
// time perturbs exactly those measurements and both results become fiction. Every scan also leaves
// the same egress IP, so concurrency would concentrate the reputation cost rather than spread it.
func RunWAFProbeMultiScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID string             `json:"scope_target_id"`
		Endpoints     []probeRunEndpoint `json:"endpoints"`
		Config        json.RawMessage    `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.ScopeTargetID == "" {
		http.Error(w, "Invalid request body. `scope_target_id` is required.", http.StatusBadRequest)
		return
	}

	// Endpoints may be posted inline or left to the saved config, so the AI can run what the operator
	// already configured without restating it.
	if len(payload.Endpoints) == 0 {
		payload.Endpoints = savedProbeTargets(payload.ScopeTargetID)
	}

	planned, est, err := planProbeRun(payload.ScopeTargetID, payload.Endpoints, payload.Config)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	runID := uuid.New().String()
	type queued struct {
		scanID string
		ep     probeRunEndpoint
		cfg    []byte
	}
	batch := make([]queued, 0, len(planned))

	for _, ep := range planned {
		cfgJSON, err := resolveProbeConfigForRun(payload.ScopeTargetID, ep.URL, payload.Config, len(planned))
		if err != nil {
			http.Error(w, "The settings of the probe could not be read: "+err.Error(), http.StatusInternalServerError)
			return
		}
		scanID := uuid.New().String()
		insert := `INSERT INTO waf_probe_scans
		           (scan_id, url, status, scope_target_id, config, schema_version, run_id, endpoint_label)
		           VALUES ($1, $2, $3, $4, $5, 2, $6, $7)`
		if _, err := dbPool.Exec(context.Background(), insert, scanID, ep.URL, "pending",
			payload.ScopeTargetID, cfgJSON, runID, ep.Label); err != nil {
			log.Printf("[PROBE] Failed to create scan record for %s: %v", ep.URL, err)
			http.Error(w, "The scan could not be started. Try again.", http.StatusInternalServerError)
			return
		}
		batch = append(batch, queued{scanID: scanID, ep: ep, cfg: cfgJSON})
	}

	// Every scan is already recorded as pending, so the run is visible in the UI immediately and a
	// backend restart leaves rows the stuck-scan sweeper can resolve.
	go func() {
		for _, q := range batch {
			log.Printf("[PROBE] run %s: starting %s (%s)", runID, q.ep.URL, q.ep.Label)
			ExecuteAndParseWAFProbeScan(q.scanID, q.ep.URL, payload.ScopeTargetID, q.cfg)
		}
		log.Printf("[PROBE] run %s: all %d endpoints finished", runID, len(batch))
	}()

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"run_id":         runID,
		"endpoint_count": len(batch),
		"note":           probeTargetsLeftOut(LoadScanScope(payload.ScopeTargetID), payload.Endpoints),
		// The endpoints run one after another, so the run takes the sum of their durations rather
		// than the longest. On a nine-host estate that is over an hour, which the operator should be
		// told before they walk away from it rather than after.
		"estimated_seconds_total":  est.Seconds * len(batch),
		"estimated_requests_total": est.Requests * len(batch),
		"estimated_seconds_each":   est.Seconds,
		"estimated_requests_each":  est.Requests,
		"scan_ids": func() []string {
			ids := make([]string, 0, len(batch))
			for _, q := range batch {
				ids = append(ids, q.scanID)
			}
			return ids
		}(),
	})
}

// savedProbeTargets reads the endpoint list out of the target's saved probe config.
func savedProbeTargets(scopeTargetID string) []probeRunEndpoint {
	var saved []byte
	if err := dbPool.QueryRow(context.Background(),
		`SELECT config FROM waf_probe_configs WHERE scope_target_id = $1`, scopeTargetID).Scan(&saved); err != nil {
		return nil
	}
	var cfg struct {
		Targets []probeRunEndpoint `json:"targets"`
	}
	if json.Unmarshal(saved, &cfg) != nil {
		return nil
	}
	return cfg.Targets
}

// attachSavedSession signs the probe in like the crawlers, when the FFUF settings hold no session. Pages
// that need a sign-in otherwise answer 401, and nothing is learned about the firewall.
func attachSavedSession(scopeTargetID string, target map[string]interface{}) {
	auth, _ := target["auth"].(map[string]interface{})
	headers, _ := auth["headers"].([]map[string]string)
	if cookies, _ := auth["cookies"].(string); auth["source"] != "ffuf_config" || len(headers) > 0 || cookies != "" {
		return
	}
	address, _ := target["url"].(string)
	saved := resolveCrawlAuth(scopeTargetID, extractDomain(address), true)
	for _, h := range saved.Headers {
		headers = append(headers, map[string]string{"name": h.Name, "value": h.Value})
	}
	if saved.sends() {
		auth["headers"], auth["cookies"] = headers, saved.Cookie
	}
}

// attachFFUFAuth reuses the target's saved FFUF headers and cookies so the probe characterises the
// application the way the scanners will actually see it. The age is passed through so the probe can
// warn that an expired session means it fingerprinted the login wall rather than the app.
func attachFFUFAuth(scopeTargetID string, target map[string]interface{}) {
	auth, _ := target["auth"].(map[string]interface{})
	if auth == nil {
		auth = map[string]interface{}{"source": "ffuf_config"}
		target["auth"] = auth
	}
	if src, _ := auth["source"].(string); src != "ffuf_config" && src != "" {
		return
	}

	var configJSON []byte
	var updatedAt time.Time
	err := dbPool.QueryRow(context.Background(),
		`SELECT config, updated_at FROM ffuf_configs WHERE scope_target_id = $1`,
		scopeTargetID).Scan(&configJSON, &updatedAt)
	if err != nil {
		return
	}

	var cfg struct {
		Headers []map[string]string `json:"headers"`
		Cookies string              `json:"cookies"`
	}
	if json.Unmarshal(configJSON, &cfg) != nil {
		return
	}

	headers := make([]map[string]string, 0, len(cfg.Headers))
	for _, h := range cfg.Headers {
		if h["name"] != "" {
			headers = append(headers, map[string]string{"name": h["name"], "value": h["value"]})
		}
	}
	auth["headers"] = headers
	auth["cookies"] = cfg.Cookies
	auth["age_days"] = int(time.Since(updatedAt).Hours() / 24)
}

func mergeMaps(dst, src map[string]interface{}) {
	for k, v := range src {
		if sub, ok := v.(map[string]interface{}); ok {
			if existing, ok := dst[k].(map[string]interface{}); ok {
				mergeMaps(existing, sub)
				continue
			}
		}
		dst[k] = v
	}
}

// ExecuteAndParseWAFProbeScan drives the probe container and stores the result.
func ExecuteAndParseWAFProbeScan(scanID, targetURL, scopeTargetID string, cfgJSON []byte) {
	baseCtx, finishRun := BeginScanRun("waf_probe", scanID)
	defer finishRun()
	if baseCtx.Err() != nil {
		return
	}

	// Claim the row in one step, after the runner is registered. A cancel marks the row first and looks
	// for a runner second, so it either makes this claim fail or finds the runner to stop.
	claimed, err := dbPool.Exec(context.Background(),
		`UPDATE waf_probe_scans SET status = 'running' WHERE scan_id = $1 AND status = 'pending'`, scanID)
	if err != nil || claimed.RowsAffected() == 0 {
		log.Printf("[PROBE] Not starting scan %s for %s: it is no longer pending (error: %v)", scanID, targetURL, err)
		return
	}

	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[PROBE] panic in scan %s: %v", scanID, rec)
			UpdateWAFProbeScanStatus(scanID, "error", "", fmt.Sprintf("panic: %v", rec), "", "", "", "")
		}
	}()

	log.Printf("[PROBE] Starting probe for %s (scan %s)", targetURL, scanID)
	start := time.Now()
	if scope := LoadScanScope(scopeTargetID); !scope.AllowsURL(targetURL) {
		UpdateWAFProbeScanStatus(scanID, "error", "", "No request was sent. "+targetURL+" is "+scope.notInScope(targetURL), "", "", "", "")
		return
	}

	timeout := probeTimeout(cfgJSON)
	checkpoint := fmt.Sprintf("/tmp/%s.partial.json", scanID)

	args := []string{"exec", "-i", wafProbeContainer, "python", "/app/waf_probe.py",
		"--config", "-", "--scan-id", scanID, "--checkpoint", checkpoint}

	// The schema has well over a hundred knobs, so the config goes in on stdin rather than argv.
	ctx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()
	cmd, stopWatch := NewTaggedDockerCommand(ctx, scanID, append([]string{"docker"}, args...))
	cmd.Stdin = bytes.NewReader(cfgJSON)
	cmdStr := "docker " + strings.Join(args, " ") + "  (config on stdin)"
	log.Printf("[PROBE] Executing: %s (timeout %s)", cmdStr, timeout)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	stopWatch()
	execTime := time.Since(start).String()
	out, errOut := stdout.String(), stderr.String()

	// A document that arrived whole is stored below, even if the run was cancelled just after it. A
	// probe can also die without one while the abort still waits for it: the row says so then, not baseCtx.
	if !json.Valid(stdout.Bytes()) && (baseCtx.Err() != nil || wafProbeAborted(scanID)) {
		log.Printf("[PROBE] Probe aborted for %s (scan %s)", targetURL, scanID)
		if partial := recoverCheckpoint(checkpoint, "aborted", "operator_kill", "canceled"); partial != "" {
			storeProbeResult(scanID, scopeTargetID, "aborted", partial, cmdStr, execTime, out, errOut)
			return
		}
		UpdateWAFProbeScanStatus(scanID, "aborted", "", "", out, errOut, cmdStr, execTime)
		return
	}

	if ctx.Err() == context.DeadlineExceeded {
		// v1 wrote an empty error row here and the operator lost everything. Recover whatever the
		// probe checkpointed and store it as a partial result instead.
		log.Printf("[PROBE] Probe timed out for %s after %s", targetURL, timeout)
		if partial := recoverCheckpoint(checkpoint, "partial", "backend_timeout",
			"the time limit was reached. The results until then were kept"); partial != "" {
			storeProbeResult(scanID, scopeTargetID, "partial", partial, cmdStr, execTime, out, errOut)
			return
		}
		UpdateWAFProbeScanStatus(scanID, "error", "",
			fmt.Sprintf("The probe reached its time limit of %s without a result", timeout),
			out, errOut, cmdStr, execTime)
		return
	}

	if err != nil && strings.TrimSpace(out) == "" {
		log.Printf("[PROBE] Probe failed for %s: %v", targetURL, err)
		UpdateWAFProbeScanStatus(scanID, "error", "", "The probe failed: "+truncateForLog(errOut),
			out, errOut, cmdStr, execTime)
		return
	}

	var parsed map[string]interface{}
	if jsonErr := json.Unmarshal([]byte(strings.TrimSpace(out)), &parsed); jsonErr != nil {
		log.Printf("[PROBE] Failed to parse probe output for %s: %v", targetURL, jsonErr)
		UpdateWAFProbeScanStatus(scanID, "error", "",
			"The result of the probe could not be read: "+jsonErr.Error(), out, errOut, cmdStr, execTime)
		return
	}

	// The probe reports its own terminal state. `partial` and `aborted` are first-class results
	// with real data, not failures, and the UI renders them fully.
	status := "success"
	if run, ok := parsed["run"].(map[string]interface{}); ok {
		switch fmt.Sprintf("%v", run["status"]) {
		case "aborted":
			status = "aborted"
		case "partial":
			status = "partial"
		case "error", "refused":
			status = "error"
		}
	}

	log.Printf("[PROBE] Probe finished in %s for %s (status %s)", execTime, targetURL, status)
	storeProbeResult(scanID, scopeTargetID, status, strings.TrimSpace(out), cmdStr, execTime, out, errOut)
}

// wafProbeAborted reports whether an operator has aborted this probe.
func wafProbeAborted(scanID string) bool {
	var aborted bool
	err := dbPool.QueryRow(context.Background(),
		`SELECT status IN ('aborted', 'cancelled') FROM waf_probe_scans WHERE scan_id = $1`, scanID).Scan(&aborted)
	return err == nil && aborted
}

func probeTimeout(cfgJSON []byte) time.Duration {
	var env probeConfigEnvelope
	_ = json.Unmarshal(cfgJSON, &env)

	// The grace is added to a wall clock that exists, never to a missing one.
	//
	// This read `seconds = WallClockSeconds + grace` unconditionally, so a config with no
	// wall_clock_seconds produced 0 + 90 = 90. Ninety is positive, so the 420 fallback below could
	// never fire, and every preset was cut off long before its budget: a standard run configured
	// for 660 seconds died at 90 with a backend_timeout and no verdict, having completed 30 of 44
	// tests. Any caller that saves a partial config hits this, which is easy to do.
	seconds := env.Global.GoContextTimeoutSecs
	if seconds <= 0 && env.Global.WallClockSeconds > 0 {
		seconds = env.Global.WallClockSeconds + probeTimeoutGraceSeconds
	}
	if seconds <= 0 {
		seconds = 420
	}
	return time.Duration(seconds) * time.Second
}

func recoverCheckpoint(path, status, ruleID, detail string) string {
	out, err := exec.Command("docker", "exec", wafProbeContainer, "cat", path).Output()
	if err != nil {
		return ""
	}
	var probe map[string]interface{}
	if json.Unmarshal(out, &probe) != nil {
		return ""
	}
	probe["run"] = map[string]interface{}{
		"status": status,
		"abort_reason": map[string]interface{}{
			"rule_id": ruleID,
			"detail":  detail,
		},
	}
	recovered, err := json.Marshal(probe)
	if err != nil {
		return ""
	}
	return string(recovered)
}

func storeProbeResult(scanID, scopeTargetID, status, result, cmdStr, execTime, stdout, stderr string) {
	posture, requests, trips := probeSummary(result)

	// A probe can finish just as it is aborted. The row stays aborted then, but keeps the result.
	query := `UPDATE waf_probe_scans
	          SET status = CASE WHEN status IN ('aborted', 'cancelled') THEN status ELSE $1 END,
	              result = $2, error = '', stdout = $3, stderr = $4, command = $5,
	              execution_time = $6, posture = $7, requests_sent = $8, trips_used = $9,
	              schema_version = 2
	          WHERE scan_id = $10`
	if _, err := SaveScanRow(query, status, result, truncateForLog(stdout),
		truncateForLog(stderr), cmdStr, execTime, posture, requests, trips, scanID); err != nil {
		log.Printf("[PROBE] Failed to store result: %v", err)
	}

	if trips > 0 {
		recordEgressTrips(scanID, scopeTargetID, trips)
	}
}

func probeSummary(result string) (string, int, int) {
	var parsed struct {
		Verdict struct {
			Posture string `json:"posture"`
		} `json:"verdict"`
		Budget struct {
			RequestsSent int `json:"requests_sent"`
			TripsUsed    int `json:"trips_used"`
		} `json:"budget"`
	}
	if json.Unmarshal([]byte(result), &parsed) != nil {
		return "", 0, 0
	}
	return parsed.Verdict.Posture, parsed.Budget.RequestsSent, parsed.Budget.TripsUsed
}

// recordEgressTrips books deliberate blocks against this egress IP. The cost is cross-target and
// multi-day, so it has to be accounted for outside the run that spent it.
func recordEgressTrips(scanID, scopeTargetID string, trips int) {
	fingerprint := "local-egress"
	_, err := dbPool.Exec(context.Background(),
		`INSERT INTO waf_probe_egress_trips (egress_fingerprint, scan_id, scope_target_id, trips)
		 VALUES ($1, $2, $3, $4)`, fingerprint, scanID, scopeTargetID, trips)
	if err != nil {
		log.Printf("[PROBE] Failed to record egress trips: %v", err)
	}
}

func truncateForLog(s string) string {
	const max = 20000
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("... <truncated %d bytes>", len(s)-max)
}

// ---------------------------------------------------------------------------
// Config, schema and estimation endpoints
// ---------------------------------------------------------------------------

// GetWAFProbeSchema handles GET /waf-probe/config-schema.
// The modal reads defaults, presets and the test registry from here rather than hardcoding them in
// JavaScript, so a knob is defined in exactly one place.
func GetWAFProbeSchema(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "docker", "exec", wafProbeContainer,
		"python", "/app/waf_probe.py", "--print-defaults").Output()
	if err != nil {
		log.Printf("[PROBE] Failed to read probe schema: %v", err)
		http.Error(w, "The probe container does not answer. Check that it is running.", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

func GetWAFProbeConfig(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["scope_target_id"]

	var configJSON []byte
	err := dbPool.QueryRow(context.Background(),
		`SELECT config FROM waf_probe_configs WHERE scope_target_id = $1`, scopeTargetID).Scan(&configJSON)

	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		// No saved config is not an error: the modal falls back to the schema defaults.
		w.Write([]byte("{}"))
		return
	}
	w.Write(configJSON)
}

func SaveWAFProbeConfig(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["scope_target_id"]

	var cfg map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, "Invalid config JSON", http.StatusBadRequest)
		return
	}
	payload, err := json.Marshal(cfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	_, err = dbPool.Exec(context.Background(), `
		INSERT INTO waf_probe_configs (scope_target_id, config)
		VALUES ($1, $2)
		ON CONFLICT (scope_target_id) DO UPDATE SET config = $2, updated_at = NOW()`,
		scopeTargetID, payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "success"})
}

// DryRunWAFProbe handles POST /waf-probe/dry-run/{scope_target_id}.
// Resolves the config and returns the cost estimate without sending a single request, so the
// operator can see what a run will cost before authorising it.
func DryRunWAFProbe(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["scope_target_id"]

	var payload struct {
		URL    string          `json:"url"`
		Config json.RawMessage `json:"config"`
	}
	_ = json.NewDecoder(r.Body).Decode(&payload)

	cfgJSON, err := resolveProbeConfig(scopeTargetID, payload.URL, payload.Config)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", wafProbeContainer,
		"python", "/app/waf_probe.py", "--config", "-", "--dry-run")
	cmd.Stdin = bytes.NewReader(cfgJSON)

	out, err := cmd.Output()
	if err != nil {
		http.Error(w, "The probe container does not answer. Check that it is running.", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

// AbortWAFProbeScan handles POST /waf-probe/abort/{scan_id}. The probe flushes its checkpoint on
// SIGTERM, so an aborted run still yields everything it had learned.
func AbortWAFProbeScan(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scan_id"]
	_, statusCode, err := CancelScan(
		r.Context(),
		AuthUserFromContext(r.Context()),
		"waf_probe",
		scanID,
		ClientIPFromRequest(r),
		CancelOptions{},
	)
	if err != nil {
		_, msg := cancelErrInfo(err)
		http.Error(w, msg, statusCode)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "abort_requested"})
}

// GetWAFProbeTripLedger handles GET /waf-probe/trip-ledger - deliberate blocks spent from this
// egress in the last 24 hours, shown in the consent tab so the cost is visible before it is spent.
func GetWAFProbeTripLedger(w http.ResponseWriter, r *http.Request) {
	var total int
	err := dbPool.QueryRow(context.Background(),
		`SELECT COALESCE(SUM(trips),0) FROM waf_probe_egress_trips
		 WHERE occurred_at > NOW() - INTERVAL '24 hours'`).Scan(&total)
	if err != nil {
		total = 0
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"trips_24h": total})
}

// ---------------------------------------------------------------------------
// Status reads
// ---------------------------------------------------------------------------

func GetWAFProbeScanStatus(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scan_id"]

	query := `SELECT scan_id, url, status, result, error, command, execution_time, created_at,
	                 COALESCE(posture,''), COALESCE(requests_sent,0), COALESCE(trips_used,0),
	                 COALESCE(schema_version,1)
	          FROM waf_probe_scans WHERE scan_id = $1`
	var scan struct {
		ScanID        string    `json:"scan_id"`
		URL           string    `json:"url"`
		Status        string    `json:"status"`
		Result        *string   `json:"result"`
		Error         *string   `json:"error"`
		Command       *string   `json:"command"`
		ExecutionTime *string   `json:"execution_time"`
		CreatedAt     time.Time `json:"created_at"`
		Posture       string    `json:"posture"`
		RequestsSent  int       `json:"requests_sent"`
		TripsUsed     int       `json:"trips_used"`
		SchemaVersion int       `json:"schema_version"`
	}
	alive := ScanRunAlive(scanID) // read before the row, so a result stored in between is not missed
	if err := dbPool.QueryRow(context.Background(), query, scanID).Scan(
		&scan.ScanID, &scan.URL, &scan.Status, &scan.Result, &scan.Error, &scan.Command,
		&scan.ExecutionTime, &scan.CreatedAt, &scan.Posture, &scan.RequestsSent,
		&scan.TripsUsed, &scan.SchemaVersion); err != nil {
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}
	// An aborted probe still prints its document. Callers poll this route until the status is final
	// and then read the result, so the status is not final before the runner has stored it.
	if alive && scan.Status == "aborted" {
		scan.Status = "running"
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scan)
}

func GetWAFProbeScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["id"]

	// run_id and endpoint_label are returned so the UI can group a multi-endpoint run back together.
	// Both are nullable: every scan taken before multi-endpoint probing existed was a real
	// single-endpoint run and is left alone rather than backfilled into a Run that never happened.
	query := `SELECT scan_id, url, status, result, error, command, execution_time, created_at,
	                 COALESCE(posture,''), COALESCE(requests_sent,0), COALESCE(trips_used,0),
	                 COALESCE(schema_version,1), COALESCE(run_id::text,''), COALESCE(endpoint_label,'')
	          FROM waf_probe_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		http.Error(w, "The scans could not be loaded.", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	scans := make([]map[string]interface{}, 0)
	for rows.Next() {
		var (
			scanID, url, status, posture       string
			result, scanErr, command, execTime *string
			createdAt                          time.Time
			requestsSent, tripsUsed, schemaVer int
			runID, endpointLabel               string
		)
		if err := rows.Scan(&scanID, &url, &status, &result, &scanErr, &command, &execTime,
			&createdAt, &posture, &requestsSent, &tripsUsed, &schemaVer, &runID, &endpointLabel); err != nil {
			continue
		}
		if status == "aborted" && ScanRunAlive(scanID) {
			status = "running" // its document is still on the way, as in GetWAFProbeScanStatus
		}
		scans = append(scans, map[string]interface{}{
			"scan_id": scanID, "url": url, "status": status, "result": result,
			"error": scanErr, "command": command, "execution_time": execTime,
			"created_at": createdAt, "posture": posture, "requests_sent": requestsSent,
			"trips_used": tripsUsed, "schema_version": schemaVer,
			"run_id": runID, "endpoint_label": endpointLabel,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

// GetWAFProbeRunResults handles GET /waf-probe/run/{run_id}/results: every endpoint's scan from one
// multi-endpoint run, in the order they were executed, plus the run's aggregate cost.
//
// The aggregate matters more than it looks. Because the run's budget is divided between the
// endpoints, the only number that can be compared against what the operator authorised is the SUM
// across the run. A per-scan figure read on its own now understates the run by a factor of N, which
// is exactly the misreading this endpoint exists to prevent.
func GetWAFProbeRunResults(w http.ResponseWriter, r *http.Request) {
	runID := mux.Vars(r)["run_id"]
	if runID == "" {
		http.Error(w, "run_id is required", http.StatusBadRequest)
		return
	}

	query := `SELECT scan_id, url, COALESCE(endpoint_label,''), status, result, error,
	                 execution_time, created_at, COALESCE(posture,''),
	                 COALESCE(requests_sent,0), COALESCE(trips_used,0)
	          FROM waf_probe_scans WHERE run_id = $1 ORDER BY created_at ASC`
	// Read before the rows, so a probe that stores its result in between still counts as in progress.
	live := map[string]bool{}
	for _, run := range LiveScanRuns() {
		live[run.RunID] = true
	}
	rows, err := dbPool.Query(context.Background(), query, runID)
	if err != nil {
		http.Error(w, "The scan could not be loaded.", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	endpoints := make([]map[string]interface{}, 0)
	totalRequests, totalTrips, done := 0, 0, 0
	for rows.Next() {
		var (
			scanID, url, label, status, posture string
			result, scanErr, execTime           *string
			createdAt                           time.Time
			requestsSent, tripsUsed             int
		)
		if err := rows.Scan(&scanID, &url, &label, &status, &result, &scanErr, &execTime,
			&createdAt, &posture, &requestsSent, &tripsUsed); err != nil {
			continue
		}
		totalRequests += requestsSent
		totalTrips += tripsUsed
		// pending and running are the only states still to come; everything else is terminal,
		// including error and aborted, which are finished outcomes rather than progress. An aborted
		// probe whose runner is alive has not stored its document yet.
		if status != "pending" && status != "running" && !live[scanID] {
			done++
		}
		endpoints = append(endpoints, map[string]interface{}{
			"scan_id": scanID, "url": url, "endpoint_label": label, "status": status,
			"result": result, "error": scanErr, "execution_time": execTime,
			"created_at": createdAt, "posture": posture,
			"requests_sent": requestsSent, "trips_used": tripsUsed,
		})
	}

	if len(endpoints) == 0 {
		http.Error(w, "Run not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"run_id":              runID,
		"endpoints":           endpoints,
		"endpoint_count":      len(endpoints),
		"completed_count":     done,
		"in_progress":         done < len(endpoints),
		"total_requests_sent": totalRequests,
		"total_trips_used":    totalTrips,
	})
}

func UpdateWAFProbeScanStatus(scanID, status, result, errorMsg, stdout, stderr, command, execTime string) {
	query := `UPDATE waf_probe_scans SET status = $1, result = $2, error = $3, stdout = $4,
	          stderr = $5, command = $6, execution_time = $7 WHERE scan_id = $8
	          AND (status NOT IN ('aborted', 'cancelled') OR $1 IN ('aborted', 'cancelled'))`
	if _, err := SaveScanRow(query, status, result, errorMsg,
		truncateForLog(stdout), truncateForLog(stderr), command, execTime, scanID); err != nil {
		log.Printf("[PROBE] Failed to update scan status: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Recommendation translation
// ---------------------------------------------------------------------------

// translateField maps a probe field name onto the field the tool's own config actually uses, and
// converts the value into that field's units.
//
// This layer exists because the probe speaks one vocabulary and each tool speaks its own: a
// measured `rate_limit` is ffuf's `rateLimit`, arjun's `-d` in whole seconds and x8's `--delay` in
// milliseconds. Getting that mapping right is the whole value of the probe's output, so it is worth
// doing carefully and worth showing the operator.
//
// It is used for display only. This used to feed an automated apply that wrote straight into the
// tool configs, and the writes failed silently: a fractional delay landed in an integer column and
// decoded to zero, so the tool ran unpaced while the UI reported the rate as applied. See
// GetWAFProbeRecommendations in wafProbeRecommend.go. A field with no equivalent returns false and
// is reported as "this tool has no setting for it" rather than being written anywhere.
func translateField(tool string, current map[string]interface{}, field string,
	value interface{}) (string, interface{}, bool) {

	if strings.HasPrefix(field, "_") {
		// Pseudo-fields such as _exempt are advisory notes for the launcher, never tool settings.
		return "", nil, false
	}

	rps, isRate := toFloat(value)

	switch field {
	case "rate_limit":
		if !isRate || rps <= 0 {
			return "", nil, false
		}
		switch tool {
		case "ffuf":
			// ffuf -rate is an integer request-per-second cap. Rounding down keeps the applied
			// rate at or below what was measured, never above it.
			return "rateLimit", maxInt(1, int(rps)), true
		case "nuclei":
			return "rate_limit", maxInt(1, int(rps)), true
		case "arjun":
			// arjun DOES have a rate flag: --rate-limit, "max number of requests to be sent out per
			// second", default 9999. Verified present in the installed arjun 2.2.7 and measured
			// actually pacing (835 names took 3.5s uncapped and 8.0s at --rate-limit 5).
			//
			// This used to derive a per-thread delay instead, on the belief that no rate flag
			// existed, via delay = ceil(threads/rps). That is lossy in a way the direct flag is not:
			// arjun -d is WHOLE SECONDS, so the smallest expressible non-zero delay already forces
			// the rate down to threads-per-second, and every rps between those steps rounds to the
			// same coarse value. Asking for the cap directly says exactly what was measured.
			//
			// The earlier note on that path is still worth keeping, because it is why this must stay
			// an int: a fractional value cannot unmarshal into the int config field, and
			// ExecuteArjunScan ignores the unmarshal error, so a bad type silently became 0 and the
			// flag was never emitted - applying a rate limit left arjun running with no rate limit
			// at all. Truncating rather than rounding keeps the applied rate at or below the
			// measured one, which is the direction an error has to fall.
			return "rateLimit", maxInt(1, int(rps)), true
		case "x8":
			// x8 --delay is MILLISECONDS, not seconds, and --workers is the concurrency. The old
			// formula computed a delay in seconds and wrote it into a millisecond field, so a
			// measured 5 rps was applied as a 2ms pause across 10 workers, roughly 5000 rps: three
			// orders of magnitude faster than the rate the probe had just established was safe.
			// Same int truncation problem on top of it.
			return "delay", maxInt(1, int(math.Ceil(1000.0*numberOr(current["concurrency"], 10)/rps))), true
		case "katana":
			// katana -rl is an integer requests-per-second cap.
			return "rateLimit", maxInt(1, int(rps)), true
		case "gospider":
			// gospider has no rate flag either, only a whole-second delay between requests per
			// matching domain, so the achievable rate is concurrency/delay. Sub-second pacing is
			// not expressible, hence the ceiling: rounding the delay down would offer more than
			// the measured rate.
			return "delay", maxInt(1, int(math.Ceil(numberOr(current["concurrent"], 10)/rps))), true
		case "linkfinder":
			// Paced by the launcher between bundles, in milliseconds.
			return "requestDelayMs", maxInt(1, int(1000.0/rps)), true
		}
		return "", nil, false

	case "threads", "concurrency":
		n, ok := toFloat(value)
		if !ok || n < 1 {
			return "", nil, false
		}
		switch tool {
		case "ffuf", "arjun":
			return "threads", int(n), true
		case "x8", "nuclei", "katana":
			return "concurrency", int(n), true
		case "gospider":
			return "concurrent", int(n), true
		}
		return "", nil, false

	case "base_url":
		// Every crawler names this the same because they all read it from the same struct field.
		switch tool {
		case "katana", "gospider", "linkfinder":
			return "baseUrl", value, true
		}
		return "", nil, false

	case "cache_bust", "reuse_session":
		// No tool here has a flag for either. This used to return true for katana and gospider, so
		// the Recommendations tab told the operator to set a switch that no command builder read.
		// Returning false makes it say plainly that the tool has no setting for it, which is the
		// truth and is actionable: it means pacing that tool has to be done another way.
		return "", nil, false

	case "select_by_extension":
		// The probe raises this when JavaScript is served with a non-JavaScript content type, which
		// is precisely when LinkFinder must pick its inputs by extension rather than by type.
		if tool == "linkfinder" {
			return "inputSource", "discovered_js", true
		}
		return "", nil, false
	}

	// Everything else is already named the way the owning tool names it. Guarding on the tool
	// keeps an ffuf-only setting such as autoCalibrate from being written into arjun's config.
	if tool == "ffuf" {
		switch field {
		case "autoCalibrate", "filterStatusCodes", "filterSize", "filterLines", "filterWords",
			"stopOn403", "stopOnAll", "stopOnErrors", "http2", "headers", "delay", "timeout",
			"followRedirects", "matchStatusCodes":
			return field, value, true
		}
		return "", nil, false
	}
	if tool == "nuclei" {
		switch field {
		case "bulk_size", "timeout", "retries", "max_host_error", "custom_headers":
			return field, value, true
		}
		return "", nil, false
	}
	switch field {
	case "headers", "timeout", "delay", "method":
		return field, value, true
	}
	return "", nil, false
}

func toolConfigTable(tool string) (string, bool) {
	switch tool {
	case "ffuf":
		return "ffuf_configs", true
	case "arjun":
		return "arjun_configs", true
	case "x8":
		return "x8_configs", true
	case "katana":
		return "katana_url_configs", true
	case "gospider":
		return "gospider_url_configs", true
	case "linkfinder":
		return "linkfinder_url_configs", true
	}
	return "", false
}

func toFloat(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

func numberOr(v interface{}, fallback float64) float64 {
	if f, ok := toFloat(v); ok && f > 0 {
		return f
	}
	return fallback
}

func roundTo(v float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(v*p) / p
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
