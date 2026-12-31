package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// Everything here checks a result that used to go wrong, or take minutes, on a target with a lot of data.

func largeDataTarget(t *testing.T, ctx context.Context, targetType, value string) string {
	t.Helper()
	id := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1, $2, 'Passive', $3, FALSE)`,
		id, targetType, value)
	t.Cleanup(func() {
		if _, err := dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, id); err != nil {
			t.Errorf("could not clean up scope target %s: %v", id, err)
		}
	})
	return id
}

func TestLongTitleIsCutAtALetter(t *testing.T) {
	title := extractTitle("<title>" + strings.Repeat("Ελληνικό κατάστημα ", 20) + "</title>")
	if !utf8.ValidString(title) || len(title) > 255 || len(title) < 250 {
		t.Errorf("title is %d bytes, valid %v: %q", len(title), utf8.ValidString(title), title)
	}
}

// A target typed with a capital letter found nothing, and a name that only ends in the same letters was
// taken for a subdomain.
func TestConsolidateSubdomainsComparesWholeLabelsWithoutCase(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "Wildcard", "*.Box.fwlab.test")
	companyMustExec(t, ctx, `INSERT INTO gospider_scans (scan_id, domain, status, result, scope_target_id)
		VALUES (gen_random_uuid(), 'box.fwlab.test', 'success', $2, $1)`,
		target, "app.box.fwlab.test\nAPI.Box.fwlab.test\ndropbox.fwlab.test\nbox.fwlab.test\napi.box.fwlab.test")
	got, err := ConsolidateSubdomains(target)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.box.fwlab.test", "app.box.fwlab.test", "box.fwlab.test"}
	assertStrings(t, got, want, "consolidated subdomains")
	assertStrings(t, companyColumn(t, ctx, `SELECT subdomain FROM consolidated_subdomains WHERE scope_target_id = $1 ORDER BY 1`, target),
		want, "stored subdomains")
}

func largeDataConsolidation(t *testing.T, ctx context.Context, target string, rows map[string]*consolidatedRow) int {
	t.Helper()
	groups := map[string]int{}
	for _, row := range rows {
		groups[row.identity.TemplateKey]++
	}
	stored, err := storeConsolidated(ctx, target, uuid.New().String(), rows, groups, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// Endpoints are written many at a time. One the database refuses must cost only itself, and a parameter
// it refuses only that parameter.
func TestConsolidationLeavesOutOnlyWhatTheDatabaseRefuses(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "URL", "https://batch.fwlab.test")
	rows := map[string]*consolidatedRow{}
	add := func(rawURL string) *consolidatedRow {
		id, ok := CanonicalizeEndpoint(rawURL, "GET", "https")
		if !ok {
			t.Fatalf("not usable: %s", rawURL)
		}
		return ensureRow(rows, id, true, time.Now())
	}
	for i := 0; i < 2*endpointBatchSize+3; i++ {
		row := add(fmt.Sprintf("https://batch.fwlab.test/page%d?id=1", i))
		addParam(row, "query", "id", "1")
	}
	add("https://batch.fwlab.test/refused").displayURL = "https://batch.fwlab.test/refused\x00"
	half := add("https://batch.fwlab.test/half")
	addParam(half, "query", "good", "1")
	addParam(half, "query", "bad\x00", "1")

	want := 2*endpointBatchSize + 4
	for run := 1; run <= 2; run++ { // the second run updates what the first one stored
		if got := largeDataConsolidation(t, ctx, target, rows); got != want {
			t.Errorf("run %d stored %d endpoints, want %d", run, got, want)
		}
		got := companyColumn(t, ctx, `SELECT count(DISTINCT e.id) || ' ' || count(p.id)
			FROM consolidated_url_endpoints e LEFT JOIN consolidated_url_parameters p ON p.endpoint_id = e.id
			WHERE e.scope_target_id = $1`, target)[0]
		if got != fmt.Sprintf("%d %d", want, want) {
			t.Errorf("run %d: endpoints and parameters in the table are %s, want %d of each", run, got, want)
		}
	}
	assertStrings(t, companyColumn(t, ctx, `SELECT p.param_name FROM consolidated_url_parameters p
		JOIN consolidated_url_endpoints e ON e.id = p.endpoint_id
		WHERE e.scope_target_id = $1 AND e.path = '/half'`, target), []string{"good"}, "parameters of the endpoint with a refused one")
}

// Arjun and x8 add parameters to endpoints that exist, and say how often each was seen.
func TestRefreshConsolidatedParameters(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "URL", "https://params.fwlab.test")
	rows := map[string]*consolidatedRow{}
	id, _ := CanonicalizeEndpoint("https://params.fwlab.test/known", "GET", "https")
	addParam(ensureRow(rows, id, true, time.Now()), "query", "old", "1")
	largeDataConsolidation(t, ctx, target, rows)
	for _, p := range [][3]string{{"/known", "old", "arjun"}, {"/known", "new", "arjun"}, {"/known", "new", "x8"}, {"/unknown", "new", "x8"}} {
		companyMustExec(t, ctx, `INSERT INTO parameter_enumeration_results
			(scan_id, scan_type, scope_target_id, endpoint_url, parameter_name, parameter_type, example_value)
			VALUES (gen_random_uuid(), $3, $1, 'https://params.fwlab.test' || $2::text, $4, 'query', 'v')`, target, p[0], p[2], p[1])
	}
	if err := RefreshConsolidatedParameters(ctx, target); err != nil {
		t.Fatal(err)
	}
	assertStrings(t, companyColumn(t, ctx, `SELECT e.path || ' ' || p.param_name || ' ' || p.frequency || ' ' || p.example_values::text
		FROM consolidated_url_parameters p JOIN consolidated_url_endpoints e ON e.id = p.endpoint_id
		WHERE e.scope_target_id = $1 ORDER BY 1`, target),
		[]string{`/known new 2 ["v"]`, `/known old 2 ["1"]`}, "parameters")
}

func TestSecondConsolidatePressReturnsTheRunningRun(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "URL", "https://twice.fwlab.test")
	first, started, err := startSingleRun("endpoint_consolidation_runs", target)
	if err != nil || !started {
		t.Fatalf("started %v, %v", started, err)
	}
	if again, started, err := startSingleRun("endpoint_consolidation_runs", target); err != nil || started || again != first {
		t.Errorf("second press: run %s, started %v, %v; want run %s and no new one", again, started, err, first)
	}
	companyMustExec(t, ctx, `UPDATE endpoint_consolidation_runs SET status = 'success' WHERE scan_id = $1`, first)
	if next, started, err := startSingleRun("endpoint_consolidation_runs", target); err != nil || !started || next == first {
		t.Errorf("after it finished: run %s, started %v, %v; want a new run", next, started, err)
	}
}

func vectorForTest(domain, name string) attackVector {
	return attackVector{Method: "GET", MethodConfidence: "implied", Scheme: "https", Domain: domain, Path: "/" + name,
		InsertionPoint: "query", InsertionConfidence: "observed", Parameters: []string{"id"}, ParametersOrigin: "union",
		Sources: []string{"gau"}, EvidenceURL: "https://" + domain + "/" + name + "?id=1"}
}

// Vectors are written many at a time. The count of new ones, the vectors an operator edited and a
// vector the database refuses must come out as they did one by one.
func TestVectorBatchCountsNewKeepsEditedAndSkipsRefused(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "URL", "https://vectors.fwlab.test")
	const domain = "vectors.fwlab.test"
	edited := vectorForTest(domain, "edited")
	if _, err := upsertAttackVector(ctx, target, vectorForTest(domain, "corrected")); err != nil {
		t.Fatal(err)
	}
	companyMustExec(t, ctx, `UPDATE attack_vectors SET superseded_keys = ARRAY[$2::text] WHERE scope_target_id = $1`, target, edited.key())

	out := vectorSourceResult{}
	batch := vectorBatch{ctx: ctx, scopeTargetID: target, out: &out}
	batch.add(edited)
	batch.add(vectorForTest(domain, "a"))
	batch.add(vectorForTest(domain, "a")) // seen again by the same source: an update, not a second new one
	batch.add(vectorForTest(domain, "b"))
	batch.flush()
	if out.Added != 2 || out.Excluded != 0 {
		t.Errorf("added %d and excluded %d, want 2 and 0", out.Added, out.Excluded)
	}

	refused := vectorForTest(domain, "refused")
	refused.EvidenceURL = "https://" + domain + "/\x00"
	batch.add(refused)
	batch.add(vectorForTest(domain, "c"))
	batch.flush()
	if out.Added != 3 || out.Excluded != 1 || len(out.Notes) != 1 {
		t.Errorf("with a refused one: added %d, excluded %d, notes %v; want 3, 1 and one note", out.Added, out.Excluded, out.Notes)
	}
	assertStrings(t, companyColumn(t, ctx, `SELECT path FROM attack_vectors WHERE scope_target_id = $1 ORDER BY 1`, target),
		[]string{"/a", "/b", "/c", "/corrected"}, "stored vectors")
}

// The content type a vector's page was last seen answering with is looked up for the whole target at once.
func TestVectorRowsCarryTheNewestContentType(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "URL", "https://types.fwlab.test")
	endpoint := func(path, method, contentType, lastSeen string) string {
		return companyColumn(t, ctx, `INSERT INTO consolidated_url_endpoints
			(scope_target_id, endpoint_key, url, normalized_url, domain, path, method, content_type, last_seen)
			VALUES ($1, $2::text || $3::text, $2, $2, 'types.fwlab.test', $2, $3, $4, $5::timestamp) RETURNING id::text`,
			target, path, method, contentType, lastSeen)[0]
	}
	endpoint("/seen", "GET", "text/html", "2026-01-02")
	endpoint("/seen", "POST", "application/json", "2026-01-01")
	validated := endpoint("/validated", "GET", "", "2026-01-01")
	companyMustExec(t, ctx, `INSERT INTO endpoint_validation_results
		(scan_id, scope_target_id, endpoint_id, endpoint_key, url, status, reason_code, content_type)
		VALUES (gen_random_uuid(), $1, $2, 'k', 'u', 'reachable', 'ok', 'text/plain')`, target, validated)
	for _, name := range []string{"seen", "validated", "unknown"} {
		if _, err := upsertAttackVector(ctx, target, vectorForTest("types.fwlab.test", name)); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := loadVectorRows(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, r := range rows {
		got = append(got, r.Path+" "+r.ResponseContentType)
	}
	sort.Strings(got)
	assertStrings(t, got, []string{"/seen text/html", "/unknown ", "/validated text/plain"}, "content types")
}

func TestImportedWildcardIsLowercasedUnlessTheNameIsTaken(t *testing.T) {
	ctx := companyTestDB(t)
	free := largeDataTarget(t, ctx, "Wildcard", "*.Free-"+uuid.New().String()[:8]+".Test")
	name := uuid.New().String()[:8] + ".test"
	taken := largeDataTarget(t, ctx, "Wildcard", "*.Taken-"+name)
	largeDataTarget(t, ctx, "Wildcard", "*.taken-"+name)
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := lowercaseWildcardTargets(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	read := func(id string) string {
		return companyColumn(t, ctx, `SELECT scope_target FROM scope_targets WHERE id = $1`, id)[0]
	}
	if got := read(free); got != strings.ToLower(got) {
		t.Errorf("free name stayed %q", got)
	}
	if got := read(taken); got != "*.Taken-"+name {
		t.Errorf("a name that another target has was given away: %q", got)
	}
}

// A range typed with a host address made every later Consolidate of that company fail.
func TestNetworkRangeWithAHostAddress(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	if err := addNetworkRange(ctx, uuid.New().String(), target, "198.51.100.7/24"); err != nil {
		t.Fatal(err)
	}
	// Saved by an older version.
	companyMustExec(t, ctx, `INSERT INTO consolidated_attack_surface_assets
		(scope_target_id, asset_type, asset_identifier, cidr_block, source) VALUES ($1, 'network_range', '192.0.2.5/24', '192.0.2.5/24', 'manual')`, target)
	companyMustExec(t, ctx, `INSERT INTO consolidated_attack_surface_assets
		(scope_target_id, asset_type, asset_identifier, ip_address, source) VALUES
		($1, 'ip_address', '192.0.2.77', '192.0.2.77', 'manual'), ($1, 'ip_address', '198.51.100.9', '198.51.100.9', 'manual')`, target)
	consolidateTestSurface(t, target)
	assertStrings(t, companyColumn(t, ctx, `SELECT p.asset_identifier || ' > ' || c.asset_identifier
		FROM consolidated_attack_surface_relationships r
		JOIN consolidated_attack_surface_assets p ON p.id = r.parent_asset_id
		JOIN consolidated_attack_surface_assets c ON c.id = r.child_asset_id
		WHERE p.scope_target_id = $1 AND p.asset_type = 'network_range' ORDER BY 1`, target),
		[]string{"192.0.2.5/24 > 192.0.2.77", "198.51.100.0/24 > 198.51.100.9"}, "addresses in the ranges")
}

// investigationTarget is a company with this many domains on its attack surface.
func investigationTarget(t *testing.T, ctx context.Context, domains int) string {
	t.Helper()
	target := companyTestTarget(t, ctx)
	companyMustExec(t, ctx, `INSERT INTO consolidated_attack_surface_assets (scope_target_id, asset_type, asset_identifier, fqdn, asn_number, source)
		SELECT $1, 'fqdn', 'h' || n || '.example.test', 'h' || n || '.example.test', 'AS64500', 'manual' FROM generate_series(1, $2::int) n`, target, domains)
	return target
}

func callInvestigation(t *testing.T, handler http.HandlerFunc, method, target string) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	handler(w, mux.SetURLVars(httptest.NewRequest(method, "/", nil), map[string]string{"scope_target_id": target}))
	if w.Code >= 300 {
		t.Fatalf("%s answered %d: %s", method, w.Code, w.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func waitForInvestigation(t *testing.T, target string) map[string]any {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		run := callInvestigation(t, GetFQDNInvestigation, http.MethodGet, target)
		// The result count is stored just before the status, and a cancelled status comes from outside.
		if run["status"] != "pending" && run["status"] != "running" && run["execution_time"] != nil {
			return run
		}
	}
	t.Fatal("the run did not end")
	return nil
}

func replaceLookup(t *testing.T, lookup func(string) fqdnFacts) {
	t.Helper()
	before := lookupFQDN
	lookupFQDN = func(_ context.Context, fqdn string) fqdnFacts { return lookup(fqdn) }
	t.Cleanup(func() { lookupFQDN = before })
}

// Everything a host says is data. One quote, brace or zero byte in it used to lose all facts of the host.
func TestInvestigateStoresWhatAHostSays(t *testing.T) {
	ctx := companyTestDB(t)
	target := investigationTarget(t, ctx, 2)
	replaceLookup(t, func(fqdn string) fqdnFacts {
		if fqdn == "h2.example.test" {
			panic("a bug in one lookup")
		}
		return fqdnFacts{
			ResolvedIPs: []string{"192.0.2.9"},
			DNS:         map[string]interface{}{"txt_records": []string{`k="a, b"`, `{"x":1}`, "bad\x00\xffend", ""}},
			SSL:         map[string]interface{}{"issuer": "R\x00 3"},
			StatusCode:  200, Title: "Shop \xff", WebServer: "nginx",
		}
	})
	if got := callInvestigation(t, GetFQDNInvestigation, http.MethodGet, target)["status"]; got != "none" {
		t.Errorf("status before the first run = %v", got)
	}
	callInvestigation(t, InvestigateFQDNs, http.MethodPost, target)
	run := waitForInvestigation(t, target)
	if run["status"] != "success" || run["done"] != 2.0 || run["total"] != 2.0 || run["enriched_fqdns"] != 1.0 {
		t.Errorf("run = %v", run)
	}
	assertStrings(t, companyColumn(t, ctx, `SELECT unnest(txt_records) FROM consolidated_attack_surface_assets
		WHERE scope_target_id = $1 AND fqdn = 'h1.example.test'`, target),
		[]string{`k="a, b"`, `{"x":1}`, "badend", ""}, "TXT records")
	assertStrings(t, companyColumn(t, ctx, `SELECT concat_ws('|', ssl_issuer, title, web_server, status_code, asn_number, cardinality(mx_records), cardinality(resolved_ips))
		FROM consolidated_attack_surface_assets WHERE scope_target_id = $1 AND fqdn = 'h1.example.test'`, target),
		[]string{"R 3|Shop |nginx|200|AS64500|0|1"}, "other facts")
}

// Investigate took up to 14 seconds for each silent host, one after the other, inside one request.
func TestInvestigateRunsOnceWithSeveralHostsAtATimeAndStops(t *testing.T) {
	ctx := companyTestDB(t)
	target := investigationTarget(t, ctx, 200)
	release := make(chan struct{})
	var asked atomic.Int64
	replaceLookup(t, func(string) fqdnFacts {
		asked.Add(1)
		<-release
		return fqdnFacts{}
	})
	first := callInvestigation(t, InvestigateFQDNs, http.MethodPost, target)["scan_id"].(string)
	if second := callInvestigation(t, InvestigateFQDNs, http.MethodPost, target)["scan_id"]; second != first {
		t.Errorf("a second press started another run: %v, %v", first, second)
	}
	for deadline := time.Now().Add(10 * time.Second); asked.Load() < fqdnInvestigationWorkers && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if got := asked.Load(); got != fqdnInvestigationWorkers {
		t.Errorf("%d hosts at a time, want %d", got, fqdnInvestigationWorkers)
	}
	if _, _, err := CancelScan(ctx, nil, "investigate-fqdns", first, "", CancelOptions{}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if run := waitForInvestigation(t, target); run["status"] != "cancelled" {
		t.Errorf("run = %v", run)
	}
	if got := asked.Load(); got > 2*fqdnInvestigationWorkers {
		t.Errorf("%d hosts were asked after Stop", got)
	}
}

func TestSessionRefreshRunsGoWithTheirTarget(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "URL", "https://refresh.fwlab.test")
	token := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO session_tokens (id, scope_target_id, name) VALUES ($1, $2, 'sid')`, token, target)
	companyMustExec(t, ctx, `INSERT INTO session_refresh_runs (token_id, scope_target_id) VALUES ($1, $2)`, token, target)
	companyMustExec(t, ctx, `DELETE FROM scope_targets WHERE id = $1`, target)
	if left := companyColumn(t, ctx, `SELECT id::text FROM session_refresh_runs WHERE scope_target_id = $1`, target); len(left) > 0 {
		t.Errorf("%d refresh runs were left behind", len(left))
	}
}

func getJSON(t *testing.T, handler http.HandlerFunc, vars map[string]string, query string, into any) {
	t.Helper()
	w := httptest.NewRecorder()
	handler(w, mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/"+query, nil), vars))
	if w.Code != http.StatusOK {
		t.Fatalf("answered %d: %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
		t.Fatal(err)
	}
}

// The lists of a large target were too big for a browser to read. Screenshots, page bodies, recorded
// requests and raw output are only in them when the caller asks.
func TestListsLeaveOutLargeColumnsUnlessAsked(t *testing.T) {
	ctx := companyTestDB(t)
	target := largeDataTarget(t, ctx, "Wildcard", "*.lists.fwlab.test")
	companyMustExec(t, ctx, `INSERT INTO target_urls (scope_target_id, url, http_response, screenshot, roi_score)
		SELECT $1, 'https://h' || n || '.lists.fwlab.test', '<html>', 'aW1n', 50 FROM generate_series(1, 3) n`, target)
	byID, byScope := map[string]string{"id": target}, map[string]string{"scope_target_id": target}

	var servers []map[string]any
	getJSON(t, GetTargetURLsForScopeTarget, byID, "", &servers)
	if len(servers) != 3 || servers[0]["http_response"] != "" || servers[0]["screenshot"] != "" {
		t.Errorf("web servers = %v", servers)
	}
	seen := map[any]bool{}
	for _, page := range []string{"?response=true&screenshot=true&limit=2", "?response=true&screenshot=true&limit=2&offset=2"} {
		getJSON(t, GetTargetURLsForScopeTarget, byID, page, &servers)
		for _, server := range servers {
			seen[server["id"]] = true
			if server["http_response"] != "<html>" || server["screenshot"] != "aW1n" {
				t.Errorf("asked for everything, got %v", server)
			}
		}
	}
	if len(seen) != 3 {
		t.Errorf("two pages held %d different servers, want 3", len(seen))
	}

	output := "{\"url\":\"a\"}\n{\"url\":\"b\"}\n" + strings.Repeat("x", 2000)
	companyMustExec(t, ctx, `INSERT INTO httpx_scans (scan_id, domain, status, result, stdout, scope_target_id)
		VALUES (gen_random_uuid(), 'lists.fwlab.test', 'success', $2, $2, $1)`, target, output)
	var runs struct{ Scans []map[string]any }
	getJSON(t, GetHttpxScansForScopeTarget, byID, "", &runs)
	if run := runs.Scans[0]; run["result"] != "" || run["stdout"] != "" || run["result_count"] != 3.0 {
		t.Errorf("httpx run = %v", run)
	}
	getJSON(t, GetHttpxScansForScopeTarget, byID, "?output=true", &runs)
	if run := runs.Scans[0]; run["result"] != output || run["stdout"] != output {
		t.Error("asked for the output of httpx and did not get it")
	}
	crawlID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO gospider_scans (scan_id, domain, status, result, stdout, scope_target_id)
		VALUES ($2, 'lists.fwlab.test', 'success', 'a.lists.fwlab.test', $3, $1)`, target, crawlID, output)
	for query, want := range map[string]string{"": "", "?output=true": output} {
		var crawls []map[string]any
		getJSON(t, GetGoSpiderScansForScopeTarget, byID, query, &crawls)
		var crawl map[string]any
		getJSON(t, GetGoSpiderScanStatus, map[string]string{"scan_id": crawlID}, query, &crawl)
		for _, run := range append(crawls, crawl) {
			if run["result"] != "a.lists.fwlab.test" || run["stdout"] != want {
				t.Errorf("GoSpider run %q = %v", query, run)
			}
		}
	}
	companyMustExec(t, ctx, `DELETE FROM gospider_scans WHERE scan_id = $1`, crawlID)
	var scans []ScanSummary
	getJSON(t, GetAllScansForScopeTarget, byID, "", &scans)
	if len(scans) != 1 || len(scans[0].Result) > 1100 || !strings.HasSuffix(scans[0].Result, "[truncated]") {
		t.Errorf("all scans = %v", scans)
	}
	getJSON(t, GetAllScansForScopeTarget, byID, "?output=true", &scans)
	if scans[0].Result != output {
		t.Error("asked for the output of all scans and did not get it")
	}

	companyMustExec(t, ctx, `INSERT INTO consolidated_url_endpoints
		(scope_target_id, endpoint_key, url, normalized_url, domain, path, method, headers, response_headers, request_body, deleted_at)
		SELECT $1, 'k' || n, 'https://lists.fwlab.test/' || n, '/' || n, 'lists.fwlab.test', '/' || n, 'GET',
		       '{"A":"1"}', '{"B":"2"}', 'q=1', CASE WHEN n = 3 THEN NOW() END FROM generate_series(1, 3) n`, target)
	var endpoints []ConsolidatedEndpoint
	getJSON(t, GetConsolidatedURLEndpoints, byScope, "", &endpoints)
	if len(endpoints) != 3 || endpoints[0].Headers == nil || len(endpoints[0].Headers) != 0 || endpoints[0].RequestBody != "" {
		t.Errorf("endpoints = %+v", endpoints)
	}
	getJSON(t, GetConsolidatedURLEndpoints, byScope, "?details=true&limit=1&offset=1", &endpoints)
	if len(endpoints) != 1 || endpoints[0].Path != "/2" || endpoints[0].Headers["A"] != "1" || endpoints[0].ResponseHeaders["B"] != "2" || endpoints[0].RequestBody != "q=1" {
		t.Errorf("second endpoint = %+v", endpoints)
	}
	var count map[string]int
	getJSON(t, CountConsolidatedURLEndpoints, byScope, "", &count)
	if count["count"] != 2 {
		t.Errorf("count = %v, want the 2 that are not removed", count)
	}
}
