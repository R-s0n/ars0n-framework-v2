package utils

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func verdictTestTarget(t *testing.T, ctx context.Context) string {
	t.Helper()
	target := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active)
		VALUES ($1, 'URL', 'Passive', $2, FALSE)`, target, "http://"+target+".test"); err != nil {
		t.Fatalf("create scope target: %v", err)
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, target)
	})
	return target
}

// verdictRow is one per vector result. An empty url means the framework's own control.
type verdictRow struct{ status, reason, url string }

func storeVerdictScan(t *testing.T, ctx context.Context, target, tool, status, scanError string, findings int, rows []verdictRow) string {
	t.Helper()
	scanID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO vector_scans (id, scope_target_id, category, tool, status, error, finding_count,
		                          total_vectors, eligible_vectors, completed_vectors, completed_at)
		VALUES ($1, $2, 'cmdi', $3, $4, NULLIF($5, ''), $6, 3, 3, 3,
		        CASE WHEN $4 = 'running' THEN NULL ELSE NOW() END)`,
		scanID, target, tool, status, scanError, findings); err != nil {
		t.Fatalf("create scan: %v", err)
	}
	for _, row := range rows {
		url := row.url
		if url == "" {
			url = "http://" + canaryHost() + "/cmdi?q=1"
		}
		if err := recordScanTargetIdentity(ctx, scanID, identityFor("x", false, true, false, url),
			row.status, row.reason, 0); err != nil {
			t.Fatalf("store row: %v", err)
		}
	}
	return scanID
}

// The whole point of the verdict is that "0 findings" is not a result on its own. A run that stopped
// after 8 of 53 vectors, a run that rejected its own command line and a run that had nothing to scan
// all rendered as a clean scan, and all were believed.
func TestOnlyARunThatTestedSomethingAndFinishedIsClean(t *testing.T) {
	ctx := triageTestDB(t)
	target := verdictTestTarget(t, ctx)
	const a, b = "http://a.test/1", "http://a.test/2"
	control := verdictRow{"findings", "the control fired", ""}
	cases := []struct {
		name, status, scanError string
		findings                int
		rows                    []verdictRow
		want, reason            string
	}{
		{"finished everything, found nothing", "completed", "", 0,
			[]verdictRow{control, {"clean", "", a}}, verdictClean, ""},
		{"finished everything, found something", "completed", "", 2,
			[]verdictRow{control, {"findings", "", a}, {"skipped", "not reachable", b}}, verdictClean, ""},
		{"a blank error is no error", "completed", "  \n\t ", 0,
			[]verdictRow{{"clean", "", a}}, verdictClean, ""},
		{"only the control ran", "completed", "", 0,
			[]verdictRow{control}, verdictNothingTested, "This target had nothing for the tool to test."},
		{"only a reused control", "completed", "", 0,
			[]verdictRow{{canaryReusedStatus, "passed earlier", ""}}, verdictNothingTested, "This target had nothing for the tool to test."},
		{"every vector was skipped", "completed", "", 0,
			[]verdictRow{control, {"skipped", "it cannot reach a header", a}, {"skipped", "it cannot reach a header", b}},
			verdictNothingTested, "it cannot reach a header"},
		{"every vector failed", "completed", "", 0,
			[]verdictRow{control, {"error", "Not tested: the page answered 404", a}}, verdictNothingTested, "the page answered 404"},
		{"the session died partway", "completed", "UNTESTED: the scan stopped after 1 of 2 vectors.", 0,
			[]verdictRow{{"clean", "", a}, {"error", "UNTESTED: stopped", b}}, verdictUnverified, "the scan stopped after 1 of 2 vectors."},
		{"untested rows and no scan error", "completed", "", 0,
			[]verdictRow{{"clean", "", a}, {"error", "timed out after 30m0s", b}}, verdictUnverified, "timed out after 30m0s"},
		{"the control failed", "completed", "The control FAILED, so this scan is UNVERIFIED.", 0,
			[]verdictRow{{"error", "failed", ""}, {"clean", "", a}}, verdictUnverified, "The control FAILED, so this scan is UNVERIFIED."},
		{"found something and then crashed", "completed", "", 1,
			[]verdictRow{{"error", "it CRASHED", a}}, verdictUnverified, "it CRASHED"},
		{"the api restarted", "error", "UNTESTED: this scan was interrupted by a server restart.", 0,
			[]verdictRow{{"clean", "", a}}, verdictUnverified, "this scan was interrupted by a server restart."},
		{"still going", "running", "", 0, nil, verdictRunning, ""},
	}
	for _, c := range cases {
		scanID := storeVerdictScan(t, ctx, target, "verdict-"+uuid.New().String()[:8], c.status, c.scanError, c.findings, c.rows)
		verdict, reason, err := readVectorVerdict(ctx, scanID)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if verdict != c.want || reason != c.reason {
			t.Errorf("%s: got %q (%q), want %q (%q)", c.name, verdict, reason, c.want, c.reason)
		}
	}
}

// The SQL that leaves the control out has to agree with the Go that does.
func TestTheControlIsRecognisedTheSameWayInSQLAndGo(t *testing.T) {
	ctx := triageTestDB(t)
	host := canaryHost()
	bare := hostWithoutPort(host)
	for _, url := range []string{
		"http://" + host + "/cmdi?q=1", "http://" + bare, "HTTP://" + strings.ToUpper(bare) + "/x", "https://u:p@" + host + "/",
		"http://" + bare + ".example.com/", "http://not" + bare + "/", "http://a.test/?next=http://" + host + "/",
		"http://a.test/" + bare, "", "a.test/x", "http://" + bare + "?q=1",
	} {
		var inSQL bool
		if err := dbPool.QueryRow(ctx, `SELECT `+controlURLSQL("u.url")+` FROM (SELECT $1::text AS url) u`, url).Scan(&inSQL); err != nil {
			t.Fatal(err)
		}
		if inGo := findingIsCanary(url); inSQL != inGo {
			t.Errorf("%q: SQL says %v, Go says %v", url, inSQL, inGo)
		}
	}
}

func getVectorJSON(t *testing.T, handler http.HandlerFunc, target, tool string) map[string]any {
	t.Helper()
	req := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/", nil), map[string]string{"scope_target_id": target, "tool": tool})
	rec := httptest.NewRecorder()
	handler(rec, req)
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	return out
}

// The card, the history and the results window are three endpoints, and they used to give three answers.
func TestEveryAttackScanEndpointGivesTheSameVerdict(t *testing.T) {
	ctx := triageTestDB(t)
	target := verdictTestTarget(t, ctx)
	scanID := storeVerdictScan(t, ctx, target, "graphw00f", "completed", "", 0, []verdictRow{
		{"findings", "the control fired", ""}, {"skipped", "Out of scope: nothing was sent.", "http://a.test/graphql"}})
	for _, severity := range []string{"high", "high"} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO vector_findings (scan_id, tool, severity, url) VALUES ($1, 'graphw00f', $2, $3)`,
			scanID, severity, "http://"+canaryHost()+"/graphql"); err != nil {
			t.Fatal(err)
		}
	}

	status := getVectorJSON(t, GetVectorScanStatus, target, "graphw00f")
	run := getVectorJSON(t, GetVectorScanRuns("graphql"), target, "graphw00f")["runs"].([]any)[0].(map[string]any)
	results := getVectorJSON(t, GetVectorResults("graphql"), target, "graphw00f")
	for name, scan := range map[string]map[string]any{
		"status": status["scan"].(map[string]any), "runs": run, "results": results["scan"].(map[string]any),
	} {
		if scan["verdict"] != verdictNothingTested || scan["verdict_reason"] != "Out of scope: nothing was sent." {
			t.Errorf("%s: got %v (%v)", name, scan["verdict"], scan["verdict_reason"])
		}
	}
	if counts := status["severity_counts"].(map[string]any); len(counts) != 0 {
		t.Errorf("the framework's own control hits are counted as findings on the target: %v", counts)
	}
	if findings := results["findings"].([]any); len(findings) != 0 {
		t.Errorf("control hits listed as findings: %v", findings)
	}
}

// While a tool runs again, its results window still opens the run that is counted.
func TestResultsOfAChosenRun(t *testing.T) {
	ctx := triageTestDB(t)
	target, other := verdictTestTarget(t, ctx), verdictTestTarget(t, ctx)
	older := storeVerdictScan(t, ctx, target, "sqlmap", "completed", "", 1, nil)
	newer := storeVerdictScan(t, ctx, target, "sqlmap", "running", "", 0, nil)
	foreign := storeVerdictScan(t, ctx, other, "sqlmap", "completed", "", 1, nil)
	if _, err := dbPool.Exec(ctx, `UPDATE vector_scans SET created_at = created_at - interval '1 hour' WHERE id = $1`, older); err != nil {
		t.Fatal(err)
	}

	for asked, want := range map[string]any{"": newer, older: older, newer: newer, foreign: nil, "no-id": nil} {
		req := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/?scan_id="+asked, nil),
			map[string]string{"scope_target_id": target, "tool": "sqlmap"})
		rec := httptest.NewRecorder()
		GetVectorResults("sqli")(rec, req)
		out := map[string]any{}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("scan_id=%q: status %d: %s", asked, rec.Code, rec.Body.String())
		}
		if out["scan_id"] != want {
			t.Errorf("scan_id=%q: got the results of %v, want %v", asked, out["scan_id"], want)
		}
	}
}

func eligibleReport(tool VectorTool) VectorEligibilityReport {
	return BuildVectorEligibility(tool, []vectorRow{{ID: "v1", InsertionPoint: "query", Method: "GET", Parameters: []string{"q"}}}, nil, nil, nil)
}

func TestOneRunOfAToolAtATimeOnATarget(t *testing.T) {
	ctx := triageTestDB(t)
	target := verdictTestTarget(t, ctx)
	sqlmap, _ := VectorToolByKey("sqlmap")

	const starts = 8
	ids, refusals := make([]string, starts), make([]error, starts)
	var wg sync.WaitGroup
	for i := range starts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ids[i], refusals[i] = createVectorScan(ctx, target, sqlmap, eligibleReport(sqlmap), nil)
		}()
	}
	wg.Wait()
	started := ""
	for i := range starts {
		if refusals[i] == nil {
			if started != "" {
				t.Fatalf("two runs started: %s and %s", started, ids[i])
			}
			started = ids[i]
		}
	}
	for _, err := range refusals {
		var refusal *VectorScanRefusal
		if err != nil && (!errors.As(err, &refusal) || refusal.Status != http.StatusConflict || refusal.ScanID != started) {
			t.Errorf("a refused start does not name the running scan %s: %#v", started, err)
		}
	}

	other, _ := VectorToolByKey("ghauri")
	if _, err := createVectorScan(ctx, target, other, eligibleReport(other), nil); err != nil {
		t.Errorf("a different tool was refused: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `UPDATE vector_scans SET status = 'completed' WHERE id = $1`, started); err != nil {
		t.Fatal(err)
	}
	if _, err := createVectorScan(ctx, target, sqlmap, eligibleReport(sqlmap), nil); err != nil {
		t.Errorf("the next run was refused after the last one ended: %v", err)
	}
}

func TestARunWithNothingToTestIsRefused(t *testing.T) {
	ctx := triageTestDB(t)
	target := verdictTestTarget(t, ctx)
	start := func(tool string) (int, map[string]string) {
		req := mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", nil), map[string]string{"scope_target_id": target, "tool": tool})
		rec := httptest.NewRecorder()
		RunVectorScan(rec, req)
		body := map[string]string{}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: %s", tool, rec.Body.String())
		}
		return rec.Code, body
	}
	for tool, want := range map[string]string{
		"graphw00f":     "graphw00f has no endpoint to test. Pick at least one endpoint on its Targets tab.",
		"git-dumper":    "Pick at least one endpoint on its Targets tab.",
		"jwt-tool":      "It needs a JSON Web Token in the captured traffic.",
		"upload-bypass": "It needs a captured request that uploads a file, picked on its Targets tab.",
		"sqlmap":        "This target has no attack vectors yet. Consolidate attack vectors first.",
	} {
		code, body := start(tool)
		if code != http.StatusBadRequest || body["error"] != "nothing_to_test" || !strings.Contains(body["message"], want) {
			t.Errorf("%s: got %d %v, want %q", tool, code, body, want)
		}
	}

	if _, err := dbPool.Exec(ctx, `
		INSERT INTO attack_vectors (id, scope_target_id, vector_key, method, scheme, domain, port, path, insertion_point, parameters, evidence_url)
		VALUES ($1, $2, 'k', 'GET', 'http', $3, 80, '/', 'query', '{url}', $4)`,
		uuid.New().String(), target, target+".test", "http://"+target+".test/?url=1"); err != nil {
		t.Fatal(err)
	}
	code, body := start("ssrfmap")
	if code != http.StatusBadRequest || !strings.Contains(body["message"], "SSRFmap cannot test any of the attack vectors here (1). SSRFmap needs a finding on this vector.") {
		t.Errorf("a tool that needs an earlier finding: got %d %v", code, body)
	}
	var stored int
	if err := dbPool.QueryRow(ctx, `SELECT count(*) FROM vector_scans WHERE scope_target_id = $1`, target).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("%d refused runs were stored (%v)", stored, err)
	}
}

// The scope refusal and the outcome of every token are stored by URL, and one page can hand out two.
func TestEveryTokenKeepsItsOwnRow(t *testing.T) {
	ctx := triageTestDB(t)
	target := verdictTestTarget(t, ctx)
	scanID := storeVerdictScan(t, ctx, target, "jwt-tool", "completed", "", 0, nil)
	for _, url := range []string{"http://a.test/api", "http://a.test/api", "", ""} {
		row := vectorRow{ID: uuid.New().String(), IsToken: true, IsGraphQLTarget: true, EvidenceURL: url}
		if err := recordScanTargetIdentity(ctx, scanID,
			identityFor(row.ID, false, true, false, row.scanRowURL()), "clean", "", 0); err != nil {
			t.Fatal(err)
		}
	}
	var rows int
	if err := dbPool.QueryRow(ctx, `SELECT count(*) FROM vector_scan_vectors WHERE scan_id = $1`, scanID).Scan(&rows); err != nil || rows != 4 {
		t.Errorf("4 tokens left %d rows (%v)", rows, err)
	}
	if got := (vectorRow{EvidenceURL: "http://a.test/x"}).scanRowURL(); got != "http://a.test/x" {
		t.Errorf("an ordinary row is stored under %q", got)
	}
}

// jwt_tool sends its forgeries to an address from its settings, which nothing compared with scope.
func TestTheAddressForgedTokensGoToIsInScope(t *testing.T) {
	scope := newScanScope("example.com", nil, []ScopeRule{
		{Effect: EffectAllow, Kind: KindSubtree, Value: "example.com", Enabled: true},
		{Effect: EffectDeny, Kind: KindHost, Value: "admin.example.com", Enabled: true},
	})
	for sentTo, want := range map[string]string{
		"":                                  "",
		"https://app.example.com/profile":   "",
		"https://admin.example.com/profile": "DENY admin.example.com",
		"https://example.net/profile":       "no scope rule allows it",
		"not an address":                    "no scope rule allows it",
	} {
		for _, found := range []vectorRow{{IsToken: true}, {IsToken: true, Scheme: "https", Domain: "app.example.com", Path: "/"}} {
			found.SentTo = sentTo
			if why := vectorScopeRefusal(scope, found); (want == "") != (why == "") || !strings.Contains(why, want) {
				t.Errorf("token from %q sent to %q: refused with %q, want %q", found.Domain, sentTo, why, want)
			}
		}
	}
}

// Upload_Bypass and jwt_tool read lists of their own, and said a target with 33 vectors had none.
func TestAnEmptyToolListSaysWhatTheToolNeeds(t *testing.T) {
	ctx := triageTestDB(t)
	target := verdictTestTarget(t, ctx)
	for _, key := range []string{"a", "b"} {
		testExec(t, ctx, `
			INSERT INTO attack_vectors (id, scope_target_id, vector_key, method, scheme, domain, port, path, insertion_point, parameters)
			VALUES ($1, $2, $3, 'GET', 'http', $4, 80, '/', 'query', '{q}')`, uuid.New().String(), target, key, target+".test")
	}
	for tool, needs := range map[string]string{"jwt-tool": "a JSON Web Token", "upload-bypass": "uploads a file"} {
		body := getVectorJSON(t, GetVectorSelection, target, tool)
		if body["total"] != 0.0 || body["target_vectors"] != 2.0 || !strings.Contains(body["needs"].(string), needs) {
			t.Errorf("%s: total %v, target_vectors %v, needs %v", tool, body["total"], body["target_vectors"], body["needs"])
		}
	}
	if body := getVectorJSON(t, GetVectorSelection, target, "sqlmap"); body["total"] != 2.0 || body["nothing_to_test"] != "" {
		t.Errorf("sqlmap: %v, %v", body["total"], body["nothing_to_test"])
	}
}
