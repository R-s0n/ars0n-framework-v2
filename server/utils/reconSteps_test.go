package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func typedTestTarget(t *testing.T, ctx context.Context, targetType string) string {
	t.Helper()
	target := verdictTestTarget(t, ctx)
	if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET type = $2 WHERE id = $1`, target, targetType); err != nil {
		t.Fatal(err)
	}
	return target
}

func storedAdvice(t *testing.T, target string) map[string]any {
	t.Helper()
	return getVectorJSON(t, GetTargetAdvice, target, "")
}

func testExec(t *testing.T, ctx context.Context, query string, args ...any) {
	t.Helper()
	if _, err := dbPool.Exec(ctx, query, args...); err != nil {
		t.Fatalf("%v\n%s", err, query)
	}
}

// A Wildcard was told that content discovery and a manual crawl were blockers, and neither can run there.
func TestAdviceFitsTheTargetType(t *testing.T) {
	ctx := triageTestDB(t)
	for targetType, want := range map[string][]string{
		"Wildcard": {"subdomain_discovery", "httpx", "metadata", "nuclei", "target-selection"},
		"Company":  {"network_ranges", "ip_port_scan", "domain_discovery", "nuclei", "target-selection"},
	} {
		body := storedAdvice(t, typedTestTarget(t, ctx, targetType))
		var steps []string
		for i, item := range body["advice"].([]any) {
			advice := item.(map[string]any)
			steps = append(steps, advice["step"].(string))
			if (advice["severity"] == "blocker") != (i == 0) {
				t.Errorf("%s: %v is a %v", targetType, advice["step"], advice["severity"])
			}
			for _, field := range []string{"title", "detail", "action"} {
				if text := advice[field].(string); text == "" || strings.ContainsAny(text, "\u2013\u2014") {
					t.Errorf("%s: %s of %v is %q", targetType, field, advice["step"], text)
				}
			}
		}
		if strings.Join(steps, " ") != strings.Join(want, " ") {
			t.Errorf("%s: got steps %v, want %v", targetType, steps, want)
		}
		if body["blocked"] != 1.0 || body["state"].(map[string]any)["target_type"] != targetType {
			t.Errorf("%s: blocked %v, state %v", targetType, body["blocked"], body["state"])
		}
	}

	urlSteps := ""
	for _, item := range storedAdvice(t, typedTestTarget(t, ctx, "URL"))["advice"].([]any) {
		urlSteps += item.(map[string]any)["step"].(string) + " "
	}
	if !strings.Contains(urlSteps, "content-discovery") || strings.Contains(urlSteps, "subdomain") {
		t.Errorf("URL target: %s", urlSteps)
	}
}

func TestFinishedReconStepsLeaveTheAdvice(t *testing.T) {
	ctx := triageTestDB(t)
	target := typedTestTarget(t, ctx, "Wildcard")
	add := func(table, status string) {
		testExec(t, ctx, `INSERT INTO `+table+` (scan_id, domain, status, scope_target_id) VALUES ($1, 'example.com', $2, $3)`,
			uuid.New().String(), status, target)
	}
	add("subfinder_scans", "success")
	add("httpx_scans", "running")
	add("metadata_scans", "error")

	var got []string
	for _, item := range storedAdvice(t, target)["advice"].([]any) {
		advice := item.(map[string]any)
		got = append(got, advice["step"].(string)+"="+advice["severity"].(string))
	}
	want := "metadata=gap nuclei=gap httpx=note target-selection=note"
	if strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}

	coverage := ComputeHuntCoverage(ctx, target, "xss")
	if coverage.Total != 4 || coverage.Completed != 1 || coverage.Exhaustible {
		t.Errorf("coverage %d of %d, exhaustible %v", coverage.Completed, coverage.Total, coverage.Exhaustible)
	}
	if !strings.Contains(coverage.Message, "Add the interesting hosts as URL targets") {
		t.Errorf("message %q", coverage.Message)
	}
	if len(coverage.UnknownAxes) != 0 {
		t.Errorf("checks that could not be read: %v", coverage.UnknownAxes)
	}
}

// Every axis is SQL that only runs against a real schema, and one that fails reads as "unknown".
func TestEveryCoverageCheckCanBeRead(t *testing.T) {
	ctx := triageTestDB(t)
	for _, targetType := range []string{"URL", "Wildcard", "Company"} {
		coverage := ComputeHuntCoverage(ctx, typedTestTarget(t, ctx, targetType), "ssrf")
		if len(coverage.UnknownAxes) != 0 || coverage.Total == 0 {
			t.Errorf("%s: %d axes, could not read %v", targetType, coverage.Total, coverage.UnknownAxes)
		}
	}
}

// "Exhausted" was earned by a cancelled Nuclei run and an empty git-dumper run on an XSS goal.
func TestOnlyRunsThatTestedSomethingCountAsCoverage(t *testing.T) {
	ctx := triageTestDB(t)
	target := verdictTestTarget(t, ctx)
	const page = "http://a.test/1"
	run := func(category, tool, status, scanError string, rows ...verdictRow) {
		scanID := storeVerdictScan(t, ctx, target, tool, status, scanError, 0, rows)
		testExec(t, ctx, `UPDATE vector_scans SET category = $2 WHERE id = $1`, scanID, category)
	}
	axes := func(class string) map[string]HuntAxisStatus {
		out := map[string]HuntAxisStatus{}
		for _, axis := range ComputeHuntCoverage(ctx, target, class).Axes {
			out[axis.Key] = axis.Status
		}
		return out
	}

	run("exposed-git", "git-dumper", "completed", "")
	run("xss", "dalfox", "completed", "UNTESTED: the scan was cancelled after 1 of 2 vectors.", verdictRow{"clean", "", page})
	run("xss", "domdig", "error", "UNTESTED: this scan was interrupted.", verdictRow{"clean", "", page})
	run("redirect-ssrf", "nuclei-dast", "completed", "UNTESTED: the scan was cancelled.", verdictRow{"clean", "", page})
	run("xss", "xssfuzz", "completed", "", verdictRow{"skipped", "Out of scope", page})
	if got := axes("xss"); got["vector_scan"] != AxisNotStarted || got["nuclei"] != AxisNotStarted {
		t.Errorf("empty, cancelled and failed runs count: %v", got)
	}

	run("sqli", "sqlmap", "completed", "", verdictRow{"clean", "", page})
	if got := axes("xss")["vector_scan"]; got != AxisNotStarted {
		t.Errorf("a SQL injection run meets an XSS goal: %v", got)
	}
	if got := axes("idor")["vector_scan"]; got != AxisCompletedEmpty {
		t.Errorf("a goal without a tool category of its own: %v", got)
	}
	if got := axes("SQL injection")["vector_scan"]; got != AxisCompletedEmpty {
		t.Errorf("a finished SQL injection run: %v", got)
	}

	run("xss", "dalfox", "completed", "", verdictRow{"clean", "", page})
	run("redirect-ssrf", "nuclei-dast", "completed", "", verdictRow{"clean", "", page})
	if got := axes("cross-site scripting"); got["vector_scan"] != AxisCompletedEmpty || got["nuclei"] != AxisCompletedEmpty {
		t.Errorf("finished runs do not count: %v", got)
	}
	if got := axes("ssrf"); got["nuclei_dast_ssrf"] != AxisCompletedEmpty || got["header_ssrf"] != AxisNotStarted {
		t.Errorf("no header vector was tested: %v", got)
	}
}

// The exhausted report said that no run produced a proof while Dalfox had verified findings.
func TestCoverageNamesTheOpenFindingsOfTheGoal(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "http://a.test")
	found := func(category, tool, severity, url, triage string) {
		scanID := storeVerdictScan(t, ctx, target, tool, "completed", "", 1, []verdictRow{{"findings", "", url}})
		testExec(t, ctx, `UPDATE vector_scans SET category = $2 WHERE id = $1`, scanID, category)
		testExec(t, ctx, `INSERT INTO vector_findings (scan_id, tool, kind, severity, url, param, triage)
			VALUES ($1, $2, 'V', $3, $4, 'q', $5)`, scanID, tool, severity, url, triage)
	}
	found("xss", "dalfox", "medium", "http://a.test/search?q=1", "new")
	found("xss", "dalfox", "medium", "http://a.test/search?q=1", "new")
	found("xss", "domdig", "High", "http://a.test/page?q=1", "interesting")
	found("xss", "dalfox", "high", "http://a.test/old?q=1", "dismissed")
	found("xss", "dalfox", "high", "http://"+canaryHost()+"/xss?q=1", "new")
	found("sqli", "sqlmap", "critical", "http://a.test/item?q=1", "new")
	// Nobody can prove a finding on a host that is not in scope.
	found("xss", "dalfox", "critical", "http://waiting.a.test/item?q=1", "new")

	open := ComputeHuntCoverage(ctx, target, "Cross-site scripting").OpenFindings
	if open == nil || open.Total != 2 || len(open.Top) != 2 {
		t.Fatalf("want the two open XSS findings, got %+v", open)
	}
	if open.Top[0].Tool != "domdig" || open.Top[0].Severity != "high" || open.Top[1].URL != "http://a.test/search?q=1" {
		t.Errorf("the most severe finding does not come first: %+v", open.Top)
	}
	if open := ComputeHuntCoverage(ctx, target, "").OpenFindings; open == nil || open.Total != 3 {
		t.Errorf("without a class every finding counts, got %+v", open)
	}
}

// Runners store many failures as a status and some stderr, with nothing in the error column.
func TestAFailedRunWithNoStoredErrorIsAProblem(t *testing.T) {
	ctx := triageTestDB(t)
	target := typedTestTarget(t, ctx, "Wildcard")
	failed := uuid.New().String()
	for _, row := range [][4]string{
		{failed, "error", "Failed to get httpx results\nno rows in result set\n", ""},
		{uuid.New().String(), "cancelled", "", "a.example.com"},
		{uuid.New().String(), "success", "", "b.example.com"},
	} {
		testExec(t, ctx, `INSERT INTO metadata_scans (scan_id, domain, status, stderr, result, scope_target_id)
			VALUES ($1, 'example.com', $2, $3, $4, $5)`, row[0], row[1], row[2], row[3], target)
	}

	list := getVectorJSON(t, ListDiscoveryToolRuns, target, "")
	if list["needs_attention"] != 2.0 {
		t.Errorf("needs_attention is %v, want 2", list["needs_attention"])
	}
	diagnoses := map[string]string{}
	for _, item := range list["runs"].([]any) {
		run := item.(map[string]any)
		diagnoses[run["status"].(string)] = run["diagnosis"].(string)
		if run["scan_id"] == failed && run["reason"] != "no rows in result set" {
			t.Errorf("the failed run gives the reason %v", run["reason"])
		}
	}
	if diagnoses["error"] != "failed" || diagnoses["cancelled"] != "cancelled" || diagnoses["success"] != "ok" {
		t.Errorf("got %v", diagnoses)
	}

	req := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/", nil), map[string]string{"tool": "metadata", "scan_id": failed})
	req = req.WithContext(WithAuthUser(req.Context(), &AuthUser{ID: uuid.New().String(), Role: "admin", AuthMethod: "session"}))
	rec := httptest.NewRecorder()
	GetDiscoveryToolOutput(rec, req)
	if !strings.Contains(rec.Body.String(), `"reason":"no rows in result set"`) {
		t.Errorf("reading the run: %d %s", rec.Code, rec.Body.String())
	}
}
