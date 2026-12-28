package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils/triage"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// What the parts that attack or judge one endpoint do with a host that waits for a decision: they leave it
// out before a run, say so in one line, and keep what an earlier run found out.

func allowHosts(t *testing.T, ctx context.Context, target string, hosts ...string) {
	t.Helper()
	for _, host := range hosts {
		testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, $2, TRUE)`, target, host)
	}
}

func wantText(t *testing.T, where, got string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(got, part) {
			t.Errorf("%s says %q, want it to say %q", where, got, part)
		}
	}
}

func addEndpoint(t *testing.T, ctx context.Context, target, address string) (id string) {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := dbPool.QueryRow(ctx, `INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, domain, path, method)
		VALUES ($1, $2, $2, $3, $4, 'GET') RETURNING id::text`, target, address, u.Hostname(), u.Path).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestTheLineAboutWhatWasLeftOut(t *testing.T) {
	scope := newScanScope("app.example.com", nil, nil)
	if got := (outsideScope{}).note(scope, "endpoint"); got != "" {
		t.Errorf("nothing was left out, but the note is %q", got)
	}
	left := outsideScope{"1": "https://api.example.com/a", "2": "https://api.example.com/b", "3": "https://img.example.com/",
		"4": "https://cdn.other.test/1", "5": "https://cdn.other.test/2", "6": "https://cdn.other.test/3"}
	const advice = " If your program covers it, allow the host in the results of Manual crawling, under Hosts."
	want := "6 endpoints were left out because they are not in scope: api.example.com (2), img.example.com (1), cdn.other.test (3)." + advice
	if got := left.note(scope, "endpoint"); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	one := outsideScope{"1": "https://api.example.com/a"}
	if got, want := one.note(scope, "endpoint"), "1 endpoint was left out because it is not in scope: api.example.com (1)."+advice; got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	many := outsideScope{}
	for i := range 9 {
		many[fmt.Sprint(i)] = fmt.Sprintf("https://h%d.example.com/", i)
	}
	wantText(t, "the note about nine hosts", many.note(scope, "endpoint"), "h4.example.com (1), and 4 more hosts.")
	wantText(t, "a run with nothing else", many.nothingLeft(scope, "endpoint").Error(), "None of the 9 endpoints is in scope, so nothing was sent")

	ruled := newScanScope("app.example.com", nil, scopeRulesFor(t, "app.example.com"))
	wantText(t, "the note of a target with own rules", one.note(ruled, "endpoint"), "Change the scope rules")
}

func TestVectorsAreOnlyBuiltForHostsInScope(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	session := crawlSession(t, ctx, target)
	withQuery := func(address string) CaptureRequest {
		c := loaded(address, "xmlhttprequest")
		c.GetParams = map[string]interface{}{"q": "1"}
		return c
	}
	record(t, target, session, withQuery("https://app.example.com/search?q=1"),
		withQuery("https://api.example.com/search?q=1"), withQuery("https://api.example.com/find?q=1"))

	consolidate := func() (answer map[string]any, hosts []string) {
		_, answer = callAs(t, nil, ConsolidateAttackVectors, target, "", map[string]any{})
		rows, err := dbPool.Query(ctx, `SELECT DISTINCT domain FROM attack_vectors WHERE scope_target_id = $1 ORDER BY 1`, target)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var host string
			if err := rows.Scan(&host); err != nil {
				t.Fatal(err)
			}
			hosts = append(hosts, host)
		}
		return answer, hosts
	}
	answer, hosts := consolidate()
	if !slices.Equal(hosts, []string{"app.example.com"}) {
		t.Errorf("there are vectors on %v", hosts)
	}
	wantText(t, "the summary", fmt.Sprint(answer["summary"]), "left out because they are not in scope: api.example.com (", "allow the host")
	if left, _ := answer["not_in_scope"].(map[string]any); left["api.example.com"] == nil {
		t.Errorf("not_in_scope is %v", answer["not_in_scope"])
	}

	allowHosts(t, ctx, target, "api.example.com")
	answer, hosts = consolidate()
	if !slices.Equal(hosts, []string{"api.example.com", "app.example.com"}) || strings.Contains(fmt.Sprint(answer["summary"]), "left out") {
		t.Errorf("once the host is allowed there are vectors on %v and the summary is %v", hosts, answer["summary"])
	}
}

func TestWhatIsAddedByHandIsKeptAndSaysThatNothingIsSentYet(t *testing.T) {
	ctx, target := vectorStoreTarget(t, "https://app.example.com")
	answer := pasteVector(t, target, attackVectorRequest{RawRequest: "GET /a?q=1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n"})
	wantText(t, "the answer for a vector", fmt.Sprint(answer["summary"]), "No scan sends anything to api.example.com yet", "allow the host")

	_, answer = callAs(t, nil, AddManualEndpoint, target, "", map[string]string{"urls": "/own\nhttps://api.example.com/x"})
	if answer["added"] != 2.0 {
		t.Errorf("added %v endpoints, want 2", answer["added"])
	}
	wantText(t, "the answer for an endpoint", fmt.Sprint(answer["note"]), "Nothing is sent there yet", "api.example.com (1)", "allow the host")
	_, answer = callAs(t, nil, AddManualEndpoint, target, "", map[string]string{"urls": "/own2"})
	if answer["note"] != "" {
		t.Errorf("an endpoint in scope got the note %v", answer["note"])
	}
	_ = ctx
}

// A run of the reflection probe and of the triage on a target whose second host waits for a decision.
func TestInvestigateLeavesOutAWaitingHostAndKeepsItsResults(t *testing.T) {
	target := newInvestigateTarget(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body><p>1 item</p></body></html>")
	}, recordedInput{method: "GET", target: "/items?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/other?q=chair", point: "query", param: "q"})
	var waiting string
	for id, name := range target.vectors {
		if name == "GET /other" {
			waiting = id
		}
	}
	testExec(t, target.ctx, `UPDATE attack_vectors SET domain = 'api.example.test', port = 443, scheme = 'https',
		evidence_url = 'https://api.example.test/other?q=chair',
		raw_request = E'GET /other?q=chair HTTP/1.1\\r\\nHost: api.example.test\\r\\n\\r\\n' WHERE id = $1`, waiting)
	testExec(t, target.ctx, `INSERT INTO vector_reflection_probes (scope_target_id, vector_id, insertion_point, parameter, status, survived, probed_at)
		VALUES ($1, $2, 'query', 'q', 'reflected_raw', '{<}', NOW() - INTERVAL '1 day')`, target.id, waiting)

	probe, err := StartReflectionProbe(target.ctx, target.id)
	if err != nil {
		t.Fatal(err)
	}
	status, message := waitForReflectionRun(target.ctx, probe)
	if status != "completed" {
		t.Fatalf("the reflection probe ended as %q: %s", status, message)
	}
	const left = "1 attack vector was left out because it is not in scope: api.example.test (1)."
	wantText(t, "the reflection probe", message, left, "allow the host")
	var stored string
	if err := dbPool.QueryRow(target.ctx, `SELECT string_agg(status, ',') FROM vector_reflection_probes WHERE vector_id = $1 AND probed_at < NOW() - INTERVAL '1 hour'`, waiting).Scan(&stored); err != nil || stored != "reflected_raw" {
		t.Errorf("the earlier result of the waiting vector is %q, %v", stored, err)
	}

	run := target.start(quickSettings(triage.ClassSQL))
	status, message, rows := target.finish(run)
	if status != "completed" {
		t.Fatalf("the triage ended as %q: %s", status, message)
	}
	wantText(t, "the triage", message, left, "allow the host")
	if len(rows) == 0 || slices.ContainsFunc(rows, func(r TriageVerdictRow) bool { return r.VectorID == waiting }) {
		t.Errorf("%d results, and the waiting vector must have none", len(rows))
	}

	// Nothing else to do: the run does not start and says why.
	testExec(t, target.ctx, `DELETE FROM attack_vectors WHERE scope_target_id = $1 AND id <> $2`, target.id, waiting)
	if _, err := StartReflectionProbe(target.ctx, target.id); err == nil {
		t.Error("a reflection probe with nothing in scope started")
	} else {
		wantText(t, "the refusal of the probe", err.Error(), "The only attack vector is not in scope, so nothing was sent", "allow the host")
	}
	if _, err := StartTriageRun(target.ctx, target.id); err == nil {
		t.Error("a triage with nothing in scope started")
	} else {
		wantText(t, "the refusal of the triage", err.Error(), "The only attack vector is not in scope, so nothing was sent")
	}
}

func TestEndpointValidationKeepsTheVerdictOfAWaitingHost(t *testing.T) {
	ctx := triageTestDB(t)
	targetID, runID := limitTestScan(t, ctx, "/page/", 2, limitTestServer("/page/"))
	waiting := addEndpoint(t, ctx, targetID, "https://api.example.test/v1")
	testExec(t, ctx, `UPDATE consolidated_url_endpoints SET validation_status = 'valid', validation_reason_code = 'valid.ok' WHERE id = $1`, waiting)

	pre := RunEndpointScanPreflight(targetID, true)
	if pre.Total != 2 {
		t.Errorf("the run counts %d endpoints, want 2", pre.Total)
	}
	const left = "1 endpoint was left out because it is not in scope: api.example.test (1)."
	wantText(t, "the start", pre.LeftOut, left, "allow the host")

	executeEndpointScan(runID, targetID, limitTestProbe(200), pre.Total)
	verdict := func() (status, reason string) {
		if err := dbPool.QueryRow(ctx, `SELECT validation_status, validation_reason_code FROM consolidated_url_endpoints WHERE id = $1`, waiting).
			Scan(&status, &reason); err != nil {
			t.Fatal(err)
		}
		return status, reason
	}
	if status, reason := verdict(); status != "valid" || reason != "valid.ok" {
		t.Errorf("the earlier verdict became %s, %s", status, reason)
	}
	var results int
	var investigation, assumptions string
	if err := dbPool.QueryRow(ctx, `SELECT (SELECT count(*) FROM endpoint_validation_results WHERE scope_target_id = $1 AND url LIKE '%api.example.test%'),
		(SELECT COALESCE(error, '') FROM endpoint_investigation_scans WHERE scope_target_id = $1),
		(SELECT COALESCE(assumptions::text, '') FROM endpoint_validation_scans WHERE scope_target_id = $1)`, targetID).
		Scan(&results, &investigation, &assumptions); err != nil {
		t.Fatal(err)
	}
	if results != 0 {
		t.Errorf("%d results were stored for an endpoint that nobody asked", results)
	}
	wantText(t, "the investigation", investigation, left)
	wantText(t, "the validation", assumptions, left)

	// A verdict that did not come from a request never replaces one that did.
	run := &validationRun{ctx: ctx, scanID: uuid.NewString(), scopeTargetID: targetID, scope: LoadScanScope(targetID)}
	testExec(t, ctx, `INSERT INTO endpoint_validation_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'running')`, run.scanID, targetID)
	testExec(t, ctx, `UPDATE endpoint_validation_scans SET status = 'success' WHERE scan_id = $1`, run.scanID)
	run.commit([]ValidationVerdict{{EndpointID: waiting, EndpointKey: "k", URL: "https://api.example.test/v1", Method: "GET",
		Status: "skipped", ReasonCode: "skipped.out_of_scope", Evidence: map[string]interface{}{}}})
	if status, reason := verdict(); status != "valid" || reason != "valid.ok" {
		t.Errorf("a skipped endpoint lost its verdict: %s, %s", status, reason)
	}

	testExec(t, ctx, `DELETE FROM consolidated_url_endpoints WHERE scope_target_id = $1 AND id <> $2`, targetID, waiting)
	if pre = RunEndpointScanPreflight(targetID, true); pre.HTTPStatus != http.StatusBadRequest {
		t.Errorf("a run with nothing in scope answers %d", pre.HTTPStatus)
	}
	wantText(t, "the refusal", pre.Reason, "The only endpoint is not in scope", "allow the host")
}

// A site that sends visitors on to a sister host is still checked where the target is.
func TestValidationStaysOnTheTargetWhenItsRealHostIsNotInScope(t *testing.T) {
	ctx := triageTestDB(t)
	targetID, _ := limitTestScan(t, ctx, "/page/", 1, limitTestServer("/page/"))
	scanID := uuid.NewString()
	testExec(t, ctx, `INSERT INTO endpoint_validation_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'pending')`, scanID, targetID)
	probe := limitTestProbe(200)
	probe.ConfiguredCanonical, probe.CanonicalBaseURL = false, "https://www2.example.test"
	ExecuteEndpointValidation(scanID, targetID, probe)
	var status, assumptions string
	if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(assumptions::text, '') FROM endpoint_validation_scans WHERE scan_id = $1`, scanID).
		Scan(&status, &assumptions); err != nil {
		t.Fatal(err)
	}
	if status != "success" {
		t.Errorf("the validation ended as %q", status)
	}
	wantText(t, "the validation", assumptions, "www2.example.test, which is not in scope, so this run stayed on 127.0.0.1", "allow the host")
}

func TestAFuzzStepForAWaitingHostSaysHowToAllowIt(t *testing.T) {
	scope := newScanScope("app.example.com", nil, nil)
	step := FuzzStep{Tool: "ffuf", FFUFMode: "clusterbomb", Scheme: "https", RawRequest: "GET /{{p01}} HTTP/1.1\nHost: api.example.com\n\n",
		Positions: []FuzzPosition{{Token: "{{p01}}", Wordlist: "builtin-small"}}}
	out := RenderFuzzStep(context.Background(), step, scope, "/tmp/r", "/tmp/o")
	if !out.OutOfScope {
		t.Error("the step is not marked as out of scope, so the run would call it refused")
	}
	wantText(t, "the step", strings.Join(out.Errors, " "), "Nothing was sent to api.example.com", "allow the host")

	names := map[string]*ScanScope{
		"include the whole domain": scope,
		"Change the scope rules":   newScanScope("app.example.com", nil, scopeRulesFor(t, "app.example.com")),
		"allow the hosts":          newScanScope("10.0.0.1", nil, nil),
	}
	for want, scope := range names {
		wantText(t, "the advice for a list of names", scope.howToAllowNames(), want)
	}
}

func TestAdviceCountsOnlyWhatIsInScope(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	addEndpoint(t, ctx, target, "https://app.example.com/a")
	addEndpoint(t, ctx, target, "https://api.example.com/a")
	addEndpoint(t, ctx, target, "https://cdn.other.test/a.js")
	for _, host := range []string{"app.example.com", "api.example.com"} {
		testExec(t, ctx, `INSERT INTO attack_vectors (id, scope_target_id, vector_key, method, scheme, domain, port, path, insertion_point, parameters, evidence_url)
			VALUES ($1, $2, $3, 'GET', 'https', $3, 443, '/', 'query', '{q}', '')`, uuid.NewString(), target, host)
		testExec(t, ctx, `INSERT INTO discovered_endpoints (scan_id, scan_type, scope_target_id, url, domain, path, normalized_path, status_code)
			VALUES ($1, 'katana', $2, $3, $4, '/', '/', 403)`, uuid.NewString(), target, "https://"+host+"/admin", host)
	}
	s := readTargetState(ctx, target)
	if s.Endpoints != 1 || s.Vectors != 1 || s.VectorsByPoint["query"] != 1 || s.DeniedEndpoints != 1 || len(s.Unreadable) > 0 {
		t.Errorf("counted %d endpoints, %d vectors, %d query vectors and %d denied ones, unreadable %v; want 1 each",
			s.Endpoints, s.Vectors, s.VectorsByPoint["query"], s.DeniedEndpoints, s.Unreadable)
	}
	// The host of somebody else needs no decision.
	if !slices.Equal(s.WaitingHosts, []string{"api.example.com"}) {
		t.Errorf("waiting hosts are %v", s.WaitingHosts)
	}
	advice := func(s TargetState) string {
		raw, _ := json.Marshal(adviseOnState(s))
		return string(raw)
	}
	wantText(t, "the advice", advice(s), "Endpoints were found on api.example.com. No tool sends anything there until you allow it.")

	allowHosts(t, ctx, target, "api.example.com")
	if s = readTargetState(ctx, target); s.Endpoints != 2 || s.Vectors != 2 || s.DeniedEndpoints != 2 || strings.Contains(advice(s), "waiting for your decision") {
		t.Errorf("once the host is allowed: %+v", s)
	}
}

func TestGraphQLDetectionRefusesAWaitingHostWithAReason(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test")
	// The host has to be refused before anything is asked, so the address must not answer.
	body, _ := json.Marshal(map[string]string{"host": "http://127.0.0.1:1", "scope_target_id": target})
	req, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rec := httptest.NewRecorder()
	DetectGraphQLEndpoints(rec, mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)).WithContext(req), nil))
	if rec.Code != http.StatusConflict {
		t.Errorf("answered %d", rec.Code)
	}
	wantText(t, "the refusal", rec.Body.String(), "Nothing was sent to 127.0.0.1", "allow the host")
}
