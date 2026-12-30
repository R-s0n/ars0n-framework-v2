package main

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

func getProgressHTTP(t *testing.T, r http.Handler, targetID string, user *utils.AuthUser) (int, utils.TargetProgress, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/scopetarget/"+targetID+"/progress", nil)
	req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	var out utils.TargetProgress
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode GET /progress: %v (body=%s)", err, rec.Body.String())
		}
	}
	return rec.Code, out, rec.Body.String()
}

func putProgressMarkHTTP(t *testing.T, r http.Handler, targetID string, user *utils.AuthUser, step, item, state string) (int, utils.TargetProgress, string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{
		"step":  step,
		"item":  item,
		"state": state,
	})
	req := httptest.NewRequest(http.MethodPut, "/scopetarget/"+targetID+"/progress/marks", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", user.CSRFToken)
	req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	var out utils.TargetProgress
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode PUT /progress/marks: %v (body=%s)", err, rec.Body.String())
		}
	}
	return rec.Code, out, rec.Body.String()
}

func findLesson(t *testing.T, p utils.TargetProgress, path string) utils.LessonProgress {
	t.Helper()
	for _, l := range p.Lessons {
		if l.Path == path {
			return l
		}
	}
	t.Fatalf("lesson %q not found in %+v", path, p.Lessons)
	return utils.LessonProgress{}
}

func findStep(t *testing.T, l utils.LessonProgress, key string) utils.StepProgress {
	t.Helper()
	for _, s := range l.Steps {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("step %q not found in lesson %q (%+v)", key, l.Path, l.Steps)
	return utils.StepProgress{}
}

func TestWorkflowProgressAllRulesAndNothingToDo(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID := uuid.New().String()
	companyID := uuid.New().String()
	wildcard1ID := uuid.New().String()
	wildcard2ID := uuid.New().String()
	urlID := uuid.New().String()
	wfID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM tool_preferences WHERE scope_target_id = ANY($1::uuid[])`, []string{companyID, wildcard1ID, wildcard2ID, urlID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{companyID, wildcard1ID, wildcard2ID, urlID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = $1`, wfID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})

	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Progress Tester', 'member')`,
		userID, "prog-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "prog@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Company', 'Passive', 'Northwind Group', false, 'workspace', $4),
		($2, 'Wildcard', 'Passive', '*.northwind.example', false, 'workspace', $4),
		($3, 'URL', 'Passive', 'https://app.northwind.example', false, 'workspace', $4)`,
		companyID, wildcard1ID, urlID, userID); err != nil {
		t.Fatalf("insert targets: %v", err)
	}

	// Rule 11 & 12: Fresh Company target starts at 0% with 11 lessons; reading never writes marks.
	code, p0, body := getProgressHTTP(t, r, companyID, user)
	if code != http.StatusOK {
		t.Fatalf("GET /progress returned %d: %s", code, body)
	}
	if p0.Percent != 0 || p0.LessonsDone != 0 || p0.LessonsTotal != 11 {
		t.Fatalf("fresh company progress = %d%% (%d/%d), want 0%% (0/11)", p0.Percent, p0.LessonsDone, p0.LessonsTotal)
	}
	if p0.NextLesson == nil || p0.NextLesson.Path != "network-ranges" {
		t.Fatalf("fresh company next_lesson = %+v, want network-ranges", p0.NextLesson)
	}
	var markCount int
	_ = dbPool.QueryRow(ctx, `SELECT count(*) FROM workflow_step_marks WHERE scope_target_id = $1`, companyID).Scan(&markCount)
	if markCount != 0 {
		t.Fatalf("GET /progress wrote %d marks; reading must not mutate state", markCount)
	}

	// Rule 1: Cancelled and failed runs do NOT finish a step; finished run (even with 0 results) DOES.
	if _, err := dbPool.Exec(ctx, `INSERT INTO amass_intel_scans (scan_id, company_name, status, result, scope_target_id) VALUES
		($1, 'Northwind Group', 'cancelled', '', $3),
		($2, 'Northwind Group', 'error', '', $3)`, uuid.New().String(), uuid.New().String(), companyID); err != nil {
		t.Fatalf("insert failed/cancelled amass_intel_scans: %v", err)
	}
	_, p1, _ := getProgressHTTP(t, r, companyID, user)
	nr := findLesson(t, p1, "network-ranges")
	if findStep(t, nr, "company/network-ranges/amass-intel").State != "todo" {
		t.Fatalf("cancelled/error amass_intel should stay todo, got %+v", nr.Steps)
	}

	// Server refuses marking a tool step done (400), unknown step (400), and cross-workflow step (400).
	if c, _, _ := putProgressMarkHTTP(t, r, companyID, user, "company/network-ranges/amass-intel", "", "done"); c != http.StatusBadRequest {
		t.Fatalf("marking tool step done returned %d, want 400", c)
	}
	if c, _, _ := putProgressMarkHTTP(t, r, companyID, user, "company/no-such-lesson/step", "", "skipped"); c != http.StatusBadRequest {
		t.Fatalf("unknown step returned %d, want 400", c)
	}
	if c, _, _ := putProgressMarkHTTP(t, r, companyID, user, "url/authentication/authentication", "", "done"); c != http.StatusBadRequest {
		t.Fatalf("cross-workflow step returned %d, want 400", c)
	}

	// Rule 1: Successful amass_intel with 0 results finishes the step.
	if _, err := dbPool.Exec(ctx, `INSERT INTO amass_intel_scans (scan_id, company_name, status, result, scope_target_id) VALUES ($1, 'Northwind Group', 'success', '', $2)`,
		uuid.New().String(), companyID); err != nil {
		t.Fatalf("insert success amass_intel_scans: %v", err)
	}
	// Rule 3: Skip metabigor-company, then run ConsolidateNetworkRanges with 0 results -> 2 done + 1 skipped = 100%!
	if c, _, b := putProgressMarkHTTP(t, r, companyID, user, "company/network-ranges/metabigor-company", "", "skipped"); c != http.StatusOK {
		t.Fatalf("skip metabigor returned %d: %s", c, b)
	}
	if _, err := utils.ConsolidateNetworkRanges(companyID); err != nil {
		t.Fatalf("ConsolidateNetworkRanges (0 results): %v", err)
	}

	_, p2, _ := getProgressHTTP(t, r, companyID, user)
	nr2 := findLesson(t, p2, "network-ranges")
	if nr2.State != "done" || nr2.Percent != 100 || nr2.StepsDone != 2 || nr2.StepsTotal != 2 {
		t.Fatalf("network-ranges with 2 done + 1 skipped = %+v, want done 100%% (2/2)", nr2)
	}

	// Rule 5 (upstream Nothing to do): network-ranges finished with 0 ranges -> live-web-servers & url-workflow become "nothing" and drop out of lessons_total!
	lws := findLesson(t, p2, "live-web-servers")
	uwf := findLesson(t, p2, "url-workflow")
	if lws.State != "nothing" || uwf.State != "nothing" {
		t.Fatalf("expected live-web-servers and url-workflow to be 'nothing', got live-web-servers=%q url-workflow=%q", lws.State, uwf.State)
	}
	if p2.LessonsTotal != 9 || p2.LessonsDone != 1 {
		t.Fatalf("expected lessons_total=9 (11 - 2 nothing), lessons_done=1, got %d/%d", p2.LessonsDone, p2.LessonsTotal)
	}

	// Skip-then-run: finishing metabigor-company overrides its skipped mark to done (now 3/3)!
	if _, err := dbPool.Exec(ctx, `INSERT INTO metabigor_company_scans (scan_id, company_name, status, result, scope_target_id) VALUES ($1, 'Northwind Group', 'completed', '', $2)`,
		uuid.New().String(), companyID); err != nil {
		t.Fatalf("insert completed metabigor_company_scans: %v", err)
	}
	_, p3, _ := getProgressHTTP(t, r, companyID, user)
	nr3 := findLesson(t, p3, "network-ranges")
	if findStep(t, nr3, "company/network-ranges/metabigor-company").State != "done" || nr3.StepsDone != 3 || nr3.StepsTotal != 3 {
		t.Fatalf("running a skipped step must turn it done (3/3), got %+v", nr3)
	}

	// Rule 2 (hand step): inserting a Google Dorking domain does NOT finish google-dorking; Mark as done DOES.
	if _, err := dbPool.Exec(ctx, `INSERT INTO google_dorking_domains (scope_target_id, domain) VALUES ($1, 'northwind.example')`, companyID); err != nil {
		t.Fatalf("insert google_dorking_domains: %v", err)
	}
	_, pHand0, _ := getProgressHTTP(t, r, companyID, user)
	rdnk0 := findLesson(t, pHand0, "root-domains-no-key")
	if findStep(t, rdnk0, "company/root-domains-no-key/google-dorking").State != "todo" {
		t.Fatalf("data alone must not finish hand step google-dorking: %+v", rdnk0.Steps)
	}
	c, pHand1, b := putProgressMarkHTTP(t, r, companyID, user, "company/root-domains-no-key/google-dorking", "", "done")
	if c != http.StatusOK {
		t.Fatalf("mark google-dorking done failed %d: %s", c, b)
	}
	if findStep(t, findLesson(t, pHand1, "root-domains-no-key"), "company/root-domains-no-key/google-dorking").State != "done" {
		t.Fatalf("hand step google-dorking should be done after mark")
	}

	// Rule 4 & 10: turning off every tool in root-domains-api-key marks the lesson "skipped" and drops it from lessons_total.
	for _, tk := range []string{"securitytrails-company", "github-recon", "shodan-company", "censys-company"} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO tool_preferences (scope_target_id, tool_key, turned_off) VALUES ($1, $2, TRUE)`, companyID, tk); err != nil {
			t.Fatalf("insert tool_preference %s: %v", tk, err)
		}
	}
	_, pOff, _ := getProgressHTTP(t, r, companyID, user)
	apiSec := findLesson(t, pOff, "root-domains-api-key")
	if apiSec.State != "skipped" || apiSec.Percent != 0 {
		t.Fatalf("all-turned-off lesson should be skipped (0%%), got %+v", apiSec)
	}
	if pOff.LessonsTotal != 8 {
		t.Fatalf("lessons_total after turning off root-domains-api-key = %d, want 8", pOff.LessonsTotal)
	}

	// Rule 7, 8, 9 (Nested workflow average + Leave out):
	// Consolidate 2 root domains on Company: northwind.example (linked wildcard1ID, 1 lesson done) + northwind.org (unadded -> 0%).
	if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET parent_id = $1 WHERE id = $2`, companyID, wildcard1ID); err != nil {
		t.Fatalf("link wildcard1: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES
		($1, 'northwind.example', 'google_dorking'),
		($1, 'northwind.org', 'google_dorking')`, companyID); err != nil {
		t.Fatalf("insert consolidated_company_domains: %v", err)
	}
	// Finish active-enumeration (1 of 10 lessons) on wildcard1 -> wildcard1 = 10%.
	if _, err := dbPool.Exec(ctx, `INSERT INTO amass_scans (scan_id, domain, status, result, scope_target_id) VALUES ($1, 'northwind.example', 'success', '', $2)`,
		uuid.New().String(), wildcard1ID); err != nil {
		t.Fatalf("insert wildcard1 amass: %v", err)
	}
	_, pNest, _ := getProgressHTTP(t, r, companyID, user)
	wNest := findLesson(t, pNest, "wildcard-workflow")
	if wNest.Nested == nil || wNest.Nested.Found != 2 || wNest.Nested.LeftOut != 0 || wNest.Percent != 5 {
		t.Fatalf("nested wildcard lesson with 10%% and 0%% = %+v, want found=2 left_out=0 percent=5", wNest)
	}

	// Leave out northwind.org (unadded candidate) -> nested average jumps from 5% to 10%!
	c, pNestLeft, b := putProgressMarkHTTP(t, r, companyID, user, "company/wildcard-workflow", "*.northwind.org", "skipped")
	if c != http.StatusOK {
		t.Fatalf("leave out *.northwind.org returned %d: %s", c, b)
	}
	wNest2 := findLesson(t, pNestLeft, "wildcard-workflow")
	if wNest2.Nested == nil || wNest2.Nested.Found != 2 || wNest2.Nested.LeftOut != 1 || wNest2.Percent != 10 {
		t.Fatalf("after leaving out *.northwind.org: %+v, want found=2 left_out=1 percent=10", wNest2)
	}

	// Also verify /children returns percent, lessons_done, lessons_total, next_lesson, left_out!
	chReq := httptest.NewRequest(http.MethodGet, "/scopetarget/"+companyID+"/children?type=Wildcard", nil)
	chReq = chReq.WithContext(utils.WithAuthUser(chReq.Context(), user))
	chRec := httptest.NewRecorder()
	r.ServeHTTP(chRec, chReq)
	if chRec.Code != http.StatusOK {
		t.Fatalf("GET /children returned %d: %s", chRec.Code, chRec.Body.String())
	}
	var chResp struct {
		Items []struct {
			Name         string               `json:"name"`
			Percent      int                  `json:"percent"`
			LessonsDone  int                  `json:"lessons_done"`
			LessonsTotal int                  `json:"lessons_total"`
			NextLesson   *utils.NextLessonRef `json:"next_lesson"`
			LeftOut      bool                 `json:"left_out"`
		} `json:"items"`
	}
	if err := json.Unmarshal(chRec.Body.Bytes(), &chResp); err != nil {
		t.Fatalf("decode /children: %v", err)
	}
	var sawNW1, sawNWOrg bool
	for _, it := range chResp.Items {
		if it.Name == "*.northwind.example" {
			sawNW1 = true
			if it.Percent != 10 || it.LessonsDone != 1 || it.LessonsTotal != 10 || it.LeftOut {
				t.Fatalf("*.northwind.example child progress mismatch: %+v", it)
			}
		}
		if it.Name == "*.northwind.org" {
			sawNWOrg = true
			if !it.LeftOut || it.Percent != 0 {
				t.Fatalf("*.northwind.org should be left_out=true percent=0, got %+v", it)
			}
		}
	}
	if !sawNW1 || !sawNWOrg {
		t.Fatalf("missing expected children in /children response: %+v", chResp.Items)
	}

	// Rule 1 (partial) & Rule 5 (URL attack vector nothing marks + real run wins over nothing):
	// Insert a partial triage_run (`incomplete`) -> counts as done!
	if _, err := dbPool.Exec(ctx, `INSERT INTO triage_runs (id, scope_target_id, run_id, status) VALUES ($1, $2, $3, 'incomplete')`,
		uuid.New().String(), urlID, "run-"+uuid.New().String()[:8]); err != nil {
		t.Fatalf("insert incomplete triage_runs: %v", err)
	}
	// Insert a single query-only attack vector and refresh vector nothing marks -> git-dumper (needs exposed-git finding) gets 'nothing'.
	if _, err := dbPool.Exec(ctx, `INSERT INTO attack_vectors (scope_target_id, vector_key, method, scheme, domain, path, insertion_point, parameters)
		VALUES ($1, 'get:https://app.northwind.example/search:query:q', 'GET', 'https', 'app.northwind.example', '/search', 'query', ARRAY['q'])`, urlID); err != nil {
		t.Fatalf("insert attack_vector: %v", err)
	}
	utils.RefreshVectorNothingMarks(ctx, urlID)

	_, pURL, _ := getProgressHTTP(t, r, urlID, user)
	av := findLesson(t, pURL, "attack-vectors")
	if findStep(t, av, "url/attack-vectors/triage").State != "done" {
		t.Fatalf("partial (incomplete) triage_run must count as done: %+v", av.Steps)
	}
	eg := findLesson(t, pURL, "exposed-git")
	if findStep(t, eg, "url/exposed-git/git-dumper").State != "nothing" {
		t.Fatalf("git-dumper with 0 eligible exposed-git targets should be 'nothing', got %+v", eg.Steps)
	}
	// A real completed vector_scan overrides 'nothing'!
	if _, err := dbPool.Exec(ctx, `INSERT INTO vector_scans (id, scope_target_id, category, tool, status) VALUES ($1, $2, 'exposed-git', 'git-dumper', 'completed')`,
		uuid.New().String(), urlID); err != nil {
		t.Fatalf("insert completed git-dumper vector_scan: %v", err)
	}
	_, pURL2, _ := getProgressHTTP(t, r, urlID, user)
	if findStep(t, findLesson(t, pURL2, "exposed-git"), "url/exposed-git/git-dumper").State != "done" {
		t.Fatalf("real vector_scan must override 'nothing' mark")
	}

	// Rule 1: cancelled vector_scan (status='completed', cancel_requested=true) must NOT finish a step.
	if _, err := dbPool.Exec(ctx, `INSERT INTO vector_scans (id, scope_target_id, category, tool, status, cancel_requested) VALUES ($1, $2, 'xss', 'dalfox', 'completed', TRUE)`,
		uuid.New().String(), urlID); err != nil {
		t.Fatalf("insert cancelled dalfox vector_scan: %v", err)
	}
	_, pURL3, _ := getProgressHTTP(t, r, urlID, user)
	if findStep(t, findLesson(t, pURL3, "xss"), "url/xss/dalfox").State == "done" {
		t.Fatalf("cancelled vector_scan must not count as done")
	}
}

func TestWorkflowProgressWildcardThreeRoundsNormalAndCustomOrder(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID := uuid.New().String()
	normalID := uuid.New().String()
	customID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{normalID, customID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})

	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Rounds Tester', 'member')`,
		userID, "rounds-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "rounds@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Wildcard', 'Passive', '*.rounds-normal.example', false, 'workspace', $3),
		($2, 'Wildcard', 'Passive', '*.rounds-custom.example', false, 'workspace', $3)`, normalID, customID, userID); err != nil {
		t.Fatalf("insert wildcards: %v", err)
	}

	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec failed (%s): %v", q, err)
		}
	}

	t0 := time.Now().UTC().Add(-30 * time.Minute)
	// Normal order: Round 1 consolidate + httpx at t0+1m -> only Round 1 done.
	mustExec(`INSERT INTO consolidated_subdomains (scope_target_id, subdomain, created_at) VALUES ($1, 'a.rounds-normal.example', $2)`, normalID, t0.Add(1*time.Minute))
	mustExec(`INSERT INTO httpx_scans (scan_id, domain, status, result, scope_target_id, created_at, finished_at) VALUES ($1, 'rounds-normal.example', 'success', 'https://a.rounds-normal.example', $2, $3, $4)`,
		uuid.New().String(), normalID, t0.Add(1*time.Minute), t0.Add(2*time.Minute))

	_, pn1, _ := getProgressHTTP(t, r, normalID, user)
	if findLesson(t, pn1, "consolidate-round-1").State != "done" ||
		findLesson(t, pn1, "consolidate-round-2").State != "open" ||
		findLesson(t, pn1, "consolidate-round-3").State != "open" {
		t.Fatalf("normal order after round 1: r1=%s r2=%s r3=%s",
			findLesson(t, pn1, "consolidate-round-1").State,
			findLesson(t, pn1, "consolidate-round-2").State,
			findLesson(t, pn1, "consolidate-round-3").State)
	}

	// Brute force finishes at t0+5m, then consolidate + httpx run at t0+6m -> Round 2 done, Round 3 still open.
	mustExec(`INSERT INTO shuffledns_scans (scan_id, domain, status, result, scope_target_id, created_at, finished_at) VALUES ($1, 'rounds-normal.example', 'success', 'b.rounds-normal.example', $2, $3, $4)`,
		uuid.New().String(), normalID, t0.Add(4*time.Minute), t0.Add(5*time.Minute))
	mustExec(`INSERT INTO consolidated_subdomains (scope_target_id, subdomain, created_at) VALUES ($1, 'b.rounds-normal.example', $2)`, normalID, t0.Add(6*time.Minute))
	mustExec(`INSERT INTO httpx_scans (scan_id, domain, status, result, scope_target_id, created_at, finished_at) VALUES ($1, 'rounds-normal.example', 'success', 'https://b.rounds-normal.example', $2, $3, $4)`,
		uuid.New().String(), normalID, t0.Add(6*time.Minute), t0.Add(7*time.Minute))

	_, pn2, _ := getProgressHTTP(t, r, normalID, user)
	if findLesson(t, pn2, "consolidate-round-2").State != "done" || findLesson(t, pn2, "consolidate-round-3").State != "open" {
		t.Fatalf("normal order after round 2: r2=%s r3=%s",
			findLesson(t, pn2, "consolidate-round-2").State, findLesson(t, pn2, "consolidate-round-3").State)
	}

	// JS discovery finishes at t0+10m, then consolidate (0 new rows, mark updated) + httpx at t0+12m -> Round 3 done!
	mustExec(`INSERT INTO gospider_scans (scan_id, domain, status, result, scope_target_id, created_at, finished_at) VALUES ($1, 'rounds-normal.example', 'success', 'c.rounds-normal.example', $2, $3, $4)`,
		uuid.New().String(), normalID, t0.Add(9*time.Minute), t0.Add(10*time.Minute))
	mustExec(`INSERT INTO workflow_step_marks (scope_target_id, step_key, item_hash, item, state, updated_at)
		VALUES ($1, 'wildcard/consolidate-round-1/consolidate', '', '', 'done', $2)
		ON CONFLICT (scope_target_id, step_key, item_hash) DO UPDATE SET updated_at = EXCLUDED.updated_at`,
		normalID, t0.Add(11*time.Minute))
	mustExec(`INSERT INTO httpx_scans (scan_id, domain, status, result, scope_target_id, created_at, finished_at) VALUES ($1, 'rounds-normal.example', 'success', 'https://a.rounds-normal.example', $2, $3, $4)`,
		uuid.New().String(), normalID, t0.Add(12*time.Minute), t0.Add(13*time.Minute))

	_, pn3, _ := getProgressHTTP(t, r, normalID, user)
	if findLesson(t, pn3, "consolidate-round-3").State != "done" {
		t.Fatalf("normal order after round 3: r3=%+v", findLesson(t, pn3, "consolidate-round-3"))
	}

	// Custom order: operator runs Round 1, skips brute force, runs JS discovery (t0+5m), runs consolidate+httpx (t0+7m),
	// THEN runs brute force later (t0+10m) WITHOUT re-running consolidate/httpx -> Round 1 & Round 3 done, Round 2 still open!
	mustExec(`INSERT INTO gospider_scans (scan_id, domain, status, result, scope_target_id, created_at, finished_at) VALUES ($1, 'rounds-custom.example', 'success', 'js.rounds-custom.example', $2, $3, $4)`,
		uuid.New().String(), customID, t0.Add(4*time.Minute), t0.Add(5*time.Minute))
	mustExec(`INSERT INTO consolidated_subdomains (scope_target_id, subdomain, created_at) VALUES ($1, 'js.rounds-custom.example', $2)`, customID, t0.Add(6*time.Minute))
	mustExec(`INSERT INTO httpx_scans (scan_id, domain, status, result, scope_target_id, created_at, finished_at) VALUES ($1, 'rounds-custom.example', 'success', 'https://js.rounds-custom.example', $2, $3, $4)`,
		uuid.New().String(), customID, t0.Add(7*time.Minute), t0.Add(8*time.Minute))
	mustExec(`INSERT INTO shuffledns_scans (scan_id, domain, status, result, scope_target_id, created_at, finished_at) VALUES ($1, 'rounds-custom.example', 'success', 'bf.rounds-custom.example', $2, $3, $4)`,
		uuid.New().String(), customID, t0.Add(9*time.Minute), t0.Add(10*time.Minute))

	_, pc, _ := getProgressHTTP(t, r, customID, user)
	if findLesson(t, pc, "consolidate-round-1").State != "done" ||
		findLesson(t, pc, "consolidate-round-3").State != "done" ||
		findLesson(t, pc, "consolidate-round-2").State != "open" {
		t.Fatalf("custom order rounds mismatch: r1=%s r2=%s r3=%s",
			findLesson(t, pc, "consolidate-round-1").State,
			findLesson(t, pc, "consolidate-round-2").State,
			findLesson(t, pc, "consolidate-round-3").State)
	}
}

func TestWorkflowProgressAccessViewerAndRestrictedChildExclusion(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	ownerID := uuid.New().String()
	viewerID := uuid.New().String()
	outsiderID := uuid.New().String()
	companyID := uuid.New().String()
	openChildID := uuid.New().String()
	secretChildID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{companyID, openChildID, secretChildID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{ownerID, viewerID, outsiderID})
	})

	for _, u := range []struct{ id, email, name string }{
		{ownerID, "prog-owner-" + ownerID[:8] + "@test.local", "Owner"},
		{viewerID, "prog-viewer-" + viewerID[:8] + "@test.local", "Viewer"},
		{outsiderID, "prog-out-" + outsiderID[:8] + "@test.local", "Outsider"},
	} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, 'member')`, u.id, u.email, u.name); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}

	// Restricted company: owner has owner access, viewer has viewer access, outsider has none.
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Company', 'Passive', 'Northwind Restricted', false, 'restricted', $4),
		($2, 'Wildcard', 'Passive', '*.public.northwind.example', false, 'workspace', $4),
		($3, 'Wildcard', 'Passive', '*.secret.northwind.example', false, 'restricted', $4)`,
		companyID, openChildID, secretChildID, ownerID)
	_, _ = dbPool.Exec(ctx, `UPDATE scope_targets SET parent_id = $1 WHERE id = ANY($2::uuid[])`, companyID, []string{openChildID, secretChildID})
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by) VALUES
		($1, $2, 'owner', $2),
		($1, $3, 'viewer', $2),
		($4, $2, 'owner', $2)`, companyID, ownerID, viewerID, secretChildID)
	// Both domains are in consolidated_company_domains!
	_, _ = dbPool.Exec(ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES
		($1, 'public.northwind.example', 'google_dorking'),
		($1, 'secret.northwind.example', 'google_dorking')`, companyID)
	// secretChild has 1 lesson done (10%), openChild has 0%.
	_, _ = dbPool.Exec(ctx, `INSERT INTO amass_scans (scan_id, domain, status, result, scope_target_id) VALUES ($1, 'secret.northwind.example', 'success', '', $2)`,
		uuid.New().String(), secretChildID)

	owner := &utils.AuthUser{ID: ownerID, Email: "owner@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	viewer := &utils.AuthUser{ID: viewerID, Email: "viewer@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	outsider := &utils.AuthUser{ID: outsiderID, Email: "outsider@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	// Outsider gets 403 on GET /progress and PUT /progress/marks.
	if c, _, _ := getProgressHTTP(t, r, companyID, outsider); c != http.StatusForbidden {
		t.Fatalf("outsider GET /progress = %d, want 403", c)
	}
	if c, _, _ := putProgressMarkHTTP(t, r, companyID, outsider, "company/root-domains-no-key/google-dorking", "", "done"); c != http.StatusForbidden {
		t.Fatalf("outsider PUT /progress/marks = %d, want 403", c)
	}

	// Viewer can GET /progress (200) but CANNOT PUT /progress/marks (403).
	c, pViewer, b := getProgressHTTP(t, r, companyID, viewer)
	if c != http.StatusOK {
		t.Fatalf("viewer GET /progress = %d: %s", c, b)
	}
	if mc, _, _ := putProgressMarkHTTP(t, r, companyID, viewer, "company/root-domains-no-key/google-dorking", "", "done"); mc != http.StatusForbidden {
		t.Fatalf("viewer PUT /progress/marks = %d, want 403", mc)
	}

	// Restricted child must be excluded from viewer's nested count AND average (found=1, percent=0),
	// whereas owner sees both children (found=2, percent=5)!
	wViewer := findLesson(t, pViewer, "wildcard-workflow")
	if wViewer.Nested == nil || wViewer.Nested.Found != 1 || wViewer.Percent != 0 {
		t.Fatalf("viewer should not see restricted child in progress: got %+v, want found=1 percent=0", wViewer)
	}
	_, pOwner, _ := getProgressHTTP(t, r, companyID, owner)
	wOwner := findLesson(t, pOwner, "wildcard-workflow")
	if wOwner.Nested == nil || wOwner.Nested.Found != 2 || wOwner.Percent != 5 {
		t.Fatalf("owner should see both children in progress: got %+v, want found=2 percent=5", wOwner)
	}

	// Restricted child must also not leak back as a candidate in GET /children for viewer!
	chReq := httptest.NewRequest(http.MethodGet, "/scopetarget/"+companyID+"/children?type=Wildcard", nil)
	chReq = chReq.WithContext(utils.WithAuthUser(chReq.Context(), viewer))
	chRec := httptest.NewRecorder()
	r.ServeHTTP(chRec, chReq)
	if strings.Contains(chRec.Body.String(), "secret.northwind.example") {
		t.Fatalf("restricted child leaked into viewer GET /children: %s", chRec.Body.String())
	}
}

func TestWorkflowProgressLongItemAndBundleRoundTripStripsSetBy(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	adminID := uuid.New().String()
	companyID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, companyID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, adminID)
	})

	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Bundle Admin', 'admin')`,
		adminID, "bundle-admin-"+adminID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	admin := &utils.AuthUser{ID: adminID, Email: "admin@test.local", Role: "admin", AuthMethod: "session", CSRFToken: "tok"}

	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Company', 'Passive', 'Northwind Bundle Co', false, 'workspace', $2)`, companyID, adminID); err != nil {
		t.Fatalf("insert company: %v", err)
	}

	// 1. Hand mark + 2048-character URL item mark (proving index fits via item_hash).
	if c, _, b := putProgressMarkHTTP(t, r, companyID, admin, "company/root-domains-no-key/google-dorking", "", "done"); c != http.StatusOK {
		t.Fatalf("mark google-dorking failed %d: %s", c, b)
	}
	longURL := "https://northwind.example/" + strings.Repeat("a", 2048-len("https://northwind.example/"))
	if len(longURL) != 2048 {
		t.Fatalf("test setup error: len(longURL)=%d", len(longURL))
	}
	if c, _, b := putProgressMarkHTTP(t, r, companyID, admin, "company/url-workflow", longURL, "skipped"); c != http.StatusOK {
		t.Fatalf("mark 2048-char item failed %d: %s", c, b)
	}

	// Verify set_by was recorded locally in DB.
	var storedSetBy sql.NullString
	if err := dbPool.QueryRow(ctx, `SELECT set_by::text FROM workflow_step_marks WHERE scope_target_id = $1 AND step_key = 'company/root-domains-no-key/google-dorking'`, companyID).Scan(&storedSetBy); err != nil {
		t.Fatalf("query stored mark: %v", err)
	}
	if !storedSetBy.Valid || storedSetBy.String != adminID {
		t.Fatalf("stored set_by = %+v, want %s", storedSetBy, adminID)
	}

	// 2. Export target via POST /api/database-export.
	expBody, _ := json.Marshal(map[string]any{"scope_target_ids": []string{companyID}})
	expReq := httptest.NewRequest(http.MethodPost, "/api/database-export", bytes.NewReader(expBody))
	expReq.Header.Set("Content-Type", "application/json")
	expReq.Header.Set("X-CSRF-Token", admin.CSRFToken)
	expReq = expReq.WithContext(utils.WithAuthUser(expReq.Context(), admin))
	expRec := httptest.NewRecorder()
	r.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK {
		t.Fatalf("POST /api/database-export returned %d: %s", expRec.Code, expRec.Body.String())
	}

	gz, err := gzip.NewReader(bytes.NewReader(expRec.Body.Bytes()))
	if err != nil {
		t.Fatalf("gunzip export: %v", err)
	}
	rawJSON, err := io.ReadAll(gz)
	gz.Close()
	if err != nil {
		t.Fatalf("read export json: %v", err)
	}

	var parsed struct {
		TableData map[string][]json.RawMessage `json:"table_data"`
	}
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("unmarshal export json: %v", err)
	}
	marks := parsed.TableData["workflow_step_marks"]
	if len(marks) != 2 {
		t.Fatalf("expected 2 exported workflow_step_marks rows, got %d", len(marks))
	}
	for _, mRaw := range marks {
		if strings.Contains(string(mRaw), `"set_by"`) || strings.Contains(string(mRaw), adminID) {
			t.Fatalf("exported workflow_step_marks row leaked set_by/user id: %s", string(mRaw))
		}
	}

	// 3. Delete the target and import the bundle back -> marks & progress survive with set_by IS NULL!
	if _, err := dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, companyID); err != nil {
		t.Fatalf("delete company before import: %v", err)
	}
	targetsImp, _, _, failedImp, _, err := utils.ImportBundleStreamForTest(ctx, bytes.NewReader(rawJSON))
	if err != nil {
		t.Fatalf("ImportBundleStreamForTest: %v", err)
	}
	if targetsImp != 1 || failedImp != 0 {
		t.Fatalf("round-trip import targets=%d failed=%d, want 1 and 0", targetsImp, failedImp)
	}

	var restoredCount int
	var nonNullSetBy int
	_ = dbPool.QueryRow(ctx, `SELECT count(*), count(set_by) FROM workflow_step_marks WHERE scope_target_id = $1`, companyID).Scan(&restoredCount, &nonNullSetBy)
	if restoredCount != 2 || nonNullSetBy != 0 {
		t.Fatalf("after import: restoredCount=%d nonNullSetBy=%d, want 2 and 0", restoredCount, nonNullSetBy)
	}
	_, pAfter, _ := getProgressHTTP(t, r, companyID, admin)
	if findStep(t, findLesson(t, pAfter, "root-domains-no-key"), "company/root-domains-no-key/google-dorking").State != "done" {
		t.Fatalf("hand mark did not survive export/import round-trip")
	}
}

func TestWorkflowProgress500ChildrenBatchedQueriesAndSpeed(t *testing.T) {
	ctx := openToolScanTestDB(t)

	userID := uuid.New().String()
	companyID := uuid.New().String()
	childIDs := make([]string, 500)
	for i := range childIDs {
		childIDs[i] = uuid.New().String()
	}

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, append([]string{companyID}, childIDs...))
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})

	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Perf Tester', 'admin')`,
		userID, "perf500-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	admin := &utils.AuthUser{ID: userID, Email: "perf@test.local", Role: "admin", AuthMethod: "session", CSRFToken: "tok"}

	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Company', 'Passive', 'Northwind 500 Co', false, 'workspace', $2)`, companyID, userID); err != nil {
		t.Fatalf("insert company: %v", err)
	}

	// Bulk-insert 500 URL children (24 lessons each) linked to the Company + finished waf_probe scans on 100 of them.
	names := make([]string, 500)
	for i := 0; i < 500; i++ {
		names[i] = "https://srv" + uuid.New().String()[:8] + ".northwind.example"
	}
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, parent_id, created_by)
		SELECT u.id, 'URL', 'Passive', u.name, false, 'workspace', $1::uuid, $2::uuid
		  FROM unnest($3::uuid[], $4::text[]) AS u(id, name)`,
		companyID, userID, childIDs, names); err != nil {
		t.Fatalf("bulk insert 500 children: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO waf_probe_scans (scan_id, url, status, scope_target_id)
		SELECT gen_random_uuid(), u.name, 'completed', u.id
		  FROM unnest($1::uuid[], $2::text[]) AS u(id, name)`,
		childIDs[:100], names[:100]); err != nil {
		t.Fatalf("bulk insert 100 waf_probe_scans: %v", err)
	}

	var qCount atomic.Int32
	utils.SetProgressQueryHookForTests(func(_ string) {
		qCount.Add(1)
	})
	t.Cleanup(func() { utils.SetProgressQueryHookForTests(nil) })

	start := time.Now()
	prog, err := utils.ComputeTargetProgress(ctx, companyID, admin)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ComputeTargetProgress(500 children): %v", err)
	}
	if prog == nil {
		t.Fatal("nil progress for 500-child company")
	}
	uwf := findLesson(t, *prog, "url-workflow")
	if uwf.Nested == nil || uwf.Nested.Found != 500 {
		t.Fatalf("expected 500 nested URL children, got %+v", uwf.Nested)
	}
	if qCount.Load() > 25 {
		t.Fatalf("progress executed %d queries for 500 children (must be O(1) batched, <= 25)", qCount.Load())
	}
	if elapsed >= time.Second {
		t.Fatalf("ComputeTargetProgress(500 children) took %v, want < 1s", elapsed)
	}
	t.Logf("500-child progress: %d queries in %v (company=%d%%, url-workflow=%d%%)",
		qCount.Load(), elapsed, prog.Percent, uwf.Percent)
}

// The repeater and the flow builder finish their step with the first request that is really sent:
// opening a recorded request, or building a flow, does not.
func TestTestingByHandFinishesItsStepsWhenARequestIsSent(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	userID, targetID, versionID, flowID := uuid.New().String(), uuid.New().String(), uuid.New().String(), uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Hand Tester', 'member')`, userID, "hand-"+userID[:8]+"@test.local")
	exec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'URL', 'Passive', 'https://app.northwind.example', false, 'workspace', $2)`, targetID, userID)
	exec(`INSERT INTO replay_request_versions (id, scope_target_id, raw_request, is_original) VALUES ($1, $2, 'GET / HTTP/1.1', true)`, versionID, targetID)
	exec(`INSERT INTO request_flows (id, scope_target_id, name) VALUES ($1, $2, 'Checkout')`, flowID, targetID)
	exec(`INSERT INTO request_flow_steps (id, request_flow_id, step_order, raw_request) VALUES ($1, $2, 0, 'GET / HTTP/1.1')`, uuid.New().String(), flowID)
	exec(`INSERT INTO request_flow_runs (id, request_flow_id, started_at, requests_sent) VALUES ($1, $2, NOW(), 0)`, uuid.New().String(), flowID)

	user := &utils.AuthUser{ID: userID, Email: "hand@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	states := func() (replay, builder string) {
		t.Helper()
		code, p, body := getProgressHTTP(t, r, targetID, user)
		if code != http.StatusOK {
			t.Fatalf("GET /progress = %d: %s", code, body)
		}
		start := findLesson(t, p, "starting-point")
		if len(start.Steps) != 3 || start.Steps[0].Key != "url/starting-point/manual-crawl" ||
			start.Steps[1].Key != "url/starting-point/replay-requests" || start.Steps[2].Key != "url/starting-point/waf-probe" {
			t.Fatalf("steps of the starting point: %+v", start.Steps)
		}
		return start.Steps[1].State, findStep(t, findLesson(t, p, "request-flows"), "url/request-flows/flow-builder").State
	}
	if replay, builder := states(); replay != "todo" || builder != "todo" {
		t.Fatalf("nothing was sent, but replay = %s and builder = %s", replay, builder)
	}
	exec(`UPDATE replay_request_versions SET response_status = 200, response_at = NOW() WHERE id = $1`, versionID)
	if replay, builder := states(); replay != "done" || builder != "todo" {
		t.Fatalf("after a replay: replay = %s, builder = %s", replay, builder)
	}
	exec(`INSERT INTO request_flow_runs (id, request_flow_id, started_at, requests_sent) VALUES ($1, $2, NOW(), 1)`, uuid.New().String(), flowID)
	if _, builder := states(); builder != "done" {
		t.Fatalf("after a run that sent a request: builder = %s", builder)
	}

	rec := execJSONReq(t, r, http.MethodGet, "/flow-metrics/"+targetID, nil, user)
	var m utils.FlowCardMetrics
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("GET /flow-metrics = %d: %s", rec.Code, rec.Body.String())
	}
	if m.Versions.Value == nil || *m.Versions.Value != 0 || m.Versions.Parts["sent"] != 1 || m.Versions.Parts["recorded"] != 0 {
		t.Fatalf("numbers of the Replay requests card: %+v", m.Versions)
	}
	if m.BuiltFlows.Value == nil || *m.BuiltFlows.Value != 1 || m.BuiltFlows.Parts["steps"] != 1 || m.BuiltFlows.Parts["runs"] != 1 {
		t.Fatalf("numbers of the Flow builder card: %+v", m.BuiltFlows)
	}
}

// Every lesson after "Consolidate root domains" works on the merged list, so that step can't be skipped. A
// skip from before this rule doesn't count either.
func TestConsolidatingRootDomainsCannotBeSkipped(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	targetID, userID := uuid.New().String(), uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Must Tester', 'member')`, userID, "must-"+userID[:8]+"@test.local")
	exec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'Company', 'Passive', 'Northwind', false, 'workspace', $2)`, targetID, userID)

	const consolidate, investigate = "company/consolidate-root-domains/consolidate", "company/consolidate-root-domains/investigate"
	user := &utils.AuthUser{ID: userID, Email: "must@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	if code, _, body := putProgressMarkHTTP(t, r, targetID, user, consolidate, "", "skipped"); code != http.StatusBadRequest || !strings.Contains(body, "cannot_skip") {
		t.Fatalf("skipping Consolidate = %d %s, want 400 cannot_skip", code, body)
	}
	exec(`INSERT INTO workflow_step_marks (scope_target_id, step_key, item_hash, item, state) VALUES ($1, $2, '', '', 'skipped')`, targetID, consolidate)
	code, p, body := putProgressMarkHTTP(t, r, targetID, user, investigate, "", "skipped")
	if code != http.StatusOK {
		t.Fatalf("skipping Investigate = %d %s", code, body)
	}
	lesson := findLesson(t, p, "consolidate-root-domains")
	if s := findStep(t, lesson, consolidate); s.State != "todo" || !s.Required {
		t.Errorf("Consolidate = %+v, want an open step that is required", s)
	}
	if s := findStep(t, lesson, investigate); s.State != "skipped" || s.Required {
		t.Errorf("Investigate = %+v, want a skipped step", s)
	}
	if lesson.State != "open" || lesson.StepsTotal != 1 {
		t.Errorf("the lesson is %s with %d steps, want open with 1", lesson.State, lesson.StepsTotal)
	}
}
