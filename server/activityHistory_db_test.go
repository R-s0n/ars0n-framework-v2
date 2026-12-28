package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

// The history query works out a run's state in SQL, so it can filter and page. It must agree with
// the state the item itself carries, or a "Failed" filter would show runs labelled something else.
func TestActivityHistoryStatesPagingAndAccess(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	adminID, memberID := uuid.New().String(), uuid.New().String()
	openID, closedID := uuid.New().String(), uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{openID, closedID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{adminID, memberID})
	})
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	mustExec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Hist Admin', 'admin'), ($3, $4, 'Hist Member', 'member')`,
		adminID, "hist-a-"+adminID[:8]+"@test.local", memberID, "hist-m-"+memberID[:8]+"@test.local")
	mustExec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Wildcard', 'Passive', '*.hist-open.example', false, 'workspace', $3), ($2, 'Wildcard', 'Passive', '*.hist-closed.example', false, 'restricted', $3)`, openID, closedID, adminID)

	base := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	addRun := func(table, col, target, status, errText string, age int) string {
		id := uuid.New().String()
		mustExec(fmt.Sprintf(`INSERT INTO %s (scan_id, %s, status, error, scope_target_id, created_at) VALUES ($1, 'hist', $2, $3, $4, $5)`, table, col), id, status, errText, target, base)
		mustExec(fmt.Sprintf(`UPDATE %s SET finished_at = $2 WHERE scan_id = $1`, table), id, base.Add(-time.Duration(age)*time.Minute))
		return id
	}
	statuses := []struct{ status, errText string }{
		{"success", ""}, {"completed", ""}, {"error", "boom"}, {"failed", "Scan was interrupted by a server restart. Run it again."},
		{"cancelled", ""}, {"aborted", ""}, {"stopped", ""}, {"partial", "half"}, {"timeout", ""}, {"interrupted", ""}, {"odd-status", ""}, {"Success", ""},
	}
	for i, s := range statuses {
		addRun("subfinder_scans", "domain", openID, s.status, s.errText, i)
	}
	addRun("subfinder_scans", "domain", openID, "running", "", 1) // live: never in history
	limited := addRun("assetfinder_scans", "domain", openID, "success", "", 20)
	mustExec(`INSERT INTO scan_run_meta (kind, run_id, scope_target_id, started_via, stopped_by, stop_reason) VALUES ('assetfinder', $1, $2, 'mcp', 'limit', 'run_time_limit')`, limited, openID)
	secret := addRun("assetfinder_scans", "domain", closedID, "success", "", 21)
	// A run from before finish times were stored.
	old := addRun("assetfinder_scans", "domain", openID, "success", "", 0)
	mustExec(`UPDATE assetfinder_scans SET finished_at = NULL, created_at = $2 WHERE scan_id = $1`, old, base.Add(-time.Hour))

	admin := &utils.AuthUser{ID: adminID, Role: "admin", AuthMethod: "session", CSRFToken: "tok"}
	member := &utils.AuthUser{ID: memberID, Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	get := func(user *utils.AuthUser, query string) utils.ActivityHistoryResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/activity/history?"+query, nil)
		req = req.WithContext(utils.WithAuthUser(req.Context(), user))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /activity/history?%s = %d: %s", query, rec.Code, rec.Body.String())
		}
		var out utils.ActivityHistoryResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	all := get(admin, "scope_target_id="+openID)
	if want := len(statuses) + 2; len(all.Items) != want || all.Total == nil || *all.Total != want {
		t.Fatalf("history has %d items, total %v, want %d", len(all.Items), all.Total, want)
	}
	if all.NextCursor != "" {
		t.Errorf("one full page has a next cursor %q", all.NextCursor)
	}
	perState := map[string]int{}
	for _, it := range all.Items {
		perState[it.State]++
		if it.FinishedAt == nil {
			t.Errorf("%s (%s) has no finish time", it.Key, it.RawStatus)
		}
	}
	for _, state := range []string{"completed", "partial", "failed", "cancelled", "interrupted"} {
		got := get(admin, "scope_target_id="+openID+"&state="+state)
		if len(got.Items) != perState[state] {
			t.Errorf("state=%s returned %d items, the items themselves say %d", state, len(got.Items), perState[state])
		}
		for _, it := range got.Items {
			if it.State != state {
				t.Errorf("state=%s returned a run with raw status %q in state %q", state, it.RawStatus, it.State)
			}
		}
	}

	// Paging with small pages visits every run once, in order.
	var walked []string
	cursor := ""
	for i := 0; i < 20; i++ {
		page := get(admin, "limit=4&scope_target_id="+openID+"&cursor="+url.QueryEscape(cursor))
		for _, it := range page.Items {
			walked = append(walked, it.Key)
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	if len(walked) != len(all.Items) {
		t.Fatalf("paging visited %d runs, want %d", len(walked), len(all.Items))
	}
	for i, it := range all.Items {
		if walked[i] != it.Key {
			t.Fatalf("paging order differs at %d: %s, want %s", i, walked[i], it.Key)
		}
	}

	if got := get(admin, "scope_target_id="+openID+"&via=mcp"); len(got.Items) != 1 || got.Items[0].RunID != limited || got.Items[0].State != "partial" {
		t.Errorf("via=mcp returned %+v", got.Items)
	}
	byTool := get(admin, "scope_target_id="+openID+"&tool=assetfinder")
	if len(byTool.Items) != 2 || len(byTool.Tools) != 2 {
		t.Errorf("tool=assetfinder returned %d items and %d tools, want 2 and 2", len(byTool.Items), len(byTool.Tools))
	}

	for _, it := range get(member, "limit=200").Items {
		if it.RunID == secret {
			t.Error("a member sees a run on a restricted target")
		}
	}
	if got := get(admin, "scope_target_id="+closedID); len(got.Items) != 1 {
		t.Errorf("admin sees %d runs on the restricted target, want 1", len(got.Items))
	}

	for _, bad := range []string{"state=odd", "via=odd", "cursor=zzz", "scope_target_id=x"} {
		req := httptest.NewRequest(http.MethodGet, "/activity/history?"+bad, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req.WithContext(utils.WithAuthUser(req.Context(), admin)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s returned %d, want 400", bad, rec.Code)
		}
	}
}

// An attack run that tested nothing, or not everything, is stored as completed. History said so too.
func TestActivityHistoryDoesNotCallAnUntestedAttackRunCompleted(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	adminID, targetID := uuid.New().String(), uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, adminID)
	})
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	mustExec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Attack Admin', 'admin')`, adminID, "attack-"+adminID[:8]+"@test.local")
	mustExec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'URL', 'Passive', 'http://a.test', false, 'workspace', $2)`, targetID, adminID)

	want := map[string]string{}
	for _, run := range []struct {
		tool, vectorStatus, reason, scanError string
		cancelled                             bool
		state, detail                         string
	}{
		{"dalfox", "clean", "", "", false, "completed", ""},
		{"sqlmap", "clean", "", "UNTESTED: 1 of 2 vectors could not be tested.", false, "partial", "1 of 2 vectors could not be tested."},
		{"domdig", "skipped", "Out of scope", "", false, "partial", "Out of scope"},
		{"git-dumper", "", "", "", false, "partial", "This target had nothing for the tool to test."},
		{"ghauri", "clean", "", "UNTESTED: the scan was cancelled after 1 of 2 vectors.", true, "cancelled", ""},
	} {
		id := uuid.New().String()
		mustExec(`INSERT INTO vector_scans (id, scope_target_id, category, tool, status, error, cancel_requested, finished_at)
			VALUES ($1, $2, 'xss', $3, 'completed', NULLIF($4, ''), $5, NOW())`, id, targetID, run.tool, run.scanError, run.cancelled)
		if run.vectorStatus != "" {
			mustExec(`INSERT INTO vector_scan_vectors (scan_id, status, reason, target_url) VALUES ($1, $2, $3, 'http://a.test/1')`, id, run.vectorStatus, run.reason)
		}
		want[id] = run.state + "|" + run.detail
	}

	for _, state := range []string{"", "completed", "partial", "cancelled"} {
		req := httptest.NewRequest(http.MethodGet, "/activity/history?scope_target_id="+targetID+"&state="+state, nil)
		req = req.WithContext(utils.WithAuthUser(req.Context(), &utils.AuthUser{ID: adminID, Role: "admin", AuthMethod: "session", CSRFToken: "tok"}))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var out utils.ActivityHistoryResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("state=%s: %d %s", state, rec.Code, rec.Body.String())
		}
		expected := 0
		for _, answer := range want {
			if state == "" || strings.HasPrefix(answer, state+"|") {
				expected++
			}
		}
		if len(out.Items) != expected {
			t.Errorf("state=%q returned %d runs, want %d", state, len(out.Items), expected)
		}
		for _, item := range out.Items {
			wantState, detail, _ := strings.Cut(want[item.RunID], "|")
			said := ""
			if item.Error != nil {
				said = *item.Error
			}
			if item.State != wantState || said != detail {
				t.Errorf("%s: %s (%s), want %s (%s)", item.Tool, item.State, said, wantState, detail)
			}
		}
	}
}

func TestAssistantEventsAreRecordedAndLimitedByAccess(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	ownerID, otherID, targetID, tokenID := uuid.New().String(), uuid.New().String(), uuid.New().String(), uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{ownerID, otherID})
	})
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Ev Owner', 'member'), ($3, $4, 'Ev Other', 'member')`,
			[]any{ownerID, "ev-o-" + ownerID[:8] + "@test.local", otherID, "ev-x-" + otherID[:8] + "@test.local"}},
		{`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'URL', 'Passive', 'https://ev.example', false, 'restricted', $2)`, []any{targetID, ownerID}},
		{`INSERT INTO api_tokens (id, user_id, name, client_type, token_prefix, token_hash, scopes) VALUES ($1, $2, 'Test Assistant', 'mcp', 'x', $3, ARRAY['mcp:read'])`, []any{tokenID, ownerID, "hash-" + tokenID}},
	} {
		if _, err := dbPool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	assistant := &utils.AuthUser{ID: ownerID, Role: "member", AuthMethod: "token", TokenID: tokenID, TokenClientType: "mcp", TokenScopes: []string{"mcp:read"}}
	stranger := &utils.AuthUser{ID: otherID, Role: "member", AuthMethod: "token", TokenClientType: "mcp", TokenScopes: []string{"mcp:read"}}
	browser := &utils.AuthUser{ID: ownerID, Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	do := func(user *utils.AuthUser, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("X-CSRF-Token", "tok")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req.WithContext(utils.WithAuthUser(req.Context(), user)))
		return rec
	}
	list := func(user *utils.AuthUser) []utils.AssistantEvent {
		t.Helper()
		rec := do(user, http.MethodGet, "/assistant/events", "")
		var out struct {
			Events    []utils.AssistantEvent   `json:"events"`
			Assistant *utils.AssistantPresence `json:"assistant"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("GET /assistant/events = %d: %s", rec.Code, rec.Body.String())
		}
		if (len(out.Events) > 0) != (out.Assistant != nil) {
			t.Errorf("%d recent events but assistant presence is %v", len(out.Events), out.Assistant)
		}
		return out.Events
	}

	callID := uuid.New().String()
	event := func(id, status, extra string) string {
		return fmt.Sprintf(`{"call_id":%q,"tool":"run_url_workflow","action":"katana","detail":"line one\nline two","scope_target_id":%q,"status":%q%s}`, id, targetID, status, extra)
	}
	// A read-only assistant is recorded too: this is the only POST its token may use.
	if rec := do(assistant, http.MethodPost, "/assistant/events", event(callID, "running", "")); rec.Code != http.StatusOK {
		t.Fatalf("start = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(assistant, http.MethodPost, "/scopetarget/add", `{}`); rec.Code != http.StatusForbidden {
		t.Errorf("a read-only token may add a target: %d", rec.Code)
	}
	if got := list(browser); len(got) != 1 || got[0].Status != "running" || got[0].Client != "Test Assistant" || got[0].Detail != "line one line two" || got[0].ScopeTarget == nil || !got[0].You {
		t.Fatalf("after start: %+v", got)
	}
	// Someone else can neither see the call nor finish it.
	if got := list(stranger); len(got) != 0 {
		t.Errorf("another member sees %d events on a restricted target", len(got))
	}
	_ = do(stranger, http.MethodPost, "/assistant/events", event(callID, "error", `,"error":"nope"`))
	if rec := do(assistant, http.MethodPost, "/assistant/events", event(callID, "ok", `,"duration_ms":1200`)); rec.Code != http.StatusOK {
		t.Fatalf("finish = %d", rec.Code)
	}
	if got := list(browser); len(got) != 1 || got[0].Status != "ok" || got[0].DurationMs == nil || *got[0].DurationMs != 1200 || got[0].FinishedAt == nil {
		t.Fatalf("after finish: %+v", got)
	}
	// A target the caller cannot open is dropped, so a stranger cannot learn its name.
	_ = do(stranger, http.MethodPost, "/assistant/events", event(uuid.New().String(), "ok", ""))
	if got := list(stranger); len(got) != 1 || got[0].ScopeTarget != nil {
		t.Errorf("a stranger's event carries a restricted target: %+v", got)
	}

	// A call about a scope rule names only its id. The owner sees the rule and the target, a stranger does not.
	ruleID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_rules (id, scope_target_id, effect, kind, value, blast, enabled, canonical)
		VALUES ($1, $2, 'deny', 'host', 'pay.ev.example', 'narrow', TRUE, '!=pay.ev.example')`, ruleID, targetID); err != nil {
		t.Fatal(err)
	}
	removeCall := uuid.New().String()
	remove := func(id, status string) string {
		return fmt.Sprintf(`{"call_id":%q,"tool":"manage_scope_rules","action":"remove","rule_id":%q,"status":%q}`, id, ruleID, status)
	}
	_ = do(stranger, http.MethodPost, "/assistant/events", remove(uuid.New().String(), "ok"))
	if got := list(stranger); got[0].Detail != "" || got[0].ScopeTarget != nil {
		t.Errorf("a stranger learns a rule of a restricted target: %+v", got[0])
	}
	_ = do(assistant, http.MethodPost, "/assistant/events", remove(removeCall, "running"))
	if _, err := dbPool.Exec(ctx, `DELETE FROM scope_rules WHERE id = $1`, ruleID); err != nil {
		t.Fatal(err)
	}
	_ = do(assistant, http.MethodPost, "/assistant/events", remove(removeCall, "ok"))
	if got := list(browser); got[0].Detail != "!=pay.ev.example" || got[0].Status != "ok" || got[0].ScopeTarget == nil {
		t.Errorf("a removed rule is shown as %+v", got[0])
	}

	if rec := do(browser, http.MethodPost, "/assistant/events", event(uuid.New().String(), "ok", "")); rec.Code != http.StatusForbidden {
		t.Errorf("a browser session may write events: %d", rec.Code)
	}
	for _, bad := range []string{`{}`, `not json`, event("x", "ok", ""), event(uuid.New().String(), "maybe", "")} {
		if rec := do(assistant, http.MethodPost, "/assistant/events", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s returned %d, want 400", bad, rec.Code)
		}
	}
}

// A session refresh that ran to its end without a new value left the session as dead as before.
func TestActivityShowsAFruitlessSessionRefreshAsFailed(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	adminID, targetID := uuid.New().String(), uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, adminID)
	})
	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	mustExec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Refresh Admin', 'admin')`, adminID, "refresh-"+adminID[:8]+"@test.local")
	mustExec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by) VALUES ($1, 'URL', 'Passive', 'https://refresh.example', false, $2)`, targetID, adminID)
	tokenID := uuid.New().String()
	mustExec(`INSERT INTO session_tokens (id, scope_target_id, name, token_type) VALUES ($1, $2, 'sid', 'cookie')`, tokenID, targetID)
	want := map[string]string{}
	for _, run := range []struct {
		outcome string
		value   bool
		state   string
	}{{"refreshed", true, "completed"}, {"replay_failed", false, "failed"}, {"no_token_found", false, "failed"}} {
		id := uuid.New().String()
		mustExec(`INSERT INTO session_refresh_runs (id, token_id, scope_target_id, status, outcome_status, outcome_detail, new_value_set)
			VALUES ($1, $2, $3, 'completed', $4, $5, $6)`, id, tokenID, targetID, run.outcome, "why "+run.outcome, run.value)
		want[id] = run.state
	}
	req := httptest.NewRequest(http.MethodGet, "/activity/history?scope_target_id="+targetID, nil)
	req = req.WithContext(utils.WithAuthUser(req.Context(), &utils.AuthUser{ID: adminID, Role: "admin", AuthMethod: "session", CSRFToken: "tok"}))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	var out utils.ActivityHistoryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Items) != len(want) {
		t.Fatalf("history = %d items, %v: %s", len(out.Items), err, rec.Body.String())
	}
	for _, it := range out.Items {
		if it.State != want[it.RunID] {
			t.Errorf("run %s (%s) is shown as %q, want %q", it.RunID, it.RawStatus, it.State, want[it.RunID])
		}
	}
}
