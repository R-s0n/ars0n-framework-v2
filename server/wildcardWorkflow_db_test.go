package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"
	"github.com/google/uuid"
)

// wildcardWorkflowTest is the real router, called as one signed-in member.
type wildcardWorkflowTest struct {
	t    *testing.T
	ctx  context.Context
	h    http.Handler
	user *utils.AuthUser
}

func newWildcardWorkflowTest(t *testing.T) wildcardWorkflowTest {
	t.Helper()
	ctx := openToolScanTestDB(t)
	// A step that gets as far as starting a container fails there instead of reaching a real one.
	t.Setenv("PATH", t.TempDir())
	id := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'test', 'member')`, id, id+"@test.invalid"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
	return wildcardWorkflowTest{t, ctx, buildRouter(), &utils.AuthUser{ID: id, Role: "member", AuthMethod: "session", CSRFToken: "tok"}}
}

func (w wildcardWorkflowTest) call(method, path, body string, out interface{}) (int, string) {
	w.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "tok")
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req.WithContext(utils.WithAuthUser(req.Context(), w.user)))
	if out != nil {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			w.t.Fatalf("%s %s answered %d %s: %v", method, path, rec.Code, rec.Body.String(), err)
		}
	}
	return rec.Code, rec.Body.String()
}

// allAutoScanStepsOff makes an Auto scan end at once.
func allAutoScanStepsOff(t *testing.T, ctx context.Context) {
	t.Helper()
	set := func(v string) {
		if _, err := dbPool.Exec(context.Background(), `UPDATE auto_scan_config SET amass=`+v+`, sublist3r=`+v+`, assetfinder=`+v+`, gau=`+v+`, ctl=`+v+`,
			subfinder=`+v+`, consolidate_httpx_round1=`+v+`, shuffledns=`+v+`, cewl=`+v+`, consolidate_httpx_round2=`+v+`, gospider=`+v+`,
			subdomainizer=`+v+`, consolidate_httpx_round3=`+v+`, nuclei_screenshot=`+v+`, metadata=`+v+`, nuclei=`+v); err != nil {
			t.Fatalf("set auto_scan_config: %v", err)
		}
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO auto_scan_config (id) SELECT gen_random_uuid() WHERE NOT EXISTS (SELECT 1 FROM auto_scan_config)`); err != nil {
		t.Fatalf("seed auto_scan_config: %v", err)
	}
	set("false")
	t.Cleanup(func() { set("true") })
}

func TestAutoScanStartsOnWildcardTargetsOnly(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	allAutoScanStepsOff(t, w.ctx)
	urlID := insertLifecycleTarget(t, w.ctx, "URL", "workspace", "")
	wildcardID := insertLifecycleTarget(t, w.ctx, "Wildcard", "workspace", "")

	code, text := w.call(http.MethodPost, "/api/auto-scan/session/start", `{"scope_target_id":"`+urlID+`"}`, nil)
	if code != http.StatusBadRequest || !strings.Contains(text, "Auto scan works on Wildcard targets only") {
		t.Errorf("start on a URL target answered %d %s", code, text)
	}
	var sessions int
	if err := dbPool.QueryRow(w.ctx, `SELECT count(*) FROM auto_scan_sessions WHERE scope_target_id = $1`, urlID).Scan(&sessions); err != nil || sessions != 0 {
		t.Errorf("the refused start left %d sessions (%v)", sessions, err)
	}

	// A caller that sends no snapshot, or an empty one, still gets the configuration that is used.
	for _, body := range []string{`{"scope_target_id":"` + wildcardID + `"}`, `{"scope_target_id":"` + wildcardID + `","config_snapshot":{}}`} {
		var started struct {
			SessionID string `json:"session_id"`
		}
		if code, text := w.call(http.MethodPost, "/api/auto-scan/session/start", body, &started); code != http.StatusOK {
			t.Fatalf("start answered %d %s", code, text)
		}
		var session struct {
			Status      string                 `json:"status"`
			Config      map[string]interface{} `json:"config_snapshot"`
			FailedSteps map[string]string      `json:"failed_steps"`
		}
		for i := 0; i < 100; i++ {
			w.call(http.MethodGet, "/api/auto-scan/session/"+started.SessionID, "", &session)
			if session.Status != "running" {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if session.Status != "completed" || session.FailedSteps == nil {
			t.Errorf("session = %+v, want completed with an empty failed_steps", session)
		}
		if off, ok := session.Config["amass"].(bool); !ok || off || session.Config["maxLiveWebServers"] == nil {
			t.Errorf("stored snapshot = %v, want the current configuration", session.Config)
		}
	}
}

func TestAutoScanStateChangesOnlyWhileAScanRuns(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	targetID := insertLifecycleTarget(t, w.ctx, "Wildcard", "workspace", "")
	// Left behind by a run that ended just before someone pressed Pause.
	if _, err := dbPool.Exec(w.ctx, `
		INSERT INTO auto_scan_state (scope_target_id, current_step, is_paused, is_cancelled) VALUES ($1, 'gospider', true, false)`, targetID); err != nil {
		t.Fatalf("insert state: %v", err)
	}
	type state struct {
		Step      string `json:"current_step"`
		Paused    bool   `json:"is_paused"`
		Cancelled bool   `json:"is_cancelled"`
	}
	path := "/api/auto-scan-state/" + targetID

	var got state
	if w.call(http.MethodGet, path, "", &got); got != (state{"completed", false, false}) {
		t.Errorf("state with no run = %+v, want completed", got)
	}
	code, text := w.call(http.MethodPost, path, `{"current_step":"gospider","is_paused":true,"is_cancelled":false}`, nil)
	if code != http.StatusConflict || !strings.Contains(text, "No Auto scan is running") {
		t.Errorf("pause with no run answered %d %s, want 409", code, text)
	}

	if _, err := dbPool.Exec(w.ctx, `INSERT INTO auto_scan_sessions (scope_target_id, config_snapshot, status) VALUES ($1, '{}', 'running')`, targetID); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	// The step a page sends is the one it last saw. Only the flags are taken from it.
	if code, _ := w.call(http.MethodPost, path, `{"current_step":"completed","is_paused":true,"is_cancelled":false}`, &got); code != http.StatusOK || got != (state{"gospider", true, false}) {
		t.Errorf("pause answered %d %+v", code, got)
	}
	if w.call(http.MethodGet, path, "", &got); got != (state{"gospider", true, false}) {
		t.Errorf("state after the pause = %+v", got)
	}
}

func TestAutoScanListsReturnFailedSteps(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	targetID := insertLifecycleTarget(t, w.ctx, "Wildcard", "workspace", "")
	var sessionID string
	if err := dbPool.QueryRow(w.ctx, `
		INSERT INTO auto_scan_sessions (scope_target_id, config_snapshot, status, failed_steps, error_message)
		VALUES ($1, '{}', 'completed', '{"nuclei":"The scan ran out of time."}', '1 of 3 steps failed: Nuclei') RETURNING id::text`, targetID).Scan(&sessionID); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	for _, path := range []string{"/api/auto-scan/sessions?target_id=" + targetID, "/api/auto-scan/sessions"} {
		var list []struct {
			ID          string            `json:"id"`
			FailedSteps map[string]string `json:"failed_steps"`
		}
		w.call(http.MethodGet, path, "", &list)
		found := false
		for _, s := range list {
			if s.ID == sessionID {
				found = s.FailedSteps["nuclei"] == "The scan ran out of time."
			}
		}
		if !found {
			t.Errorf("%s does not return the failed step", path)
		}
	}
	// Late final numbers do not turn an ended session into another one.
	if _, err := dbPool.Exec(w.ctx, `UPDATE auto_scan_sessions SET status = 'cancelled' WHERE id = $1`, sessionID); err != nil {
		t.Fatal(err)
	}
	w.call(http.MethodPost, "/api/auto-scan/session/"+sessionID+"/final-stats", `{"final_consolidated_subdomains":1,"final_live_web_servers":1}`, nil)
	var status string
	if err := dbPool.QueryRow(w.ctx, `SELECT status FROM auto_scan_sessions WHERE id = $1`, sessionID).Scan(&status); err != nil || status != "cancelled" {
		t.Errorf("status after final-stats = %q (%v), want cancelled", status, err)
	}
}

type childRow struct {
	Name     string  `json:"name"`
	TargetID *string `json:"target_id"`
	Linked   bool    `json:"linked"`
	LinkedTo string  `json:"linked_to"`
	Status   string  `json:"status"`
}

func (w wildcardWorkflowTest) children(parentID, childType string) map[string]childRow {
	w.t.Helper()
	var out struct {
		Items []childRow `json:"items"`
	}
	if code, text := w.call(http.MethodGet, "/scopetarget/"+parentID+"/children?type="+childType, "", &out); code != http.StatusOK {
		w.t.Fatalf("children answered %d %s", code, text)
	}
	rows := map[string]childRow{}
	for _, it := range out.Items {
		rows[it.Name] = it
	}
	return rows
}

func TestChildStatusFollowsTheLatestAutoScan(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	companyID := insertLifecycleTarget(t, w.ctx, "Company", "workspace", "")
	childID := insertLifecycleTarget(t, w.ctx, "Wildcard", "workspace", "")
	if _, err := dbPool.Exec(w.ctx, `UPDATE scope_targets SET parent_id = $1 WHERE id = $2`, companyID, childID); err != nil {
		t.Fatal(err)
	}
	add := func(status string, age time.Duration) {
		if _, err := dbPool.Exec(w.ctx, `INSERT INTO auto_scan_sessions (scope_target_id, config_snapshot, status, started_at) VALUES ($1, '{}', $2, $3)`,
			childID, status, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	name := "*." + childID + ".invalid"
	add("completed", time.Hour)
	if got := w.children(companyID, "Wildcard")[name]; got.Status != "finished" {
		t.Errorf("after a completed Auto scan the child is %q, want finished", got.Status)
	}
	add("running", time.Minute)
	if got := w.children(companyID, "Wildcard")[name]; got.Status != "running" {
		t.Errorf("while an Auto scan runs the child is %q, want running", got.Status)
	}
}

func TestChildLinkedToAnotherParentCanBeOpened(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	first := insertLifecycleTarget(t, w.ctx, "Wildcard", "workspace", "")
	second := insertLifecycleTarget(t, w.ctx, "Wildcard", "workspace", "")
	url := "https://shared." + second + ".invalid"
	for _, parent := range []string{first, second} {
		if _, err := dbPool.Exec(w.ctx, `INSERT INTO target_urls (url, scope_target_id) VALUES ($1, $2)`, url, parent); err != nil {
			// target_urls holds a URL once, so the second parent finds it in its httpx result.
			if _, err := dbPool.Exec(w.ctx, `INSERT INTO httpx_scans (scan_id, domain, status, result, scope_target_id) VALUES ($1, 'x', 'success', $2, $3)`,
				uuid.New().String(), `{"url":"`+url+`"}`, parent); err != nil {
				t.Fatal(err)
			}
		}
	}
	body := `{"type":"URL","values":["` + url + `"]}`
	if code, text := w.call(http.MethodPost, "/scopetarget/"+first+"/children", body, nil); code != http.StatusOK {
		t.Fatalf("add to the first parent answered %d %s", code, text)
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE type = 'URL' AND scope_target = $1`, url)
	})

	own, shared := w.children(first, "URL")[url], w.children(second, "URL")[url]
	if own.TargetID == nil || !own.Linked || own.LinkedTo != "" {
		t.Errorf("first parent's row = %+v", own)
	}
	if shared.TargetID == nil || shared.Linked || shared.Status == "not_added" || shared.LinkedTo != "*."+first+".invalid" {
		t.Errorf("second parent's row = %+v, want it openable and linked to the first", shared)
	}
}

func TestDeletingAWorkflowRefusesWhileUsedInAnotherWorkflow(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	create := func(name, base, steps string) string {
		var out struct {
			ID string `json:"id"`
		}
		if code, text := w.call(http.MethodPost, "/workflows", `{"name":"`+name+`","base":"`+base+`","steps":`+steps+`}`, &out); code >= 300 || out.ID == "" {
			t.Fatalf("create %s answered %d %s", name, code, text)
		}
		t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM custom_workflows WHERE id = $1`, out.ID) })
		return out.ID
	}
	suffix := uuid.New().String()[:8]
	urlID := create("u-"+suffix, "url", `[{"id":"endpoints"}]`)
	wildcardName := "w-" + suffix
	wildcardID := create(wildcardName, "wildcard", `[{"id":"nuclei","title":"Last"},{"id":"url-workflow","workflow_id":"`+urlID+`"}]`)

	var conflict struct {
		Error   string   `json:"error"`
		Message string   `json:"message"`
		Parents []string `json:"parents"`
	}
	if code, text := w.call(http.MethodDelete, "/workflows/"+urlID, "", &conflict); code != http.StatusConflict {
		t.Fatalf("delete while in use answered %d %s, want 409", code, text)
	}
	if conflict.Error != "workflow_in_use" || len(conflict.Parents) != 1 || conflict.Parents[0] != wildcardName || !strings.Contains(conflict.Message, wildcardName) {
		t.Fatalf("409 payload = %+v, want parent %q named", conflict, wildcardName)
	}

	// Once removed from the parent workflow, deleting succeeds.
	if code, text := w.call(http.MethodPut, "/workflows/"+wildcardID, `{"name":"`+wildcardName+`","steps":[{"id":"nuclei","title":"Last"},{"id":"url-workflow"}]}`, nil); code != http.StatusOK {
		t.Fatalf("remove reference answered %d %s", code, text)
	}
	if code, text := w.call(http.MethodDelete, "/workflows/"+urlID, "", nil); code != http.StatusOK {
		t.Fatalf("delete after removing reference answered %d %s", code, text)
	}

	// An install that already holds a stale id gets the default workflow, not a refusal.
	parentID := insertLifecycleTarget(t, w.ctx, "Wildcard", "workspace", "")
	var added struct {
		Created []string `json:"created"`
	}
	if code, text := w.call(http.MethodPost, "/scopetarget/"+parentID+"/children",
		`{"type":"URL","values":["https://a.`+parentID+`.invalid"],"workflow_id":"`+urlID+`"}`, &added); code != http.StatusOK || len(added.Created) != 1 {
		t.Fatalf("add with a deleted workflow answered %d %s", code, text)
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, added.Created[0])
	})
	var workflowID *string
	if err := dbPool.QueryRow(w.ctx, `SELECT workflow_id::text FROM scope_targets WHERE id = $1`, added.Created[0]).Scan(&workflowID); err != nil || workflowID != nil {
		t.Errorf("child workflow = %v (%v), want the default", workflowID, err)
	}
}

func TestNucleiStartsWithoutSavedSettings(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	site := insertLifecycleTarget(t, w.ctx, "URL", "workspace", w.user.ID)
	var address string
	if err := dbPool.QueryRow(w.ctx, `SELECT scope_target FROM scope_targets WHERE id = $1`, site).Scan(&address); err != nil {
		t.Fatal(err)
	}

	var cfg map[string]interface{}
	w.call("GET", "/nuclei-config/"+site, "", &cfg)
	if createdAt, sent := cfg["created_at"]; !sent || createdAt != nil {
		t.Errorf("created_at is %v (sent: %v): null is how the assistant sees that nothing was saved", createdAt, sent)
	}

	started := func(target string) (targets, templates []string) {
		t.Helper()
		var out struct {
			ScanID string `json:"scan_id"`
		}
		if code, body := w.call("POST", "/scopetarget/"+target+"/scans/nuclei/start", "{}", &out); code != 200 || out.ScanID == "" {
			t.Fatalf("starting Nuclei answered %d %s", code, body)
		}
		if err := dbPool.QueryRow(w.ctx, `SELECT targets, templates FROM nuclei_scans WHERE scan_id = $1`, out.ScanID).Scan(&targets, &templates); err != nil {
			t.Fatal(err)
		}
		return targets, templates
	}

	targets, templates := started(site)
	if len(targets) != 1 || targets[0] != address || strings.Join(templates, ",") != strings.Join(utils.DefaultNucleiTemplates, ",") {
		t.Errorf("without settings it runs %v on %v", templates, targets)
	}

	// Saved templates without targets keep the templates and fill in only the targets.
	if code, body := w.call("POST", "/nuclei-config/"+site, `{"targets":[],"templates":["exposures"],"severities":["high"]}`, nil); code != 200 {
		t.Fatalf("saving answered %d %s", code, body)
	}
	if targets, templates = started(site); len(targets) != 1 || targets[0] != address || strings.Join(templates, ",") != "exposures" {
		t.Errorf("with saved templates it runs %v on %v", templates, targets)
	}

	wildcard := insertLifecycleTarget(t, w.ctx, "Wildcard", "workspace", w.user.ID)
	if code, body := w.call("POST", "/scopetarget/"+wildcard+"/scans/nuclei/start", "{}", nil); code != 400 || !strings.Contains(body, "Run httpx first") {
		t.Errorf("a Wildcard target without web servers answered %d %s", code, body)
	}
}
