package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// The handlers an assistant calls must say what they did: a config sent as JSON is saved, a change to
// a row that does not exist is a 404, and a stopped scan still counts the findings it kept.
func TestHandlersAnAssistantCallsReportWhatTheyDid(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	adminID := uuid.New().String()
	companyID := uuid.New().String()
	wildcardID := uuid.New().String()
	urlID := uuid.New().String()
	domain := "assist-" + wildcardID[:8] + ".test"

	t.Cleanup(func() {
		bg := context.Background()
		_, _ = dbPool.Exec(bg, `DELETE FROM scope_targets WHERE id IN ($1, $2)`, wildcardID, companyID)
		_, _ = dbPool.Exec(bg, `DELETE FROM users WHERE id = $1`, adminID)
	})

	mustExec := func(sql string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("exec %s: %v", sql, err)
		}
	}
	mustExec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Assistant Admin', 'admin')`,
		adminID, "assistant-"+adminID+"@test.invalid")
	mustExec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by, visibility)
		VALUES ($1, 'Company', 'Passive', $2, FALSE, $3, 'workspace')`, companyID, "Assistant "+companyID, adminID)
	mustExec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by, visibility, parent_id)
		VALUES ($1, 'Wildcard', 'Passive', $2, FALSE, $3, 'workspace', $4)`, wildcardID, "*."+domain, adminID, companyID)
	mustExec(`INSERT INTO target_urls (id, url, scope_target_id) VALUES ($1, $2, $3)`,
		urlID, "https://www."+domain, wildcardID)
	mustExec(`INSERT INTO nuclei_scans (scan_id, scope_target_id, targets, templates, status, result, created_at)
		VALUES ($1, $2, ARRAY[$3], ARRAY['cves'], 'cancelled', '[{"info":{"severity":"high"}},{"info":{"severity":"info"}}]', NOW())`,
		uuid.New().String(), wildcardID, "https://www."+domain)

	admin := &utils.AuthUser{ID: adminID, Email: "a@test.invalid", Role: "admin", AuthMethod: "session", CSRFToken: "csrf-a"}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = req.WithContext(utils.WithAuthUser(req.Context(), admin))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", admin.CSRFToken)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// Cloud Enum settings as JSON.
	if rec := do(http.MethodPost, "/cloud-enum-config/"+companyID,
		`{"keywords":["assist"],"threads":7,"selected_services":{"aws":["s3"]}}`); rec.Code != http.StatusOK {
		t.Fatalf("save cloud enum config as JSON returned %d: %s", rec.Code, rec.Body.String())
	}
	var saved struct {
		Keywords []string            `json:"keywords"`
		Threads  int                 `json:"threads"`
		Services map[string][]string `json:"selected_services"`
	}
	if err := json.Unmarshal(do(http.MethodGet, "/cloud-enum-config/"+companyID, "").Body.Bytes(), &saved); err != nil {
		t.Fatalf("decode cloud enum config: %v", err)
	}
	if saved.Threads != 7 || len(saved.Keywords) != 1 || len(saved.Services["aws"]) != 1 {
		t.Errorf("stored cloud enum config = %+v, want the values that were sent", saved)
	}

	// The interest score answers with what it stored.
	rec := do(http.MethodPut, "/api/target-urls/"+urlID+"/roi-score", `{"roi_score":42}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"roi_score":42`) {
		t.Errorf("PUT roi-score returned %d %q, want 200 with the stored score", rec.Code, rec.Body.String())
	}

	// A stopped Nuclei scan keeps its findings, in the target metrics and in the parent's list.
	var metrics struct {
		Metrics map[string]map[string]int `json:"metrics"`
	}
	if err := json.Unmarshal(do(http.MethodGet, "/scope-target-metrics", "").Body.Bytes(), &metrics); err != nil {
		t.Fatalf("decode metrics: %v", err)
	}
	if got := metrics.Metrics[wildcardID]["findings"]; got != 2 {
		t.Errorf("findings of a stopped scan = %d, want 2", got)
	}
	children := do(http.MethodGet, "/scopetarget/"+companyID+"/children?type=Wildcard", "")
	if children.Code != http.StatusOK || !strings.Contains(children.Body.String(), `"findings":2`) {
		t.Errorf("children returned %d %s, want the stopped scan's 2 findings", children.Code, children.Body.String())
	}

	// Deleting a row twice, and scoring one that is gone.
	if rec := do(http.MethodDelete, "/api/target-urls/"+urlID, ""); rec.Code != http.StatusOK {
		t.Fatalf("DELETE target url returned %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodDelete, "/api/target-urls/"+urlID, ""); rec.Code != http.StatusNotFound {
		t.Errorf("second DELETE returned %d, want 404", rec.Code)
	}
	if rec := do(http.MethodPut, "/api/target-urls/"+urlID+"/roi-score", `{"roi_score":1}`); rec.Code != http.StatusNotFound {
		t.Errorf("PUT roi-score on a deleted row returned %d, want 404", rec.Code)
	}
}

// Every route that deletes one row by its id answers 404 when there is no such row. "Deleted" for an id
// that never existed makes an assistant, or a person, believe that something is gone.
func TestDeletingAnUnknownIDIsNotFound(t *testing.T) {
	openToolScanTestDB(t)
	r := buildRouter()
	admin := &utils.AuthUser{ID: uuid.New().String(), Email: "a@test.invalid", Role: "admin", AuthMethod: "session", CSRFToken: "csrf-a"}

	// Paths with one variable, at the end: the id of the row.
	oneID := regexp.MustCompile(`^[^{]*\{[a-z_]*id\}$`)
	tested := 0
	err := r.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, _ := route.GetPathTemplate()
		methods, _ := route.GetMethods()
		if !slices.Contains(methods, http.MethodDelete) || !oneID.MatchString(path) {
			return nil
		}
		tested++
		url := path[:strings.Index(path, "{")] + uuid.New().String()
		req := httptest.NewRequest(http.MethodDelete, url, nil)
		req = req.WithContext(utils.WithAuthUser(req.Context(), admin))
		req.Header.Set("X-CSRF-Token", admin.CSRFToken)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("DELETE %s with an unknown id returned %d %.120s, want 404", path, rec.Code, rec.Body.String())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if tested < 30 {
		t.Errorf("only %d delete routes were tested, want at least 30", tested)
	}
}

func TestNucleiTemplateRowsLeaveOutWhatCannotRun(t *testing.T) {
	templates, directories := nucleiTemplateRows([]utils.NucleiTemplate{
		{ID: "example-takeover", Path: "http/takeovers/example.yaml"},
		{ID: "needs-an-option", Path: "code/needs-an-option.yaml", Blocked: true},
		{ID: "CVE-2024-0001", Path: "http/cves/2024/CVE-2024-0001.yaml"},
		{ID: "root-level", Path: "root-level.yml"},
	})

	var ids []string
	for _, tpl := range templates {
		ids = append(ids, tpl["id"].(string))
	}
	if got := strings.Join(ids, ","); got != "example-takeover,CVE-2024-0001,root-level" {
		t.Errorf("template ids = %q", got)
	}
	if templates[0]["directory"] != "http/takeovers" || templates[2]["directory"] != "" {
		t.Errorf("directories on the rows = %v and %v", templates[0]["directory"], templates[2]["directory"])
	}
	counts := map[string]int{}
	for _, d := range directories {
		counts[d["path"].(string)] = d["count"].(int)
	}
	if counts["http/takeovers"] != 1 || counts["http/cves/2024"] != 1 {
		t.Errorf("directory counts = %v", counts)
	}
}
