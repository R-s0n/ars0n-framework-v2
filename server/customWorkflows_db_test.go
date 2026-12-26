package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

func TestCustomWorkflowsCRUDPermissionsAssignmentAndAutoScanFilter(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	creatorID := uuid.New().String()
	otherID := uuid.New().String()
	adminID := uuid.New().String()
	wildcardID := uuid.New().String()
	companyID := uuid.New().String()
	var wfID string

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{wildcardID, companyID})
		if wfID != "" {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = $1`, wfID)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{creatorID, otherID, adminID})
	})

	for _, u := range []struct{ id, email, name, role string }{
		{creatorID, "wf-creator-" + creatorID[:8] + "@test.local", "Creator", "member"},
		{otherID, "wf-other-" + otherID[:8] + "@test.local", "Other", "member"},
		{adminID, "wf-admin-" + adminID[:8] + "@test.local", "Admin", "admin"},
	} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, $4)`, u.id, u.email, u.name, u.role); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Wildcard', 'Passive', '*.wf-test.example', false, 'workspace', $3),
		($2, 'Company', 'Passive', 'WF Test Co', false, 'workspace', $3)`, wildcardID, companyID, creatorID); err != nil {
		t.Fatalf("insert targets: %v", err)
	}

	creator := &utils.AuthUser{ID: creatorID, Email: "creator@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	other := &utils.AuthUser{ID: otherID, Email: "other@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	admin := &utils.AuthUser{ID: adminID, Email: "admin@test.local", Role: "admin", AuthMethod: "session", CSRFToken: "tok"}

	doReq := func(method, path string, user *utils.AuthUser, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		if user != nil {
			req.Header.Set("X-CSRF-Token", user.CSRFToken)
			req = req.WithContext(utils.WithAuthUser(req.Context(), user))
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// Validation checks: bad base, later parent, depth > 3, title > 36 chars, >64KB payload.
	if rec := doReq(http.MethodPost, "/workflows", creator, `{"name":"Bad","base":"mobile","steps":[]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad base returned %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/workflows", creator, `{"name":"Bad","base":"wildcard","steps":[{"id":"child","parent":"later"},{"id":"later","parent":null}]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("later parent returned %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/workflows", creator, `{"name":"Bad","base":"wildcard","steps":[{"id":"a","parent":null},{"id":"b","parent":"a"},{"id":"c","parent":"b"},{"id":"d","parent":"c"}]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("depth 4 returned %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/workflows", creator, `{"name":"Bad","base":"wildcard","steps":[{"id":"a","parent":null,"title":"A step title that is well over thirty six characters long"}]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("long step title returned %d, want 400", rec.Code)
	}
	huge := `{"name":"Huge","base":"wildcard","steps":[{"id":"a","parent":null,"title":"` + strings.Repeat("x", 70*1024) + `"}]}`
	if rec := doReq(http.MethodPost, "/workflows", creator, huge); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf(">64KB payload returned %d, want 413", rec.Code)
	}

	// Create valid custom Wildcard workflow (omits active-enumeration, disables gau in subdomain-scraping).
	validPayload := `{
		"name": "Quick wildcard pass",
		"base": "wildcard",
		"steps": [
			{"id": "subdomain-scraping", "parent": null, "off_tools": ["gau"]},
			{"id": "consolidate-round-1", "parent": null},
			{"id": "nuclei", "parent": null, "title": "Quick Nuclei pass"}
		]
	}`
	rec := doReq(http.MethodPost, "/workflows", creator, validPayload)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /workflows returned %d: %s", rec.Code, rec.Body.String())
	}
	var created utils.CustomWorkflow
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created workflow: %v", err)
	}
	wfID = created.ID

	// Non-creator member cannot edit or delete (403).
	if rec := doReq(http.MethodPut, "/workflows/"+wfID, other, validPayload); rec.Code != http.StatusForbidden {
		t.Fatalf("other member PUT /workflows returned %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/workflows/"+wfID, other, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("other member DELETE /workflows returned %d, want 403", rec.Code)
	}

	// Creator can update.
	updatedPayload := strings.Replace(validPayload, "Quick wildcard pass", "Faster wildcard pass", 1)
	if rec := doReq(http.MethodPut, "/workflows/"+wfID, creator, updatedPayload); rec.Code != http.StatusOK {
		t.Fatalf("creator PUT /workflows returned %d: %s", rec.Code, rec.Body.String())
	}

	// Assign to mismatched Company target -> 400.
	if rec := doReq(http.MethodPut, "/scopetarget/"+companyID+"/workflow", creator, `{"workflow_id":"`+wfID+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("assign wildcard workflow to company returned %d, want 400", rec.Code)
	}

	// Assign to matching Wildcard target -> 200.
	if rec := doReq(http.MethodPut, "/scopetarget/"+wildcardID+"/workflow", creator, `{"workflow_id":"`+wfID+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("assign wildcard workflow to wildcard returned %d: %s", rec.Code, rec.Body.String())
	}

	// Verify LoadTargetWorkflowFilter skips omitted sections & off_tools for Auto scan.
	filter, err := utils.LoadTargetWorkflowFilter(ctx, wildcardID)
	if err != nil || filter == nil {
		t.Fatalf("LoadTargetWorkflowFilter failed: filter=%v err=%v", filter, err)
	}
	if !filter.ShouldSkip("active-enumeration", "amass") {
		t.Errorf("expected omitted section active-enumeration to be skipped")
	}
	if !filter.ShouldSkip("subdomain-scraping", "gau") {
		t.Errorf("expected off_tool gau in subdomain-scraping to be skipped")
	}
	if filter.ShouldSkip("subdomain-scraping", "subfinder") {
		t.Errorf("expected enabled subfinder in subdomain-scraping NOT to be skipped")
	}
	if filter.ShouldSkip("consolidate-round-1", "") {
		t.Errorf("expected included consolidate-round-1 NOT to be skipped")
	}

	// Admin can delete workflow, and ON DELETE SET NULL clears scope_targets.workflow_id without deleting target.
	if rec := doReq(http.MethodDelete, "/workflows/"+wfID, admin, ""); rec.Code != http.StatusOK {
		t.Fatalf("admin DELETE /workflows returned %d: %s", rec.Code, rec.Body.String())
	}
	wfID = ""
	var afterWfID sql.NullString
	if err := dbPool.QueryRow(ctx, `SELECT workflow_id::text FROM scope_targets WHERE id = $1`, wildcardID).Scan(&afterWfID); err != nil {
		t.Fatalf("query target after workflow delete: %v", err)
	}
	if afterWfID.Valid {
		t.Fatalf("expected scope_targets.workflow_id = NULL after workflow deletion, got %q", afterWfID.String)
	}
}
