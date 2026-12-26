package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

func TestToolPreferencesAccessScopesAndAutoScanSkip(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	creatorID := uuid.New().String()
	viewerID := uuid.New().String()
	adminID := uuid.New().String()
	targetID := uuid.New().String()

	for _, u := range []struct{ id, role, prefix string }{
		{creatorID, "member", "pref-creator"},
		{viewerID, "member", "pref-viewer"},
		{adminID, "admin", "pref-admin"},
	} {
		if _, err := dbPool.Exec(ctx,
			`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, $4)`,
			u.id, u.prefix+"-"+u.id+"@test.invalid", u.prefix, u.role); err != nil {
			t.Fatalf("insert user %s: %v", u.prefix, err)
		}
	}
	if _, err := dbPool.Exec(ctx,
		`INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by, visibility) VALUES ($1, 'Wildcard', 'Passive', $2, FALSE, $3, 'restricted')`,
		targetID, "*.pref-"+targetID+".invalid", creatorID); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	if _, err := dbPool.Exec(ctx,
		`INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by) VALUES ($1, $2, 'viewer', $3)`,
		targetID, viewerID, creatorID); err != nil {
		t.Fatalf("insert viewer member: %v", err)
	}

	t.Cleanup(func() {
		bg := context.Background()
		_, _ = dbPool.Exec(bg, `DELETE FROM tool_preferences WHERE scope_target_id IS NULL AND tool_key IN ('gau', 'censys-company')`)
		_, _ = dbPool.Exec(bg, `DELETE FROM scope_targets WHERE id = $1`, targetID)
		_, _ = dbPool.Exec(bg, `DELETE FROM users WHERE id IN ($1, $2, $3)`, creatorID, viewerID, adminID)
	})

	creator := &utils.AuthUser{ID: creatorID, Email: "c@test.invalid", Role: "member", AuthMethod: "session", CSRFToken: "csrf-c"}
	viewer := &utils.AuthUser{ID: viewerID, Email: "v@test.invalid", Role: "member", AuthMethod: "session", CSRFToken: "csrf-v"}
	admin := &utils.AuthUser{ID: adminID, Email: "a@test.invalid", Role: "admin", AuthMethod: "session", CSRFToken: "csrf-a"}

	doReq := func(user *utils.AuthUser, method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req = req.WithContext(utils.WithAuthUser(req.Context(), user))
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-CSRF-Token", user.CSRFToken)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// 1. Viewer can GET (can_write: false), but POST answers 403.
	rec := doReq(viewer, http.MethodGet, "/tool-preferences/"+targetID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer GET got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var resp utils.ToolPreferencesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal viewer GET: %v", err)
	}
	if resp.CanWrite {
		t.Errorf("viewer GET can_write = true, want false")
	}

	rec = doReq(viewer, http.MethodPost, "/tool-preferences/"+targetID, map[string]any{
		"tool_key": "sublist3r", "scope": "target", "turned_off": true,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST got %d (%s), want 403", rec.Code, rec.Body.String())
	}

	// 2. Creator can turn off a tool for this target, but gets 403 for scope=everywhere.
	rec = doReq(creator, http.MethodPost, "/tool-preferences/"+targetID, map[string]any{
		"tool_key": "sublist3r", "scope": "target", "turned_off": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("creator POST target got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	rec = doReq(creator, http.MethodPost, "/tool-preferences/"+targetID, map[string]any{
		"tool_key": "gau", "scope": "everywhere", "turned_off": true,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin POST everywhere got %d (%s), want 403", rec.Code, rec.Body.String())
	}

	// 3. Invalid tool_key answers 400.
	rec = doReq(creator, http.MethodPost, "/tool-preferences/"+targetID, map[string]any{
		"tool_key": "../BadKey", "scope": "target", "turned_off": true,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid tool_key got %d (%s), want 400", rec.Code, rec.Body.String())
	}

	// 4. Admin can turn off a tool for every target, and GET returns both scopes.
	rec = doReq(admin, http.MethodPost, "/tool-preferences/"+targetID, map[string]any{
		"tool_key": "gau", "scope": "everywhere", "turned_off": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin POST everywhere got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	rec = doReq(creator, http.MethodGet, "/tool-preferences/"+targetID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("creator GET got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	resp = utils.ToolPreferencesResponse{}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal creator GET: %v", err)
	}
	if !resp.CanWrite {
		t.Errorf("creator GET can_write = false, want true")
	}
	if len(resp.TurnedOff) != 2 {
		t.Fatalf("GET turned_off = %+v, want 2 entries", resp.TurnedOff)
	}
	foundTarget, foundGlobal := false, false
	for _, e := range resp.TurnedOff {
		if e.ToolKey == "sublist3r" && e.Scope == "target" {
			foundTarget = true
		}
		if e.ToolKey == "gau" && e.Scope == "everywhere" {
			foundGlobal = true
		}
	}
	if !foundTarget || !foundGlobal {
		t.Fatalf("GET turned_off missing expected scopes: %+v", resp.TurnedOff)
	}

	// 5. Auto scan skips both target-scoped (sublist3r) and global (gau) turned-off steps and records reason "turned_off".
	_, _ = dbPool.Exec(ctx, `DELETE FROM auto_scan_config`)
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO auto_scan_config (
			amass, sublist3r, assetfinder, gau, ctl, subfinder,
			consolidate_httpx_round1, shuffledns, cewl, consolidate_httpx_round2,
			gospider, subdomainizer, consolidate_httpx_round3,
			nuclei_screenshot, metadata, nuclei,
			max_consolidated_subdomains, max_live_web_servers
		) VALUES (
			false, true, false, true, false, false,
			false, false, false, false,
			false, false, false,
			false, false, false,
			0, 0
		)`); err != nil {
		t.Fatalf("seed auto_scan_config: %v", err)
	}

	sessionID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO auto_scan_sessions (id, scope_target_id, config_snapshot, status)
		VALUES ($1, $2, '{}'::jsonb, 'running')`, sessionID, targetID); err != nil {
		t.Fatalf("insert auto_scan_session: %v", err)
	}

	utils.RunAutoScanSync(ctx, sessionID, targetID, nil)

	rec = doReq(creator, http.MethodGet, "/api/auto-scan/session/"+sessionID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET auto-scan session got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var sessionResp struct {
		Status       string                      `json:"status"`
		SkippedSteps []utils.AutoScanSkippedStep `json:"skipped_steps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sessionResp); err != nil {
		t.Fatalf("unmarshal session: %v", err)
	}
	if sessionResp.Status != "completed" {
		t.Errorf("session status = %q, want completed", sessionResp.Status)
	}
	if len(sessionResp.SkippedSteps) != 2 {
		t.Fatalf("skipped_steps = %+v, want 2 entries", sessionResp.SkippedSteps)
	}
	if sessionResp.SkippedSteps[0].Step != "sublist3r" || sessionResp.SkippedSteps[0].Reason != "turned_off" {
		t.Errorf("skipped_steps[0] = %+v, want sublist3r/turned_off", sessionResp.SkippedSteps[0])
	}
	if sessionResp.SkippedSteps[1].Step != "gau" || sessionResp.SkippedSteps[1].Reason != "turned_off" {
		t.Errorf("skipped_steps[1] = %+v, want gau/turned_off", sessionResp.SkippedSteps[1])
	}

	// 6. Turning back on removes the preference.
	rec = doReq(creator, http.MethodPost, "/tool-preferences/"+targetID, map[string]any{
		"tool_key": "sublist3r", "scope": "target", "turned_off": false,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("turn on sublist3r got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	off, err := utils.IsToolTurnedOff(ctx, targetID, "sublist3r")
	if err != nil || off {
		t.Errorf("IsToolTurnedOff(sublist3r) after turn-on = %v, %v; want false, nil", off, err)
	}
}
