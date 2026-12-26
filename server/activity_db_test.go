package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

func TestActivityFiltersByAccess(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	utils.InvalidateActivityCache()

	adminID := uuid.New().String()
	creatorID := uuid.New().String()
	memberID := uuid.New().String()
	restrictedTargetID := uuid.New().String()
	workspaceTargetID := uuid.New().String()

	t.Cleanup(func() {
		utils.InvalidateActivityCache()
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{restrictedTargetID, workspaceTargetID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{adminID, creatorID, memberID})
	})

	for _, u := range []struct{ id, email, name, role string }{
		{adminID, "act-admin-" + adminID[:8] + "@test.local", "Admin User", "admin"},
		{creatorID, "act-creator-" + creatorID[:8] + "@test.local", "Creator User", "member"},
		{memberID, "act-member-" + memberID[:8] + "@test.local", "Member User", "member"},
	} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, $4)`,
			u.id, u.email, u.name, u.role); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}

	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'Wildcard', 'Passive', '*.restricted-act.example', false, 'restricted', $2)`,
		restrictedTargetID, creatorID); err != nil {
		t.Fatalf("insert restricted target: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'Company', 'Passive', 'Workspace Act Co', false, 'workspace', $2)`,
		workspaceTargetID, creatorID); err != nil {
		t.Fatalf("insert workspace target: %v", err)
	}

	restrictedLiveID := uuid.New().String()
	workspaceLiveID := uuid.New().String()
	workspaceOldFinishedID := uuid.New().String()

	if _, err := dbPool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'restricted-act.example', 'running', $2)`,
		restrictedLiveID, restrictedTargetID); err != nil {
		t.Fatalf("insert restricted subfinder_scans: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO ctl_company_scans (scan_id, company_name, status, scope_target_id) VALUES ($1, 'Workspace Act Co', 'running', $2)`,
		workspaceLiveID, workspaceTargetID); err != nil {
		t.Fatalf("insert workspace ctl_company_scans: %v", err)
	}
	// Record MCP origin for workspaceLiveID.
	utils.RecordScanStart(ctx, "ctl_company", workspaceLiveID, utils.StartInfo{
		Via:       "mcp",
		UserID:    creatorID,
		Placement: "company/root-domains-no-key",
	})
	// Old finished scan outside default 600s window.
	oldTime := time.Now().UTC().Add(-2 * time.Hour)
	if _, err := dbPool.Exec(ctx, `INSERT INTO ctl_company_scans (scan_id, company_name, status, scope_target_id, created_at) VALUES ($1, 'Workspace Act Co', 'success', $2, $3)`,
		workspaceOldFinishedID, workspaceTargetID, oldTime); err != nil {
		t.Fatalf("insert old ctl_company_scans: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `UPDATE ctl_company_scans SET finished_at = $2 WHERE scan_id = $1`,
		workspaceOldFinishedID, oldTime); err != nil {
		t.Fatalf("backdate finished_at: %v", err)
	}

	memberUser := &utils.AuthUser{ID: memberID, Email: "member@test.local", Role: "member", AuthMethod: "session"}
	adminUser := &utils.AuthUser{ID: adminID, Email: "admin@test.local", Role: "admin", AuthMethod: "session"}

	// Member sees only the workspace target's live run (old finished run excluded, restricted run excluded).
	req := httptest.NewRequest(http.MethodGet, "/activity?window_seconds=600", nil)
	req = req.WithContext(utils.WithAuthUser(req.Context(), memberUser))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("member GET /activity returned %d: %s", rec.Code, rec.Body.String())
	}
	var memberResp utils.ActivityResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &memberResp); err != nil {
		t.Fatalf("decode member activity: %v", err)
	}
	if memberResp.NeedsOKCount != 0 {
		t.Errorf("member needs_ok_count = %d, want 0", memberResp.NeedsOKCount)
	}
	foundWorkspace := false
	for _, it := range memberResp.Items {
		if it.RunID == restrictedLiveID {
			t.Errorf("member saw restricted target run %s", restrictedLiveID)
		}
		if it.RunID == workspaceOldFinishedID {
			t.Errorf("member saw finished run older than window %s", workspaceOldFinishedID)
		}
		if it.RunID == workspaceLiveID {
			foundWorkspace = true
			if it.State != "running" {
				t.Errorf("workspace run state = %q, want running", it.State)
			}
			if it.StartedBy == nil || it.StartedBy.Via != "mcp" || it.StartedBy.Name == nil || *it.StartedBy.Name != "Creator User" || it.StartedBy.You {
				t.Errorf("workspace run started_by = %+v, want via=mcp name=Creator User you=false", it.StartedBy)
			}
			if !it.Cancel.Allowed || it.Cancel.URL != "/api/scans/ctl_company/"+workspaceLiveID+"/cancel" {
				t.Errorf("workspace run cancel = %+v, want allowed=true", it.Cancel)
			}
		}
	}
	if !foundWorkspace {
		t.Fatalf("member did not see workspace live run %s (items=%d)", workspaceLiveID, len(memberResp.Items))
	}

	// Admin sees both workspace and restricted live runs.
	utils.InvalidateActivityCache()
	reqA := httptest.NewRequest(http.MethodGet, "/activity?window_seconds=600", nil)
	reqA = reqA.WithContext(utils.WithAuthUser(reqA.Context(), adminUser))
	recA := httptest.NewRecorder()
	r.ServeHTTP(recA, reqA)
	if recA.Code != http.StatusOK {
		t.Fatalf("admin GET /activity returned %d: %s", recA.Code, recA.Body.String())
	}
	var adminResp utils.ActivityResponse
	if err := json.Unmarshal(recA.Body.Bytes(), &adminResp); err != nil {
		t.Fatalf("decode admin activity: %v", err)
	}
	seenRestricted, seenWorkspace := false, false
	for _, it := range adminResp.Items {
		if it.RunID == restrictedLiveID {
			seenRestricted = true
		}
		if it.RunID == workspaceLiveID {
			seenWorkspace = true
		}
	}
	if !seenRestricted || !seenWorkspace {
		t.Errorf("admin activity missing expected runs: restricted=%v workspace=%v", seenRestricted, seenWorkspace)
	}
	if adminResp.RunningCount < 2 || adminResp.PollAfterMs != 3000 {
		t.Errorf("admin counts/poll = (running=%d, poll=%d), want running>=2 poll=3000", adminResp.RunningCount, adminResp.PollAfterMs)
	}

	// GET /scope-target-metrics returns latest_runs filtered by ACL.
	reqM := httptest.NewRequest(http.MethodGet, "/scope-target-metrics", nil)
	reqM = reqM.WithContext(utils.WithAuthUser(reqM.Context(), memberUser))
	recM := httptest.NewRecorder()
	r.ServeHTTP(recM, reqM)
	if recM.Code != http.StatusOK {
		t.Fatalf("GET /scope-target-metrics returned %d: %s", recM.Code, recM.Body.String())
	}
	var metricsResp struct {
		LatestRuns map[string]utils.LatestTargetRun `json:"latest_runs"`
	}
	if err := json.Unmarshal(recM.Body.Bytes(), &metricsResp); err != nil {
		t.Fatalf("decode metrics: %v", err)
	}
	if _, leaked := metricsResp.LatestRuns[restrictedTargetID]; leaked {
		t.Errorf("member latest_runs leaked restricted target %s", restrictedTargetID)
	}
	lr, ok := metricsResp.LatestRuns[workspaceTargetID]
	if !ok || lr.Kind != "ctl_company" || lr.Status != "running" {
		t.Errorf("workspace latest_runs = (%+v, %v), want kind=ctl_company status=running", lr, ok)
	}
}

func TestScanRunStateMatchesActivityItem(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	utils.InvalidateActivityCache()

	creatorID := uuid.New().String()
	viewerID := uuid.New().String()
	outsiderID := uuid.New().String()
	targetID := uuid.New().String()

	t.Cleanup(func() {
		utils.InvalidateActivityCache()
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1::uuid`, targetID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{creatorID, viewerID, outsiderID})
	})

	for _, u := range []struct{ id, email, name string }{
		{creatorID, "st-creator-" + creatorID[:8] + "@test.local", "Dana"},
		{viewerID, "st-viewer-" + viewerID[:8] + "@test.local", "Viewer"},
		{outsiderID, "st-outsider-" + outsiderID[:8] + "@test.local", "Outsider"},
	} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, 'member')`,
			u.id, u.email, u.name); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'URL', 'Passive', 'https://state-test.example', false, 'restricted', $2)`,
		targetID, creatorID); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by) VALUES ($1, $2, 'viewer', $3)`,
		targetID, viewerID, creatorID); err != nil {
		t.Fatalf("insert viewer member: %v", err)
	}

	runID := uuid.New().String()
	oldRunID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO katana_url_scans (scan_id, url, status, scope_target_id) VALUES ($1, 'https://state-test.example', 'running', $2)`,
		runID, targetID); err != nil {
		t.Fatalf("insert katana_url_scans: %v", err)
	}

	creator := &utils.AuthUser{ID: creatorID, Email: "creator@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	viewer := &utils.AuthUser{ID: viewerID, Email: "viewer@test.local", Role: "member", AuthMethod: "session"}
	outsider := &utils.AuthUser{ID: outsiderID, Email: "outsider@test.local", Role: "member", AuthMethod: "session"}

	// Cancel run via CancelScan so stop meta and finished_at are set.
	if _, code, err := utils.CancelScan(ctx, creator, "katana_url", runID, "127.0.0.1", utils.CancelOptions{}); err != nil || code != http.StatusOK {
		t.Fatalf("CancelScan = (%d, %v), want 200", code, err)
	}

	// Read from GET /activity as creator.
	reqAct := httptest.NewRequest(http.MethodGet, "/activity?scope_target_id="+targetID, nil)
	reqAct = reqAct.WithContext(utils.WithAuthUser(reqAct.Context(), creator))
	recAct := httptest.NewRecorder()
	r.ServeHTTP(recAct, reqAct)
	if recAct.Code != http.StatusOK {
		t.Fatalf("GET /activity returned %d: %s", recAct.Code, recAct.Body.String())
	}
	var actResp utils.ActivityResponse
	if err := json.Unmarshal(recAct.Body.Bytes(), &actResp); err != nil {
		t.Fatalf("decode activity: %v", err)
	}
	var fromAct *utils.ActivityItem
	for i := range actResp.Items {
		if actResp.Items[i].RunID == runID {
			fromAct = &actResp.Items[i]
			break
		}
	}
	if fromAct == nil {
		t.Fatalf("cancelled run %s not found in GET /activity", runID)
	}

	// Read from GET /scans/katana-url/{id}/state (alias accepted) as creator.
	reqState := httptest.NewRequest(http.MethodGet, "/scans/katana-url/"+runID+"/state", nil)
	reqState = reqState.WithContext(utils.WithAuthUser(reqState.Context(), creator))
	recState := httptest.NewRecorder()
	r.ServeHTTP(recState, reqState)
	if recState.Code != http.StatusOK {
		t.Fatalf("GET /state returned %d: %s", recState.Code, recState.Body.String())
	}
	var stateResp struct {
		Item utils.ActivityItem `json:"item"`
	}
	if err := json.Unmarshal(recState.Body.Bytes(), &stateResp); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if stateResp.Item.Key != fromAct.Key || stateResp.Item.State != fromAct.State || stateResp.Item.State != "cancelled" {
		t.Fatalf("state item mismatch: state=%+v act=%+v", stateResp.Item, *fromAct)
	}
	if stateResp.Item.Stop == nil || stateResp.Item.Stop.By == nil || *stateResp.Item.Stop.By != "user" || !stateResp.Item.Stop.You || stateResp.Item.Stop.Results != "kept" {
		t.Fatalf("state item stop = %+v, want by=user you=true results=kept", stateResp.Item.Stop)
	}

	// A finished run outside the Activity window is still served by /state.
	oldTime := time.Now().UTC().Add(-3 * time.Hour)
	if _, err := dbPool.Exec(ctx, `INSERT INTO katana_url_scans (scan_id, url, status, scope_target_id, created_at) VALUES ($1, 'https://state-test.example', 'success', $2, $3)`,
		oldRunID, targetID, oldTime); err != nil {
		t.Fatalf("insert old katana_url_scans: %v", err)
	}
	_, _ = dbPool.Exec(ctx, `UPDATE katana_url_scans SET finished_at = $2 WHERE scan_id = $1`, oldRunID, oldTime)

	// Viewer can read /state for oldRunID.
	reqV := httptest.NewRequest(http.MethodGet, "/scans/katana_url/"+oldRunID+"/state", nil)
	reqV = reqV.WithContext(utils.WithAuthUser(reqV.Context(), viewer))
	recV := httptest.NewRecorder()
	r.ServeHTTP(recV, reqV)
	if recV.Code != http.StatusOK {
		t.Fatalf("viewer GET /state for old run returned %d: %s", recV.Code, recV.Body.String())
	}

	// Outsider is blocked with 403.
	reqO := httptest.NewRequest(http.MethodGet, "/scans/katana_url/"+runID+"/state", nil)
	reqO = reqO.WithContext(utils.WithAuthUser(reqO.Context(), outsider))
	recO := httptest.NewRecorder()
	r.ServeHTTP(recO, reqO)
	if recO.Code != http.StatusForbidden {
		t.Fatalf("outsider GET /state returned %d, want 403", recO.Code)
	}

	// Unknown run returns 404.
	req404 := httptest.NewRequest(http.MethodGet, "/scans/katana_url/"+uuid.New().String()+"/state", nil)
	req404 = req404.WithContext(utils.WithAuthUser(req404.Context(), creator))
	rec404 := httptest.NewRecorder()
	r.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("missing run GET /state returned %d, want 404", rec404.Code)
	}
}

func TestActivityTablesAndColumnsExistInSchema(t *testing.T) {
	ctx := openToolScanTestDB(t)

	colsByTable := map[string]map[string]bool{}
	rows, err := dbPool.Query(ctx, `
		SELECT table_name, column_name
		FROM information_schema.columns
		WHERE table_schema = 'public'`)
	if err != nil {
		t.Fatalf("query information_schema.columns: %v", err)
	}
	for rows.Next() {
		var tbl, col string
		if rows.Scan(&tbl, &col) == nil {
			if colsByTable[tbl] == nil {
				colsByTable[tbl] = map[string]bool{}
			}
			colsByTable[tbl][col] = true
		}
	}
	rows.Close()

	for _, k := range utils.ScanKinds() {
		if k.MemoryOnly || k.Table == "" || k.Key == "ffuf" {
			continue
		}
		cols := colsByTable[k.Table]
		if cols == nil {
			t.Errorf("kind %s: table %s missing from public schema", k.Key, k.Table)
			continue
		}
		for _, col := range []string{
			k.IDColName(),
			k.TargetColName(),
			k.StatusColName(),
			k.ErrorColName(),
			"finished_at",
			"progress_done",
			"progress_total",
			"progress_label",
			"progress_item",
		} {
			if !cols[col] {
				t.Errorf("kind %s: column %s.%s missing from schema", k.Key, k.Table, col)
			}
		}
		if k.AutoScanColumn != "" && !cols[k.AutoScanColumn] {
			t.Errorf("kind %s: auto_scan column %s.%s missing from schema", k.Key, k.Table, k.AutoScanColumn)
		}
	}
}

