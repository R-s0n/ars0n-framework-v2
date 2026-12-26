package main

import (
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"
	"github.com/google/uuid"
)

func TestMigration0008StampsFinishedAt(t *testing.T) {
	ctx := openToolScanTestDB(t)
	pool := dbPool

	targetID := uuid.New().String()
	_, err := pool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility) VALUES ($1, 'Wildcard', 'Passive', '*.m0008.example', false, 'workspace')`, targetID)
	if err != nil {
		t.Fatalf("insert target: %v", err)
	}
	defer func() { _, _ = pool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID) }()

	// 1. running -> success sets finished_at; success -> running clears it.
	scan1 := uuid.New().String()
	if _, err := pool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'm0008.example', 'running', $2)`, scan1, targetID); err != nil {
		t.Fatalf("insert scan1: %v", err)
	}
	var fin sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT finished_at FROM subfinder_scans WHERE scan_id = $1`, scan1).Scan(&fin); err != nil {
		t.Fatalf("select scan1 running: %v", err)
	}
	if fin.Valid {
		t.Fatalf("running row must have NULL finished_at, got %v", fin.Time)
	}

	if _, err := pool.Exec(ctx, `UPDATE subfinder_scans SET status = 'success' WHERE scan_id = $1`, scan1); err != nil {
		t.Fatalf("update scan1 success: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT finished_at FROM subfinder_scans WHERE scan_id = $1`, scan1).Scan(&fin); err != nil {
		t.Fatalf("select scan1 success: %v", err)
	}
	if !fin.Valid {
		t.Fatal("success row must have non-NULL finished_at set by trigger")
	}

	if _, err := pool.Exec(ctx, `UPDATE subfinder_scans SET status = 'running' WHERE scan_id = $1`, scan1); err != nil {
		t.Fatalf("update scan1 back to running: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT finished_at FROM subfinder_scans WHERE scan_id = $1`, scan1).Scan(&fin); err != nil {
		t.Fatalf("select scan1 back to running: %v", err)
	}
	if fin.Valid {
		t.Fatalf("row moving back to running must clear finished_at, got %v", fin.Time)
	}

	// 2. INSERT directly with terminal status is an imported run: when it finished is not known.
	scan2 := uuid.New().String()
	if _, err := pool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'm0008.example', 'success', $2)`, scan2, targetID); err != nil {
		t.Fatalf("insert scan2 success: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT finished_at FROM subfinder_scans WHERE scan_id = $1`, scan2).Scan(&fin); err != nil {
		t.Fatalf("select scan2: %v", err)
	}
	if fin.Valid {
		t.Fatalf("INSERT with status=success must leave finished_at NULL, got %v", fin.Time)
	}

	// 3. Deleting scope_target cascades to scan_run_meta.
	utils.RecordScanStart(ctx, "subfinder", scan2, utils.StartInfo{Via: "browser", ScopeTargetID: targetID})
	var metaCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM scan_run_meta WHERE kind = 'subfinder' AND run_id = $1`, scan2).Scan(&metaCount); err != nil || metaCount != 1 {
		t.Fatalf("expected 1 scan_run_meta row, got count=%d err=%v", metaCount, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID); err != nil {
		t.Fatalf("delete target: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM scan_run_meta WHERE kind = 'subfinder' AND run_id = $1`, scan2).Scan(&metaCount); err != nil || metaCount != 0 {
		t.Fatalf("expected scan_run_meta cascade delete (0 rows), got count=%d err=%v", metaCount, err)
	}
}

func TestCancelScanFlipLifecycleAndWhoStopped(t *testing.T) {
	ctx := openToolScanTestDB(t)
	pool := dbPool

	creatorID := uuid.New().String()
	viewerID := uuid.New().String()
	adminID := uuid.New().String()
	for _, u := range []struct{ id, email, role string }{
		{creatorID, "creator-" + creatorID[:8] + "@test.local", "member"},
		{viewerID, "viewer-" + viewerID[:8] + "@test.local", "member"},
		{adminID, "admin-" + adminID[:8] + "@test.local", "admin"},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, $4)`,
			u.id, u.email, u.email, u.role); err != nil {
			t.Fatalf("insert user %s: %v", u.email, err)
		}
		uid := u.id
		defer func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, uid) }()
	}

	targetID := uuid.New().String()
	if _, err := pool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'Wildcard', 'Passive', '*.cancel5a.example', false, 'restricted', $2)`,
		targetID, creatorID); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	defer func() { _, _ = pool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, targetID) }()

	if _, err := pool.Exec(ctx, `INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by) VALUES ($1, $2, 'viewer', $3)`,
		targetID, viewerID, creatorID); err != nil {
		t.Fatalf("insert viewer member: %v", err)
	}

	creator := &utils.AuthUser{ID: creatorID, Role: "member", AuthMethod: "session"}
	viewer := &utils.AuthUser{ID: viewerID, Role: "member", AuthMethod: "session"}
	admin := &utils.AuthUser{ID: adminID, Role: "admin", AuthMethod: "session"}
	agent := &utils.AuthUser{ID: creatorID, Role: "member", AuthMethod: "token", TokenClientType: "mcp"}
	apiUser := &utils.AuthUser{ID: creatorID, Role: "member", AuthMethod: "token", TokenClientType: "api"}

	// Use in-process kind (ctl) so cancel does not require a running docker daemon.
	scan1 := uuid.New().String()
	if _, err := pool.Exec(ctx, `INSERT INTO ctl_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'cancel5a.example', 'running', $2)`, scan1, targetID); err != nil {
		t.Fatalf("insert ctl scan1: %v", err)
	}
	runCtx, endRun := utils.BeginScanRun("ctl", scan1)

	// RBAC: viewer gets 403.
	if _, code, err := utils.CancelScan(ctx, viewer, "ctl", scan1, "127.0.0.1", utils.CancelOptions{}); code != http.StatusForbidden || err == nil {
		t.Fatalf("viewer CancelScan = (code=%d, err=%v), want 403", code, err)
	}

	// Creator cancels while runner is live -> 200, cancelling, stopped_by=user, finished_at stamped, audit logged.
	res, code, err := utils.CancelScan(ctx, creator, "ctl", scan1, "127.0.0.1", utils.CancelOptions{})
	if err != nil || code != http.StatusOK {
		t.Fatalf("creator CancelScan = (code=%d, err=%v), want 200", code, err)
	}
	if !res.Cancelled || res.AlreadyFinished || res.State != "cancelling" || res.StoppedBy != "user" || !res.RunnerStillAlive {
		t.Fatalf("unexpected live cancel result: %+v", res)
	}
	if !utils.ScanRunCancelled(runCtx) {
		t.Fatal("expected runCtx to be cancelled after CancelScan")
	}

	var status, stoppedBy string
	var fin sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT status, finished_at FROM ctl_scans WHERE scan_id = $1`, scan1).Scan(&status, &fin); err != nil || status != "cancelled" || !fin.Valid {
		t.Fatalf("ctl_scans after cancel: status=%q finished_at=%v err=%v", status, fin, err)
	}
	if err := pool.QueryRow(ctx, `SELECT stopped_by FROM scan_run_meta WHERE kind = 'ctl' AND run_id = $1`, scan1).Scan(&stoppedBy); err != nil || stoppedBy != "user" {
		t.Fatalf("scan_run_meta stopped_by = %q (err=%v), want user", stoppedBy, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM security_audit_log WHERE action = 'scan_cancelled' AND resource_id = $1`, "ctl:"+scan1).Scan(&auditCount); err != nil || auditCount < 1 {
		t.Fatalf("expected scan_cancelled audit row, got count=%d err=%v", auditCount, err)
	}

	// Runner write cannot resurrect cancelled, while writing 'cancelled' stores salvaged data.
	utils.UpdateCTLScanStatus(scan1, "success", "late-data", "", "src", "1s")
	if err := pool.QueryRow(ctx, `SELECT status FROM ctl_scans WHERE scan_id = $1`, scan1).Scan(&status); err != nil || status != "cancelled" {
		t.Fatalf("UpdateCTLScanStatus resurrected status to %q", status)
	}
	utils.UpdateCTLScanStatus(scan1, "cancelled", "salvaged-data", "", "src", "1s")
	var storedResult string
	if err := pool.QueryRow(ctx, `SELECT status, COALESCE(result, '') FROM ctl_scans WHERE scan_id = $1`, scan1).Scan(&status, &storedResult); err != nil || status != "cancelled" || storedResult != "salvaged-data" {
		t.Fatalf("salvage write failed: status=%q result=%q err=%v", status, storedResult, err)
	}

	// End runner -> idempotent second cancel returns state=cancelled, meta unchanged (still user, not agent).
	endRun()
	res2, code2, err2 := utils.CancelScan(ctx, agent, "ctl", scan1, "127.0.0.1", utils.CancelOptions{})
	if err2 != nil || code2 != http.StatusOK || !res2.Cancelled || res2.State != "cancelled" || res2.StoppedBy != "user" {
		t.Fatalf("idempotent cancel after end = (res=%+v, code=%d, err=%v)", res2, code2, err2)
	}

	// MCP token records stopped_by=agent.
	scanAgent := uuid.New().String()
	_, _ = pool.Exec(ctx, `INSERT INTO ctl_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'cancel5a.example', 'running', $2)`, scanAgent, targetID)
	resAgent, codeAgent, errAgent := utils.CancelScan(ctx, agent, "ctl", scanAgent, "127.0.0.1", utils.CancelOptions{})
	if errAgent != nil || codeAgent != http.StatusOK || resAgent.StoppedBy != "agent" {
		t.Fatalf("agent cancel = (%+v, %d, %v), want stopped_by=agent", resAgent, codeAgent, errAgent)
	}

	// API token records stopped_by=user.
	scanAPI := uuid.New().String()
	_, _ = pool.Exec(ctx, `INSERT INTO ctl_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'cancel5a.example', 'running', $2)`, scanAPI, targetID)
	resAPI, codeAPI, errAPI := utils.CancelScan(ctx, apiUser, "ctl", scanAPI, "127.0.0.1", utils.CancelOptions{})
	if errAPI != nil || codeAPI != http.StatusOK || resAPI.StoppedBy != "user" {
		t.Fatalf("api token cancel = (%+v, %d, %v), want stopped_by=user", resAPI, codeAPI, errAPI)
	}

	// Admin on restricted target succeeds and writes admin_override_target_write audit row.
	scanAdmin := uuid.New().String()
	_, _ = pool.Exec(ctx, `INSERT INTO ctl_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'cancel5a.example', 'running', $2)`, scanAdmin, targetID)
	resAdmin, codeAdmin, errAdmin := utils.CancelScan(ctx, admin, "ctl", scanAdmin, "127.0.0.1", utils.CancelOptions{})
	if errAdmin != nil || codeAdmin != http.StatusOK || !resAdmin.Cancelled {
		t.Fatalf("admin cancel = (%+v, %d, %v), want 200 cancelled", resAdmin, codeAdmin, errAdmin)
	}
	var overrideCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM security_audit_log WHERE action = 'admin_override_target_write' AND actor_user_id = $1 AND resource_id = $2`, adminID, targetID).Scan(&overrideCount); err != nil || overrideCount < 1 {
		t.Fatalf("expected admin_override_target_write audit row, got count=%d err=%v", overrideCount, err)
	}

	// Finished run -> cancelled=false, already_finished=true, no meta stop.
	scanDone := uuid.New().String()
	_, _ = pool.Exec(ctx, `INSERT INTO ctl_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'cancel5a.example', 'success', $2)`, scanDone, targetID)
	resDone, codeDone, errDone := utils.CancelScan(ctx, creator, "ctl", scanDone, "127.0.0.1", utils.CancelOptions{})
	if errDone != nil || codeDone != http.StatusOK || resDone.Cancelled || !resDone.AlreadyFinished {
		t.Fatalf("finished cancel = (%+v, %d, %v), want already_finished=true", resDone, codeDone, errDone)
	}
	var doneMeta int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM scan_run_meta WHERE kind = 'ctl' AND run_id = $1 AND stopped_by IS NOT NULL`, scanDone).Scan(&doneMeta)
	if doneMeta != 0 {
		t.Fatalf("finished run should not record stopped_by, got %d", doneMeta)
	}

	// Run limit stop recorded first -> later user cancel cannot overwrite (first writer wins).
	scanLimit := uuid.New().String()
	_, _ = pool.Exec(ctx, `INSERT INTO ctl_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'cancel5a.example', 'running', $2)`, scanLimit, targetID)
	limCtx, limCancel := utils.RunWithTimeLimit(context.Background(), 30*time.Millisecond)
	defer limCancel()
	<-limCtx.Done()
	sc, ok := utils.ScanStopCauseOf(limCtx)
	if !ok || sc.By != "limit" || sc.Reason != "run_time_limit" {
		t.Fatalf("expected limit stop cause, got (%+v, %v)", sc, ok)
	}
	utils.RecordScanStop(ctx, "ctl", scanLimit, sc)
	utils.UpdateCTLScanStatus(scanLimit, "cancelled", "", "", "src", "30ms")
	resLim, codeLim, errLim := utils.CancelScan(ctx, creator, "ctl", scanLimit, "127.0.0.1", utils.CancelOptions{})
	if errLim != nil || codeLim != http.StatusOK || resLim.StoppedBy != "limit" {
		t.Fatalf("first writer wins violated: res=%+v code=%d err=%v", resLim, codeLim, errLim)
	}
	var reason string
	if err := pool.QueryRow(ctx, `SELECT stopped_by, COALESCE(stop_reason, '') FROM scan_run_meta WHERE kind = 'ctl' AND run_id = $1`, scanLimit).Scan(&stoppedBy, &reason); err != nil || stoppedBy != "limit" || reason != "run_time_limit" {
		t.Fatalf("scan_run_meta for limit stop = (%q, %q, err=%v), want (limit, run_time_limit)", stoppedBy, reason, err)
	}
}
