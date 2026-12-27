package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/migrations"
	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5/pgxpool"
)

// openToolScanTestDB connects ONLY to TRIAGE_TEST_DATABASE_URL (never DATABASE_URL), applies
// embedded migrations, wires both main.dbPool and utils.dbPool, and restores them on cleanup.
func openToolScanTestDB(t *testing.T) context.Context {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TRIAGE_TEST_DATABASE_URL"))
	if dsn == "" {
		msg := "no TRIAGE_TEST_DATABASE_URL in the environment (never point this test at DATABASE_URL); " +
			"set TRIAGE_TEST_DATABASE_URL to a throwaway Postgres 18 database to run tool scan access DB tests"
		if os.Getenv("TRIAGE_ALLOW_UNMEASURED") != "" {
			t.Skipf("NOT MEASURED (database): %s", msg)
		}
		t.Fatalf("NOT MEASURED (database): %s", msg)
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect TRIAGE_TEST_DATABASE_URL: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping TRIAGE_TEST_DATABASE_URL: %v", err)
	}
	if _, err := migrations.Apply(ctx, pool); err != nil {
		pool.Close()
		t.Fatalf("apply migrations: %v", err)
	}

	prevMain := dbPool
	dbPool = pool
	utils.InitDB(pool)
	t.Cleanup(func() {
		waitForScanRows(t)
		dbPool = prevMain
		utils.InitDB(prevMain)
		pool.Close()
	})
	return ctx
}

// waitForScanRows waits until nothing of the scans in this test uses the database any more.
func waitForScanRows(t *testing.T) {
	t.Helper()
	if !utils.WaitForRowChecks(20 * time.Second) {
		t.Error("the check of a scan row did not end")
	}
}

type toolScanFixture struct {
	creator      *utils.AuthUser
	viewer       *utils.AuthUser
	outsider     *utils.AuthUser
	outsiderMCP  *utils.AuthUser
	admin        *utils.AuthUser
	restrictedID string
	workspaceID  string
	amassIntelID string
	katanaURLID  string
	subfinderID  string
	workspaceSub string
	orphanIPPort string
	canary       string
}

func seedToolScanFixture(t *testing.T, ctx context.Context) toolScanFixture {
	t.Helper()
	f := toolScanFixture{
		restrictedID: uuid.New().String(),
		workspaceID:  uuid.New().String(),
		amassIntelID: uuid.New().String(),
		katanaURLID:  uuid.New().String(),
		subfinderID:  uuid.New().String(),
		workspaceSub: uuid.New().String(),
		orphanIPPort: uuid.New().String(),
		canary:       "CANARY-SECRET-STDOUT-" + uuid.New().String(),
	}

	creatorID := uuid.New().String()
	viewerID := uuid.New().String()
	outsiderID := uuid.New().String()
	adminID := uuid.New().String()

	insertUser := func(id, role, prefix string) {
		_, err := dbPool.Exec(ctx,
			`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, $4)`,
			id, prefix+"-"+id+"@test.invalid", prefix, role)
		if err != nil {
			t.Fatalf("insert user %s: %v", prefix, err)
		}
	}
	insertUser(creatorID, "member", "creator")
	insertUser(viewerID, "member", "viewer")
	insertUser(outsiderID, "member", "outsider")
	insertUser(adminID, "admin", "admin")

	f.creator = &utils.AuthUser{ID: creatorID, Email: "creator@test.invalid", Role: "member", AuthMethod: "session", CSRFToken: "csrf-creator"}
	f.viewer = &utils.AuthUser{ID: viewerID, Email: "viewer@test.invalid", Role: "member", AuthMethod: "session", CSRFToken: "csrf-viewer"}
	f.outsider = &utils.AuthUser{ID: outsiderID, Email: "outsider@test.invalid", Role: "member", AuthMethod: "session", CSRFToken: "csrf-outsider"}
	f.outsiderMCP = &utils.AuthUser{ID: outsiderID, Email: "outsider@test.invalid", Role: "member", AuthMethod: "token", TokenClientType: "mcp", TokenScopes: []string{"mcp:read"}}
	f.admin = &utils.AuthUser{ID: adminID, Email: "admin@test.invalid", Role: "admin", AuthMethod: "session", CSRFToken: "csrf-admin"}

	_, err := dbPool.Exec(ctx,
		`INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by, visibility) VALUES ($1, 'Company', 'Passive', $2, FALSE, $3, 'restricted')`,
		f.restrictedID, "restricted-"+f.restrictedID, creatorID)
	if err != nil {
		t.Fatalf("insert restricted scope target: %v", err)
	}
	_, err = dbPool.Exec(ctx,
		`INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by) VALUES ($1, $2, 'viewer', $3)`,
		f.restrictedID, viewerID, creatorID)
	if err != nil {
		t.Fatalf("insert viewer membership: %v", err)
	}
	_, err = dbPool.Exec(ctx,
		`INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by, visibility) VALUES ($1, 'Wildcard', 'Passive', $2, FALSE, $3, 'workspace')`,
		f.workspaceID, "*.workspace-"+f.workspaceID+".invalid", creatorID)
	if err != nil {
		t.Fatalf("insert workspace scope target: %v", err)
	}

	_, err = dbPool.Exec(ctx,
		`INSERT INTO amass_intel_scans (scan_id, company_name, status, stdout, scope_target_id) VALUES ($1, 'Restricted Corp', 'success', $2, $3)`,
		f.amassIntelID, f.canary, f.restrictedID)
	if err != nil {
		t.Fatalf("insert amass_intel_scans: %v", err)
	}
	_, err = dbPool.Exec(ctx,
		`INSERT INTO katana_url_scans (scan_id, url, status, stdout, scope_target_id) VALUES ($1, 'https://restricted.invalid', 'success', $2, $3)`,
		f.katanaURLID, f.canary, f.restrictedID)
	if err != nil {
		t.Fatalf("insert katana_url_scans: %v", err)
	}
	_, err = dbPool.Exec(ctx,
		`INSERT INTO subfinder_scans (scan_id, domain, status, stdout, scope_target_id) VALUES ($1, 'restricted.invalid', 'running', $2, $3)`,
		f.subfinderID, f.canary, f.restrictedID)
	if err != nil {
		t.Fatalf("insert restricted subfinder_scans: %v", err)
	}
	_, err = dbPool.Exec(ctx,
		`INSERT INTO subfinder_scans (scan_id, domain, status, stdout, scope_target_id) VALUES ($1, 'workspace.invalid', 'success', $2, $3)`,
		f.workspaceSub, f.canary, f.workspaceID)
	if err != nil {
		t.Fatalf("insert workspace subfinder_scans: %v", err)
	}
	_, err = dbPool.Exec(ctx,
		`INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, NULL, 'success')`,
		f.orphanIPPort)
	if err != nil {
		t.Fatalf("insert orphan ip_port_scans: %v", err)
	}

	t.Cleanup(func() {
		bg := context.Background()
		_, _ = dbPool.Exec(bg, `DELETE FROM ip_port_scans WHERE scan_id = $1`, f.orphanIPPort)
		_, _ = dbPool.Exec(bg, `DELETE FROM scope_targets WHERE id IN ($1, $2)`, f.restrictedID, f.workspaceID)
		_, _ = dbPool.Exec(bg, `DELETE FROM users WHERE id IN ($1, $2, $3, $4)`, creatorID, viewerID, outsiderID, adminID)
	})
	return f
}

func TestToolOutputRunRequiresTargetAccess(t *testing.T) {
	ctx := openToolScanTestDB(t)
	f := seedToolScanFixture(t, ctx)
	r := buildRouter()

	doReq := func(user *utils.AuthUser, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req = req.WithContext(utils.WithAuthUser(req.Context(), user))
		if method != http.MethodGet && user.CSRFToken != "" {
			req.Header.Set("X-CSRF-Token", user.CSRFToken)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// Non-member gets 403 target_access_denied with no canary on restricted runs, including aliases and "any".
	for _, tc := range []struct {
		label string
		user  *utils.AuthUser
		path  string
	}{
		{"outsider amass_intel", f.outsider, "/tool-output/run/amass_intel/" + f.amassIntelID},
		{"outsider amass-intel alias", f.outsider, "/tool-output/run/amass-intel/" + f.amassIntelID},
		{"outsider katana_url", f.outsider, "/tool-output/run/katana_url/" + f.katanaURLID},
		{"outsider any on amass_intel", f.outsider, "/tool-output/run/any/" + f.amassIntelID},
		{"outsider mcp:read any on amass_intel", f.outsiderMCP, "/tool-output/run/any/" + f.amassIntelID},
	} {
		rec := doReq(tc.user, http.MethodGet, tc.path)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: HTTP %d, want 403 (body=%s)", tc.label, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
		if strings.Contains(rec.Body.String(), f.canary) {
			t.Errorf("%s: 403 body leaked stdout canary", tc.label)
		}
		var payload map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &payload) == nil && payload["error"] != "target_access_denied" {
			t.Errorf("%s: error = %v, want target_access_denied", tc.label, payload["error"])
		}
	}

	// Authorized readers: viewer (on amass_intel and any), creator (on katana-url alias), non-member admin (on amass_intel).
	for _, tc := range []struct {
		label string
		user  *utils.AuthUser
		path  string
	}{
		{"viewer amass_intel", f.viewer, "/tool-output/run/amass_intel/" + f.amassIntelID},
		{"viewer any", f.viewer, "/tool-output/run/any/" + f.amassIntelID},
		{"creator katana-url", f.creator, "/tool-output/run/katana-url/" + f.katanaURLID},
		{"admin amass_intel", f.admin, "/tool-output/run/amass_intel/" + f.amassIntelID},
		{"outsider workspace target", f.outsider, "/tool-output/run/subfinder/" + f.workspaceSub},
	} {
		rec := doReq(tc.user, http.MethodGet, tc.path)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: HTTP %d, want 200 (body=%s)", tc.label, rec.Code, strings.TrimSpace(rec.Body.String()))
			continue
		}
		if !strings.Contains(rec.Body.String(), f.canary) {
			t.Errorf("%s: 200 body missing stdout canary", tc.label)
		}
	}

	// Unknown tool answers 400 unknown_tool.
	rec := doReq(f.creator, http.MethodGet, "/tool-output/run/nope/"+f.amassIntelID)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"unknown_tool"`) {
		t.Errorf("unknown tool got HTTP %d (%s), want 400 unknown_tool", rec.Code, strings.TrimSpace(rec.Body.String()))
	}

	// Random UUID answers 404 unknown_run for both a specific key and "any".
	randomID := uuid.New().String()
	for _, p := range []string{"/tool-output/run/amass_intel/" + randomID, "/tool-output/run/any/" + randomID} {
		rec = doReq(f.creator, http.MethodGet, p)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"unknown_run"`) {
			t.Errorf("GET %s got HTTP %d (%s), want 404 unknown_run", p, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}

	// Run with NULL scope_target_id: non-admin member gets 403.
	rec = doReq(f.outsider, http.MethodGet, "/tool-output/run/ip_port_scan/"+f.orphanIPPort)
	if rec.Code != http.StatusForbidden {
		t.Errorf("orphan ip_port_scan for member got HTTP %d (%s), want 403", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	// The run's own routes follow the same rule as /tool-output.
	for user, want := range map[*utils.AuthUser]int{f.outsider: http.StatusForbidden, f.admin: http.StatusOK} {
		rec = doReq(user, http.MethodGet, "/ip-port-scan/status/"+f.orphanIPPort)
		if rec.Code != want {
			t.Errorf("orphan ip_port_scan status for %s got HTTP %d (%s), want %d", user.Role, rec.Code, strings.TrimSpace(rec.Body.String()), want)
		}
	}

	// Writes unchanged: non-member gets 403 on POST /scans/subfinder/<restricted run>/cancel with CSRF.
	rec = doReq(f.outsider, http.MethodPost, "/scans/subfinder/"+f.subfinderID+"/cancel")
	if rec.Code != http.StatusForbidden {
		t.Errorf("outsider cancel on restricted run got HTTP %d (%s), want 403", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
}

func TestToolOutputHandlerRechecksAccess(t *testing.T) {
	ctx := openToolScanTestDB(t)
	f := seedToolScanFixture(t, ctx)

	callDirect := func(user *utils.AuthUser, tool, scanID string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/tool-output/run/"+tool+"/"+scanID, nil)
		req = mux.SetURLVars(req, map[string]string{"tool": tool, "scan_id": scanID})
		if user != nil {
			req = req.WithContext(utils.WithAuthUser(req.Context(), user))
		}
		rec := httptest.NewRecorder()
		utils.GetDiscoveryToolOutput(rec, req)
		return rec
	}

	for _, tool := range []string{"amass_intel", "any"} {
		rec := callDirect(f.outsider, tool, f.amassIntelID)
		if rec.Code != http.StatusForbidden {
			t.Errorf("direct outsider %s: HTTP %d, want 403 (body=%s)", tool, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
		if strings.Contains(rec.Body.String(), f.canary) {
			t.Errorf("direct outsider %s: 403 body leaked stdout canary", tool)
		}
	}

	rec := callDirect(f.viewer, "amass_intel", f.amassIntelID)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), f.canary) {
		t.Errorf("direct viewer amass_intel: HTTP %d, want 200 with canary (body=%s)", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
}
