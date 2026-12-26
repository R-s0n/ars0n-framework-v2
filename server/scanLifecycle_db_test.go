package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

func insertLifecycleTarget(t *testing.T, ctx context.Context, targetType, visibility, createdBy string) string {
	t.Helper()
	id := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, $2, 'Passive', $3, false, $4, NULLIF($5, '')::uuid)`,
		id, targetType, "*."+id+".invalid", visibility, createdBy); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, id) })
	return id
}

// An IP/Port scan stores a status the Activity drawer, Cancel and the startup sweep know, and puts
// its phase in progress_label.
func TestIPPortScanStaysCancellableInBothPhases(t *testing.T) {
	ctx := openToolScanTestDB(t)
	targetID := insertLifecycleTarget(t, ctx, "Company", "workspace", "")
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO consolidated_network_ranges (scope_target_id, cidr_block, asn, organization, description, country, source, scan_type)
		VALUES ($1, '127.0.0.1/32', '', '', '', '', 'test', 'test')`, targetID); err != nil {
		t.Fatalf("insert range: %v", err)
	}

	// A web server that accepts and never answers keeps the port phase open.
	var ln net.Listener
	for _, port := range []int{8888, 9080, 8008, 3000, 5000} {
		var err error
		if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			break
		}
	}
	if ln == nil {
		t.Fatal("no free web port on 127.0.0.1")
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	scanID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'pending')`,
		scanID, targetID); err != nil {
		t.Fatalf("insert scan: %v", err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		utils.ExecuteIPPortScan(scanID, targetID)
	}()

	read := func() (status, label string) {
		if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(progress_label, '') FROM ip_port_scans WHERE scan_id = $1`,
			scanID).Scan(&status, &label); err != nil {
			t.Fatalf("read scan: %v", err)
		}
		return status, label
	}
	for i := 0; ; i++ {
		status, label := read()
		if status != "pending" && status != "running" {
			t.Fatalf("status = %q (%q) during the scan, want running", status, label)
		}
		if label == "Scanning ports" {
			break
		}
		if i == 2000 {
			t.Fatalf("the port phase was not reported, last label %q", label)
		}
		time.Sleep(5 * time.Millisecond)
	}

	res, code, err := utils.CancelScan(ctx, nil, "ip_port_scan", scanID, "", utils.CancelOptions{Stop: &utils.StopCause{By: "user"}})
	if err != nil || code != http.StatusOK || !res.Cancelled {
		t.Fatalf("cancel = (%+v, %d, %v)", res, code, err)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the scan did not stop after the cancel")
	}
	if status, _ := read(); status != "cancelled" {
		t.Fatalf("status = %q after the cancel, want cancelled", status)
	}
}

func TestStartupSweepClosesOldIPPortScanStatuses(t *testing.T) {
	ctx := openToolScanTestDB(t)
	targetID := insertLifecycleTarget(t, ctx, "Company", "workspace", "")
	ids := map[string]string{}
	for _, status := range []string{"discovering_ips", "port_scanning", "success"} {
		ids[status] = uuid.New().String()
		if _, err := dbPool.Exec(ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, $3)`,
			ids[status], targetID, status); err != nil {
			t.Fatalf("insert %s: %v", status, err)
		}
	}
	resolveInterruptedScansOnStartup(ctx)
	for old, want := range map[string]string{"discovering_ips": "error", "port_scanning": "error", "success": "success"} {
		var got string
		if err := dbPool.QueryRow(ctx, `SELECT status FROM ip_port_scans WHERE scan_id = $1`, ids[old]).Scan(&got); err != nil || got != want {
			t.Fatalf("%s became %q (%v), want %s", old, got, err, want)
		}
	}
}

// A target without its own config starts from the newest one of another Wildcard target. That copy
// must not carry the other target's session or proxy, nor come from a target the caller cannot open.
func TestScanConfigFallbackCarriesNoSecretsAndNoRestrictedTarget(t *testing.T) {
	ctx := openToolScanTestDB(t)
	owner, member := uuid.New().String(), uuid.New().String()
	for _, id := range []string{owner, member} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $2, 'member')`,
			id, id+"@test.invalid"); err != nil {
			t.Fatalf("insert user: %v", err)
		}
		defer func() { _, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id) }()
	}
	fresh := insertLifecycleTarget(t, ctx, "Wildcard", "workspace", owner)
	shared := insertLifecycleTarget(t, ctx, "Wildcard", "workspace", owner)
	restricted := insertLifecycleTarget(t, ctx, "Wildcard", "restricted", owner)

	// The restricted config is the newest one in the database, the shared one the newest but one.
	for i, c := range []struct{ target, mark string }{{shared, "shared"}, {restricted, "restricted"}} {
		at := time.Now().Add(time.Duration(i+1) * 24 * time.Hour)
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO httpx_configs (scope_target_id, config, created_at) VALUES ($1, $2, $3)`, c.target,
			fmt.Sprintf(`{"mark":%q,"threads":7,"customHeaders":"Cookie: SECRET","httpProxy":"http://SECRET:8080",
				"body":"key=SECRET","requestMethods":"SECRET","path":"/SECRET","resolvers":"SECRET.invalid"}`, c.mark), at); err != nil {
			t.Fatalf("insert httpx config: %v", err)
		}
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO nuclei_configs (scope_target_id, targets, templates, severities, uploaded_templates, advanced_config, created_at)
			VALUES ($1, '{}', '{}', '{}', '[{"name":"a.yaml","content":"Cookie: SECRET"}]', $2, $3)`, c.target,
			fmt.Sprintf(`{"mark":%q,"rate_limit":7,"custom_headers":["Cookie: SECRET"],"proxy":"http://SECRET:8080","interactsh_server":"SECRET.invalid","interactsh_token":"SECRET"}`, c.mark), at); err != nil {
			t.Fatalf("insert nuclei config: %v", err)
		}
	}

	router := buildRouter()
	get := func(user *utils.AuthUser, path string) string {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req.WithContext(utils.WithAuthUser(req.Context(), user)))
		if rec.Code != http.StatusOK || !json.Valid(rec.Body.Bytes()) {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	for _, tc := range []struct {
		who, id, role, mark string
	}{
		{"member", member, "member", "shared"},
		{"owner", owner, "member", "restricted"},
		{"admin", owner, "admin", "restricted"},
	} {
		user := &utils.AuthUser{ID: tc.id, Role: tc.role, AuthMethod: "session"}
		for _, path := range []string{"/httpx-config/" + fresh, "/nuclei-config/" + fresh} {
			body := get(user, path)
			if strings.Contains(body, "SECRET") {
				t.Fatalf("%s gets another target's headers, proxy or interactsh settings from %s: %s", tc.who, path, body)
			}
			if !strings.Contains(body, `"mark":"`+tc.mark+`"`) || !strings.Contains(body, ":7") {
				t.Fatalf("%s got %s from %s, want the other settings of the %s target", tc.who, body, path, tc.mark)
			}
		}
		// The target's own config keeps everything.
		if body := get(user, "/httpx-config/"+shared); strings.Count(body, "SECRET") != 6 {
			t.Fatalf("%s lost some of the target's own settings: %s", tc.who, body)
		}
		if body := get(user, "/nuclei-config/"+shared); !strings.Contains(body, `"content":"Cookie: SECRET"`) {
			t.Fatalf("%s lost the target's own templates: %s", tc.who, body)
		}
	}

	// Saving to all Wildcard targets leaves out those the caller cannot write to.
	for _, path := range []string{"/httpx-config/" + shared, "/nuclei-config/" + shared} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"mark":"member","apply_to_all_wildcards":true,
			"targets":[],"templates":[],"severities":[],"template_ids":[],"exclude_ids":[],"exclude_tags":[],"advanced_config":{"mark":"member"}}`))
		req.Header.Set("X-CSRF-Token", "csrf")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req.WithContext(utils.WithAuthUser(req.Context(),
			&utils.AuthUser{ID: member, Role: "member", AuthMethod: "session", CSRFToken: "csrf"})))
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s = %d %s", path, rec.Code, rec.Body.String())
		}
	}
	var httpxMark, nucleiMark string
	var copied int
	if err := dbPool.QueryRow(ctx, `
		SELECT (SELECT config->>'mark' FROM httpx_configs WHERE scope_target_id = $1),
		       (SELECT advanced_config->>'mark' FROM nuclei_configs WHERE scope_target_id = $1),
		       (SELECT count(*) FROM httpx_configs WHERE scope_target_id = $2)
		         + (SELECT count(*) FROM nuclei_configs WHERE scope_target_id = $2)`,
		restricted, fresh).Scan(&httpxMark, &nucleiMark, &copied); err != nil {
		t.Fatal(err)
	}
	if httpxMark != "restricted" || nucleiMark != "restricted" || copied != 2 {
		t.Fatalf("restricted target now has (%s, %s), the open target %d new configs; want it unchanged and 2", httpxMark, nucleiMark, copied)
	}
}

func TestCewlWordlistStatusChecksTheRightTable(t *testing.T) {
	ctx := openToolScanTestDB(t)
	owner, member := uuid.New().String(), uuid.New().String()
	for _, id := range []string{owner, member} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $2, 'member')`,
			id, id+"@test.invalid"); err != nil {
			t.Fatalf("insert user: %v", err)
		}
		defer func() { _, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id) }()
	}
	targetID := insertLifecycleTarget(t, ctx, "Wildcard", "restricted", owner)
	scanID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO shuffledns_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'cewl.invalid', 'running', $2)`,
		scanID, targetID); err != nil {
		t.Fatalf("insert scan: %v", err)
	}
	router := buildRouter()
	for id, want := range map[string]int{owner: http.StatusOK, member: http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodGet, "/cewl-wordlist/"+scanID, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req.WithContext(utils.WithAuthUser(req.Context(), &utils.AuthUser{ID: id, Role: "member", AuthMethod: "session"})))
		if rec.Code != want {
			t.Fatalf("GET = %d %s, want %d", rec.Code, rec.Body.String(), want)
		}
	}
}
