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

func TestScopeTargetsCreatedAtAndMetricsFindings(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	adminID := uuid.New().String()
	companyID := uuid.New().String()
	urlTargetID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{companyID, urlTargetID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1::uuid`, adminID)
	})

	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Metrics Admin', 'admin')`,
		adminID, "metrics-admin-"+adminID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'Company', 'Passive', 'Metrics Findings Co', false, 'workspace', $2)`,
		companyID, adminID); err != nil {
		t.Fatalf("insert company target: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'URL', 'Passive', 'https://metrics-url.example', false, 'workspace', $2)`,
		urlTargetID, adminID); err != nil {
		t.Fatalf("insert url target: %v", err)
	}

	// Company Nuclei scan with 2 findings.
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO nuclei_scans (scan_id, scope_target_id, targets, templates, status, result)
		VALUES ($1, $2, ARRAY['https://co.example'], ARRAY['cves'], 'success', '[{"info":{"severity":"high"}},{"info":{"severity":"info"}}]')`,
		uuid.New().String(), companyID); err != nil {
		t.Fatalf("insert company nuclei_scans: %v", err)
	}

	// URL vector_scans: older completed dalfox (9 findings) superseded by newer completed dalfox (3 findings),
	// plus latest completed sqlmap (2 findings), plus a running ffuf/xssstrike (99 findings, ignored because not completed).
	t0 := time.Now().UTC().Add(-20 * time.Minute)
	t1 := time.Now().UTC().Add(-10 * time.Minute)
	t2 := time.Now().UTC().Add(-5 * time.Minute)
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO vector_scans (id, scope_target_id, category, tool, status, finding_count, created_at, completed_at)
		VALUES
			($1, $5, 'xss', 'dalfox', 'completed', 9, $6, $6),
			($2, $5, 'xss', 'dalfox', 'completed', 3, $7, $7),
			($3, $5, 'sqli', 'sqlmap', 'completed', 2, $7, $7),
			($4, $5, 'xss', 'kxss', 'running', 99, $8, NULL)`,
		uuid.New().String(), uuid.New().String(), uuid.New().String(), uuid.New().String(),
		urlTargetID, t0, t1, t2); err != nil {
		t.Fatalf("insert vector_scans: %v", err)
	}

	admin := &utils.AuthUser{ID: adminID, Email: "metrics-admin@test.local", Role: "admin", AuthMethod: "session"}

	// 1. ReadScopeTarget returns non-zero created_at.
	reqRead := httptest.NewRequest(http.MethodGet, "/scopetarget/read", nil)
	reqRead = reqRead.WithContext(utils.WithAuthUser(reqRead.Context(), admin))
	recRead := httptest.NewRecorder()
	r.ServeHTTP(recRead, reqRead)
	if recRead.Code != http.StatusOK {
		t.Fatalf("GET /scopetarget/read returned %d: %s", recRead.Code, recRead.Body.String())
	}
	var targets []utils.ResponsePayload
	if err := json.Unmarshal(recRead.Body.Bytes(), &targets); err != nil {
		t.Fatalf("decode /scopetarget/read: %v", err)
	}
	seenCompany := false
	for _, tgt := range targets {
		if tgt.ID == companyID {
			seenCompany = true
			if tgt.CreatedAt.IsZero() {
				t.Errorf("company target created_at is zero")
			}
		}
	}
	if !seenCompany {
		t.Fatalf("company target %s not returned by /scopetarget/read", companyID)
	}

	// 2. GetScopeTargetMetrics has sentence-case labels and findings for Company and URL.
	reqM := httptest.NewRequest(http.MethodGet, "/scope-target-metrics", nil)
	reqM = reqM.WithContext(utils.WithAuthUser(reqM.Context(), admin))
	recM := httptest.NewRecorder()
	r.ServeHTTP(recM, reqM)
	if recM.Code != http.StatusOK {
		t.Fatalf("GET /scope-target-metrics returned %d: %s", recM.Code, recM.Body.String())
	}
	var mResp struct {
		Metrics     map[string]map[string]int `json:"metrics"`
		Definitions map[string][]struct {
			Key   string `json:"key"`
			Label string `json:"label"`
		} `json:"definitions"`
	}
	if err := json.Unmarshal(recM.Body.Bytes(), &mResp); err != nil {
		t.Fatalf("decode /scope-target-metrics: %v", err)
	}

	if got := mResp.Metrics[companyID]["findings"]; got != 2 {
		t.Errorf("Company findings = %d, want 2", got)
	}
	if got := mResp.Metrics[urlTargetID]["findings"]; got != 5 {
		t.Errorf("URL findings = %d, want 5 (latest dalfox 3 + latest sqlmap 2)", got)
	}

	wantLabels := map[string][]string{
		"Company":  {"Root domains", "Network ranges", "Cloud assets", "Live web servers", "Findings"},
		"Wildcard": {"Subdomains", "Live web servers", "Findings", "Impactful findings"},
		"URL":      {"Domains", "Endpoints", "Parameters", "Pointers", "Attack vectors", "Findings"},
	}
	for typ, want := range wantLabels {
		defs := mResp.Definitions[typ]
		if len(defs) != len(want) {
			t.Errorf("%s definitions len = %d, want %d (%+v)", typ, len(defs), len(want), defs)
			continue
		}
		for i, w := range want {
			if defs[i].Label != w {
				t.Errorf("%s definition[%d].Label = %q, want %q", typ, i, defs[i].Label, w)
			}
		}
	}
}

func TestVectorScanStatusAndRuns(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	adminID := uuid.New().String()
	targetA := uuid.New().String()
	targetB := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{targetA, targetB})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1::uuid`, adminID)
	})

	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Vec Admin', 'admin')`,
		adminID, "vec-admin-"+adminID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'URL', 'Passive', 'https://vec-a.example', false, 'workspace', $2)`,
		targetA, adminID); err != nil {
		t.Fatalf("insert targetA: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'URL', 'Passive', 'https://vec-b.example', false, 'workspace', $2)`,
		targetB, adminID); err != nil {
		t.Fatalf("insert targetB: %v", err)
	}

	olderScanID := uuid.New().String()
	newerScanID := uuid.New().String()
	otherToolScanID := uuid.New().String()
	otherTargetScanID := uuid.New().String()

	tOld := time.Now().UTC().Add(-15 * time.Minute)
	tNew := time.Now().UTC().Add(-3 * time.Minute)
	tNewDone := time.Now().UTC().Add(-2 * time.Minute)

	if _, err := dbPool.Exec(ctx, `
		INSERT INTO vector_scans (id, scope_target_id, category, tool, status, total_vectors, eligible_vectors, completed_vectors, finding_count, created_at, completed_at)
		VALUES
			($1, $5, 'xss', 'dalfox', 'completed', 10, 10, 10, 1, $7, $7),
			($2, $5, 'xss', 'dalfox', 'completed', 20, 15, 15, 3, $8, $9),
			($3, $5, 'xss', 'kxss', 'completed', 5, 5, 5, 1, $8, $9),
			($4, $6, 'xss', 'dalfox', 'completed', 8, 8, 8, 2, $8, $9)`,
		olderScanID, newerScanID, otherToolScanID, otherTargetScanID,
		targetA, targetB, tOld, tNew, tNewDone); err != nil {
		t.Fatalf("insert vector_scans: %v", err)
	}

	// Insert findings for newerScanID: 2 high, 1 medium.
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO vector_findings (id, scan_id, tool, kind, severity, confidence, insertion_point, param, payload, method, url, evidence, detection_method, inject_type, raw_request, raw_response, triage)
		VALUES
			($1, $4, 'dalfox', 'V', 'high', 'high', 'query', 'q', '<svg>', 'GET', 'https://vec-a.example/?q=1', 'reflected', 'reflected', 'html', '', '', 'new'),
			($2, $4, 'dalfox', 'V', 'high', 'high', 'query', 'p', '<svg>', 'GET', 'https://vec-a.example/?p=1', 'reflected', 'reflected', 'html', '', '', 'new'),
			($3, $4, 'dalfox', 'A', 'medium', 'medium', 'query', 'r', '<b>', 'GET', 'https://vec-a.example/?r=1', 'reflected', 'reflected', 'html', '', '', 'new')`,
		uuid.New().String(), uuid.New().String(), uuid.New().String(), newerScanID); err != nil {
		t.Fatalf("insert vector_findings: %v", err)
	}

	admin := &utils.AuthUser{ID: adminID, Email: "vec-admin@test.local", Role: "admin", AuthMethod: "session"}

	// 1. GET /xss/{targetA}/dalfox/status returns scan.completed_at and severity_counts.
	reqS := httptest.NewRequest(http.MethodGet, "/xss/"+targetA+"/dalfox/status", nil)
	reqS = reqS.WithContext(utils.WithAuthUser(reqS.Context(), admin))
	recS := httptest.NewRecorder()
	r.ServeHTTP(recS, reqS)
	if recS.Code != http.StatusOK {
		t.Fatalf("GET /status returned %d: %s", recS.Code, recS.Body.String())
	}
	var statusResp struct {
		Scan struct {
			ID             string         `json:"scan_id"`
			CompletedAt    *string        `json:"completed_at"`
			SeverityCounts map[string]int `json:"severity_counts"`
		} `json:"scan"`
		SeverityCounts map[string]int `json:"severity_counts"`
	}
	if err := json.Unmarshal(recS.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("decode /status: %v", err)
	}
	if statusResp.Scan.ID != newerScanID {
		t.Fatalf("scan_id = %q, want %q", statusResp.Scan.ID, newerScanID)
	}
	if statusResp.Scan.CompletedAt == nil || *statusResp.Scan.CompletedAt == "" {
		t.Errorf("scan.completed_at missing or empty")
	}
	if statusResp.SeverityCounts["high"] != 2 || statusResp.SeverityCounts["medium"] != 1 {
		t.Errorf("severity_counts = %+v, want high=2 medium=1", statusResp.SeverityCounts)
	}

	// 2. GET /xss/{targetA}/dalfox/runs returns targetA's dalfox runs newest first, and nothing from targetB or kxss.
	reqR := httptest.NewRequest(http.MethodGet, "/xss/"+targetA+"/dalfox/runs", nil)
	reqR = reqR.WithContext(utils.WithAuthUser(reqR.Context(), admin))
	recR := httptest.NewRecorder()
	r.ServeHTTP(recR, reqR)
	if recR.Code != http.StatusOK {
		t.Fatalf("GET /runs returned %d: %s", recR.Code, recR.Body.String())
	}
	var runsResp struct {
		Runs []struct {
			ID           string  `json:"id"`
			FindingCount int     `json:"finding_count"`
			CompletedAt  *string `json:"completed_at"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(recR.Body.Bytes(), &runsResp); err != nil {
		t.Fatalf("decode /runs: %v", err)
	}
	if len(runsResp.Runs) != 2 {
		t.Fatalf("len(runs) = %d, want 2 (%+v)", len(runsResp.Runs), runsResp.Runs)
	}
	if runsResp.Runs[0].ID != newerScanID || runsResp.Runs[1].ID != olderScanID {
		t.Errorf("runs order = [%s, %s], want [%s, %s]", runsResp.Runs[0].ID, runsResp.Runs[1].ID, newerScanID, olderScanID)
	}
	if runsResp.Runs[0].FindingCount != 3 || runsResp.Runs[0].CompletedAt == nil {
		t.Errorf("newest run = %+v, want finding_count=3 and completed_at set", runsResp.Runs[0])
	}

	// 3. Wrong category is rejected with 404.
	reqBad := httptest.NewRequest(http.MethodGet, "/sqli/"+targetA+"/dalfox/runs", nil)
	reqBad = reqBad.WithContext(utils.WithAuthUser(reqBad.Context(), admin))
	recBad := httptest.NewRecorder()
	r.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusNotFound {
		t.Errorf("wrong category /sqli/.../dalfox/runs returned %d, want 404", recBad.Code)
	}
}
