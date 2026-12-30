package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"
	"github.com/google/uuid"
)

func execJSONReq(t *testing.T, router http.Handler, method, path string, body interface{}, user *utils.AuthUser) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if user != nil {
		if user.CSRFToken != "" {
			req.Header.Set("X-CSRF-Token", user.CSRFToken)
		}
		req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestCategoryProgressNestedWildcardAndSavedWorkflowCompat(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	adminID := uuid.New().String()
	compID := uuid.New().String()
	wcDoneID := uuid.New().String()
	wcOpenID := uuid.New().String()
	urlDoneID := uuid.New().String()
	var wfIDs []string

	t.Cleanup(func() {
		for _, id := range []string{urlDoneID, wcDoneID, wcOpenID, compID} {
			_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, id)
		}
		for _, wid := range wfIDs {
			_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = $1`, wid)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, adminID)
	})

	_, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'admin')`,
		adminID, "cat-prog-"+adminID[:8]+"@northwind.example")
	if err != nil {
		t.Fatal(err)
	}
	admin := &utils.AuthUser{ID: adminID, Email: "cat@northwind.example", Role: "admin", AuthMethod: "session", CSRFToken: "test-csrf-token"}

	// Create Company + 1 finished Wildcard (with 1 finished URL) + 1 untouched Wildcard.
	for _, stmt := range []struct {
		id, typ, val string
		parent       interface{}
	}{
		{compID, "Company", "Northwind Group", nil},
		{wcDoneID, "Wildcard", "*.northwind.example", compID},
		{wcOpenID, "Wildcard", "*.northwind-cloud.example", compID},
		{urlDoneID, "URL", "https://shop.northwind.example", wcDoneID},
	} {
		_, err := dbPool.Exec(ctx, `
			INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, parent_id, created_by)
			VALUES ($1, $2, 'Passive', $3, false, 'workspace', $4, $5)`,
			stmt.id, stmt.typ, stmt.val, stmt.parent, adminID)
		if err != nil {
			t.Fatalf("insert %s: %v", stmt.val, err)
		}
	}

	mustExec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}

	// Register both root domains on the Company.
	for _, dom := range []string{"northwind.example", "northwind-cloud.example"} {
		mustExec(`INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, $2, 'ctl')`, compID, dom)
	}
	// Register 1 live web server on wcDoneID.
	mustExec(`
		INSERT INTO httpx_scans (scan_id, scope_target_id, domain, status, result, created_at)
		VALUES ($1, $2, 'northwind.example', 'success', '{"url":"https://shop.northwind.example"}', NOW() - INTERVAL '2 days')`,
		uuid.New().String(), wcDoneID)

	// Finish every step on urlDoneID (all 10 Enumeration + all 14 Testing lessons) using marks/scans.
	// Use skipped on scan/auto steps except 1 done per category so both Enumeration and Testing are 100% done!
	cat, err := utils.LoadClientCatalog()
	if err != nil {
		t.Fatal(err)
	}
	markStep := func(tid, stepKey, state string) {
		t.Helper()
		mustExec(`
			INSERT INTO workflow_step_marks (scope_target_id, step_key, item, item_hash, state, updated_at)
			VALUES ($1, $2, '', '', $3, NOW() - INTERVAL '2 days')
			ON CONFLICT (scope_target_id, step_key, item_hash) DO UPDATE SET state = EXCLUDED.state`,
			tid, stepKey, state)
	}
	// Finish urlDoneID completely: mark hand steps done, skip scan/auto steps except starting-point + threat-modeling done!
	for _, sec := range cat.Workflows[2].Sections {
		for _, sd := range utils.LessonStepsFor("url", sec.ID) {
			if sd.Type == "hand" {
				markStep(urlDoneID, sd.Key, "done")
			} else {
				markStep(urlDoneID, sd.Key, "skipped")
			}
		}
	}
	// Finish wcDoneID completely: mark consolidate done via scan + skip other non-hand steps except nuclei/amass scans.
	mustExec(`INSERT INTO amass_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', '', NOW() - INTERVAL '2 days')`,
		uuid.New().String(), wcDoneID)
	mustExec(`INSERT INTO nuclei_scans (scan_id, scope_target_id, status, created_at) VALUES ($1, $2, 'success', NOW() - INTERVAL '2 days')`,
		uuid.New().String(), wcDoneID)
	for _, sec := range cat.Workflows[1].Sections {
		if sec.ID == "active-enumeration" || sec.ID == "url-workflow" || sec.ID == "nuclei" {
			continue
		}
		for _, sd := range utils.LessonStepsFor("wildcard", sec.ID) {
			markStep(wcDoneID, sd.Key, "skipped")
		}
	}

	// Finish Company's plain Recon lessons (all 8) + Nuclei (Testing), and skip Company's on-prem url-workflow so
	// ONLY wildcard-workflow provides Company Enumeration and shares Testing with nuclei!
	mustExec(`INSERT INTO amass_intel_scans (scan_id, scope_target_id, company_name, status, result, created_at) VALUES ($1, $2, 'Northwind Group', 'success', '', NOW() - INTERVAL '2 days')`,
		uuid.New().String(), compID)
	mustExec(`INSERT INTO nuclei_scans (scan_id, scope_target_id, status, created_at) VALUES ($1, $2, 'success', NOW() - INTERVAL '2 days')`,
		uuid.New().String(), compID)
	markStep(compID, "company/url-workflow", "skipped")
	for _, sec := range cat.Workflows[0].Sections {
		if sec.ID == "wildcard-workflow" || sec.ID == "url-workflow" || sec.ID == "nuclei" {
			continue
		}
		for _, sd := range utils.LessonStepsFor("company", sec.ID) {
			if sd.Key == "company/network-ranges/amass-intel" {
				continue
			}
			if sd.Type == "hand" {
				markStep(compID, sd.Key, "done")
			} else {
				markStep(compID, sd.Key, "skipped")
			}
		}
	}

	// Fetch Company progress and verify category percentages (Section 7):
	// Counted plain Recon lessons: network-ranges (100), root-domains-no-key (100), consolidate-root-domains (100)
	// -> 3 plain Recon lessons at 100%, plus wildcard-workflow (1 finished + 1 untouched -> 50% Recon, 50% Enum, 50% Testing).
	// Recon = (100 + 100 + 100 + 50) / 4 = 87.5 -> 88%; Enumeration = 50 / 1 = 50%; Testing = (nuclei 100 + wc 50) / 2 = 75%!
	rec := execJSONReq(t, r, http.MethodGet, "/scopetarget/"+compID+"/progress", nil, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /progress = %d: %s", rec.Code, rec.Body.String())
	}
	var prog utils.TargetProgress
	if err := json.Unmarshal(rec.Body.Bytes(), &prog); err != nil {
		t.Fatal(err)
	}

	catMap := map[string]int{}
	for _, c := range prog.Categories {
		catMap[c.Key] = c.Percent
	}
	if len(prog.Categories) != 3 {
		t.Fatalf("expected 3 categories on Company, got %+v", prog.Categories)
	}
	if catMap["recon"] != 88 || catMap["enumeration"] != 50 || catMap["testing"] != 75 {
		t.Fatalf("unexpected category percents for 1 finished + 1 untouched wildcard: got %+v, want recon=88 enumeration=50 testing=75", catMap)
	}
	// Verify every LessonProgress has Category and url-workflow has Also: ["testing"].
	for _, lp := range prog.Lessons {
		if !utils.ValidLessonCategory(lp.Category) {
			t.Errorf("lesson %q missing valid category: %q", lp.Path, lp.Category)
		}
		if lp.Path == "url-workflow" && (len(lp.Also) != 1 || lp.Also[0] != "testing") {
			t.Errorf("company url-workflow also = %v, want [testing]", lp.Also)
		}
	}

	// Verify isolation: if urlDoneID drops an XSS/threat-modeling testing step to open (not done),
	// wcDoneID's Recon MUST stay 100% (testing gap never drags Recon below 100%).
	mustExec(`DELETE FROM workflow_step_marks WHERE scope_target_id = $1 AND step_key = 'url/threat-modeling/stride'`, urlDoneID)
	recWC := execJSONReq(t, r, http.MethodGet, "/scopetarget/"+wcDoneID+"/progress", nil, admin)
	if recWC.Code != http.StatusOK {
		t.Fatalf("GET wildcard progress = %d", recWC.Code)
	}
	var wcProg utils.TargetProgress
	if err := json.Unmarshal(recWC.Body.Bytes(), &wcProg); err != nil {
		t.Fatal(err)
	}
	wcCats := map[string]int{}
	for _, c := range wcProg.Categories {
		wcCats[c.Key] = c.Percent
	}
	if wcCats["recon"] != 100 || wcCats["enumeration"] != 100 || wcCats["testing"] >= 100 {
		t.Fatalf("missing URL testing check should keep Wildcard recon=100 & enum=100 while lowering testing: got %+v", wcCats)
	}

	// Saved workflow from before (no category field) still opens, saves, imports, and rejects invalid category with 400.
	legacyID := uuid.New().String()
	wfIDs = append(wfIDs, legacyID)
	_, err = dbPool.Exec(ctx, `
		INSERT INTO custom_workflows (id, name, base, steps, created_by)
		VALUES ($1, 'Legacy Recon Only', 'wildcard',
		        '[{"id":"active-enumeration","parent":null},{"id":"manual-check","kind":"manual","parent":null,"title":"Check DNS"}]'::jsonb,
		        $2)`, legacyID, adminID)
	if err != nil {
		t.Fatal(err)
	}

	// Opens cleanly
	recList := execJSONReq(t, r, http.MethodGet, "/workflows", nil, admin)
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), "Legacy Recon Only") {
		t.Fatalf("GET /workflows failed to open legacy workflow: %d %s", recList.Code, recList.Body.String())
	}

	// Rejects bogus category with 400
	recBad := execJSONReq(t, r, http.MethodPut, "/workflows/"+legacyID, map[string]interface{}{
		"name": "Legacy Recon Only",
		"base": "wildcard",
		"steps": []map[string]interface{}{
			{"id": "manual-check", "kind": "manual", "category": "bogus", "parent": nil, "title": "Check DNS"},
		},
	}, admin)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid category, got %d: %s", recBad.Code, recBad.Body.String())
	}

	// Saves cleanly with empty category (legacy compat) -> only 1 category (recon) on a target using it!
	recSave := execJSONReq(t, r, http.MethodPut, "/workflows/"+legacyID, map[string]interface{}{
		"name": "Legacy Recon Only",
		"base": "wildcard",
		"steps": []map[string]interface{}{
			{"id": "active-enumeration", "parent": nil},
			{"id": "manual-check", "kind": "manual", "parent": nil, "title": "Check DNS"},
		},
	}, admin)
	if recSave.Code != http.StatusOK {
		t.Fatalf("PUT legacy workflow = %d: %s", recSave.Code, recSave.Body.String())
	}
	_, _ = dbPool.Exec(ctx, `UPDATE scope_targets SET workflow_id = $1 WHERE id = $2`, legacyID, wcOpenID)
	recOneCat := execJSONReq(t, r, http.MethodGet, "/scopetarget/"+wcOpenID+"/progress", nil, admin)
	var oneCatProg utils.TargetProgress
	if err := json.Unmarshal(recOneCat.Body.Bytes(), &oneCatProg); err != nil {
		t.Fatal(err)
	}
	if len(oneCatProg.Categories) != 1 || oneCatProg.Categories[0].Key != "recon" {
		t.Fatalf("expected single recon category for recon-only custom workflow, got %+v", oneCatProg.Categories)
	}

	// Imports version 3 workflow file carrying a custom category on a manual step.
	recImp := execJSONReq(t, r, http.MethodPost, "/workflows/import", map[string]interface{}{
		"format":  "ars0n-workflow",
		"version": 3,
		"name":    "Imported Categorized",
		"base":    "url",
		"steps": []map[string]interface{}{
			{"id": "starting-point", "parent": nil},
			{"id": "manual-attack", "kind": "manual", "category": "testing", "parent": nil, "title": "Try IDOR"},
		},
	}, admin)
	if recImp.Code != http.StatusCreated {
		t.Fatalf("POST /workflows/import v3 with category = %d: %s", recImp.Code, recImp.Body.String())
	}
	var impResp struct {
		Workflow utils.CustomWorkflow `json:"workflow"`
	}
	if err := json.Unmarshal(recImp.Body.Bytes(), &impResp); err != nil {
		t.Fatal(err)
	}
	wfIDs = append(wfIDs, impResp.Workflow.ID)
	if len(impResp.Workflow.Steps) != 2 || impResp.Workflow.Steps[1].Category != "testing" {
		t.Fatalf("imported step category not preserved: %+v", impResp.Workflow.Steps)
	}
}

func TestRecommendationsCompanyAllRules(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	adminID := uuid.New().String()
	compID := uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, compID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, adminID)
	})
	_, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'admin')`,
		adminID, "rec-comp-"+adminID[:8]+"@northwind.example")
	if err != nil {
		t.Fatal(err)
	}
	admin := &utils.AuthUser{ID: adminID, Email: "comp@northwind.example", Role: "admin", AuthMethod: "session"}

	_, err = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Company', 'Passive', 'Northwind Group', false, 'workspace', $2)`, compID, adminID)
	if err != nil {
		t.Fatal(err)
	}

	old := time.Now().UTC().Add(-23 * 24 * time.Hour)
	mid := time.Now().UTC().Add(-10 * 24 * time.Hour)
	recent := time.Now().UTC().Add(-2 * time.Hour)

	// 1. Seed snapshot 1 (old) + snapshot 2 (mid) of network_ranges, and ip_port_scan at old -> triggers rule #2 behind!
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = utils.RecordAssetSnapshotTx(ctx, tx, compID, utils.AssetKindNetworkRanges, []utils.AssetSnapshotEntry{
		{Item: "203.0.113.0/24", Label: "203.0.113.0/24", FoundBy: []string{"amass_intel"}},
	}, old, old)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = utils.RecordAssetSnapshotTx(ctx, tx, compID, utils.AssetKindNetworkRanges, []utils.AssetSnapshotEntry{
		{Item: "203.0.113.0/24", Label: "203.0.113.0/24", FoundBy: []string{"amass_intel"}},
		{Item: "198.51.100.0/24", Label: "198.51.100.0/24", FoundBy: []string{"metabigor_company"}},
	}, mid, mid)
	if err != nil {
		t.Fatal(err)
	}
	// Root domains snapshot 1 (old) with 1 domain, plus newer ctl_company scan (mid) with an unmerged domain -> triggers rule #1 merge!
	_, _, err = utils.RecordAssetSnapshotTx(ctx, tx, compID, utils.AssetKindRootDomains, []utils.AssetSnapshotEntry{
		{Item: "northwind.example", Label: "northwind.example", FoundBy: []string{"ctl_company"}},
	}, old, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	mustExec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}

	mustExec(`INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'northwind.example', 'ctl')`, compID)
	mustExec(`
		INSERT INTO ctl_company_scans (scan_id, scope_target_id, company_name, status, result, created_at)
		VALUES ($1, $2, 'Northwind Group', 'success', $3, $4)`,
		uuid.New().String(), compID, "northwind.example\nnorthwind-labs.example\n", mid)
	ipScanID := uuid.New().String()
	mustExec(`
		INSERT INTO ip_port_scans (scan_id, scope_target_id, status, created_at)
		VALUES ($1, $2, 'success', $3)`, ipScanID, compID, old)
	mustExec(`
		INSERT INTO live_web_servers (scan_id, url, ip_address, port, protocol, status_code)
		VALUES ($1, 'https://203.0.113.10', '203.0.113.10', 443, 'https', 200)`, ipScanID)

	// Rule #3 skipped: skip securitytrails-company and shodan-company.
	for _, sk := range []string{"company/root-domains-api-key/securitytrails-company", "company/root-domains-api-key/shodan-company"} {
		mustExec(`
			INSERT INTO workflow_step_marks (scope_target_id, step_key, item, item_hash, state, updated_at)
			VALUES ($1, $2, '', '', 'skipped', $3)`, compID, sk, old)
	}

	// Call HTTP endpoint: expect top 3 = [merge(consolidate-root-domains), behind(live-web-servers), skipped(root-domains-api-key)].
	rec := execJSONReq(t, r, http.MethodGet, "/scopetarget/"+compID+"/recommendations", nil, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /recommendations = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Items []utils.RecommendationItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 3 {
		t.Fatalf("expected 3 recommendations, got %d: %+v", len(resp.Items), resp.Items)
	}
	if resp.Items[0].Kind != "merge" || resp.Items[0].Section != "consolidate-root-domains" {
		t.Errorf("item[0] = %+v, want merge consolidate-root-domains", resp.Items[0])
	}
	if resp.Items[1].Kind != "behind" || resp.Items[1].Section != "live-web-servers" {
		t.Errorf("item[1] = %+v, want behind live-web-servers", resp.Items[1])
	}
	if resp.Items[2].Kind != "skipped" || resp.Items[2].Section != "root-domains-api-key" {
		t.Errorf("item[2] = %+v, want skipped root-domains-api-key", resp.Items[2])
	}

	// Now clear merge/behind/skipped and make root-domains-no-key run TODAY (done_today = true) while
	// live-web-servers (age), cloud-assets-brute-force (age), network-ranges (age) are old ->
	// root-domains-no-key MUST sort to the end behind live-web-servers, cloud-assets-brute-force, network-ranges!
	mustExec(`INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'northwind-labs.example', 'ctl')`, compID)
	mustExec(`DELETE FROM workflow_step_marks WHERE scope_target_id = $1`, compID)
	mustExec(`UPDATE ip_port_scans SET created_at = $2 WHERE scan_id = $1`, ipScanID, mid.Add(time.Hour))
	mustExec(`UPDATE ctl_company_scans SET created_at = $2 WHERE scope_target_id = $1`, compID, recent)
	mustExec(`INSERT INTO cloud_enum_scans (scan_id, scope_target_id, company_name, status, created_at) VALUES ($1, $2, 'Northwind Group', 'success', $3)`,
		uuid.New().String(), compID, old)
	mustExec(`INSERT INTO amass_intel_scans (scan_id, scope_target_id, company_name, status, result, created_at) VALUES ($1, $2, 'Northwind Group', 'success', '', $3)`,
		uuid.New().String(), compID, old)

	items, err := utils.ComputeTargetRecommendations(ctx, compID, admin, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 age recommendations, got %+v", items)
	}
	// root-domains-no-key ran 2h ago (done_today=true), so live-web-servers, cloud-assets-brute-force, network-ranges come first!
	wantOrder := []string{"live-web-servers", "cloud-assets-brute-force", "network-ranges"}
	for i, w := range wantOrder {
		if items[i].Kind != "age" || items[i].Section != w || items[i].DoneToday {
			t.Errorf("age item[%d] = %+v, want age %s done_today=false", i, items[i], w)
		}
	}
	if cnt, _ := items[0].Facts["count"].(int); cnt != 1 {
		t.Errorf("live-web-servers age count = %v, want 1", items[0].Facts["count"])
	}
}

func TestRecommendationsWildcardAllRulesBruteForceSelfExcludeAndSecurity(t *testing.T) {
	ctx := openToolScanTestDB(t)

	adminID := uuid.New().String()
	memberID := uuid.New().String()
	compID := uuid.New().String()
	wcID := uuid.New().String()
	noBruteWfID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id IN ($1, $2)`, wcID, compID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM custom_workflows WHERE id = $1`, noBruteWfID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id IN ($1, $2)`, adminID, memberID)
	})
	_, _ = dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'admin')`,
		adminID, "rec-wc-admin-"+adminID[:8]+"@northwind.example")
	_, _ = dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'member')`,
		memberID, "rec-wc-mem-"+memberID[:8]+"@northwind.example")

	admin := &utils.AuthUser{ID: adminID, Email: "a@northwind.example", Role: "admin", AuthMethod: "session"}
	member := &utils.AuthUser{ID: memberID, Email: "m@northwind.example", Role: "member", AuthMethod: "session"}

	mustExec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}

	// Restricted Company parent (created by admin; member may NOT see it), workspace Wildcard child!
	mustExec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Company', 'Passive', 'Secret Parent Corp', false, 'restricted', $2)`, compID, adminID)
	mustExec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, parent_id, created_by)
		VALUES ($1, 'Wildcard', 'Passive', '*.northwind.example', false, 'workspace', $2, $3)`, wcID, compID, adminID)
	mustExec(`INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'northwind.example', 'ctl'), ($1, 'northwind-api.example', 'ctl')`, compID)

	old := time.Now().UTC().Add(-20 * 24 * time.Hour)
	bfAt := time.Now().UTC().Add(-10 * 24 * time.Hour)
	afterBF := time.Now().UTC().Add(-9 * 24 * time.Hour)
	jsAt := time.Now().UTC().Add(-5 * 24 * time.Hour)

	// Brute force ran at bfAt; snapshot 2 at afterBF ONLY contains shuffledns-found subdomain -> MUST NOT trigger brute-force behind!
	mustExec(`INSERT INTO shuffledns_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', 'bf1.northwind.example', $3)`,
		uuid.New().String(), wcID, bfAt)
	mustExec(`INSERT INTO httpx_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', '{"url":"https://www.northwind.example"}', $3)`,
		uuid.New().String(), wcID, afterBF.Add(time.Hour))

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = utils.RecordAssetSnapshotTx(ctx, tx, wcID, utils.AssetKindSubdomains, []utils.AssetSnapshotEntry{
		{Item: "www.northwind.example", Label: "www.northwind.example", FoundBy: []string{"subfinder"}},
	}, old, old)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = utils.RecordAssetSnapshotTx(ctx, tx, wcID, utils.AssetKindSubdomains, []utils.AssetSnapshotEntry{
		{Item: "www.northwind.example", Label: "www.northwind.example", FoundBy: []string{"subfinder"}},
		{Item: "bf1.northwind.example", Label: "bf1.northwind.example", FoundBy: []string{"shuffledns"}},
		{Item: "bf2.northwind.example", Label: "bf2.northwind.example", FoundBy: []string{"shuffledns_custom"}},
	}, afterBF, afterBF)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	itemsSelfBF, err := utils.ComputeTargetRecommendations(ctx, wcID, admin, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range itemsSelfBF {
		if it.Kind == "behind" && it.Section == "brute-force" {
			t.Fatalf("brute-force must NOT trigger behind when only shuffledns found the newer subdomain: %+v", itemsSelfBF)
		}
	}
	// Check sibling appeared for admin (Secret Parent Corp has 2 root domains, 0 finished -> waiting 2).
	hasSibling := false
	for _, it := range itemsSelfBF {
		if it.Kind == "sibling" && it.Section == "wildcard-workflow" && it.TargetName == "Secret Parent Corp" {
			hasSibling = true
		}
	}
	if !hasSibling {
		t.Fatalf("expected sibling recommendation for admin, got %+v", itemsSelfBF)
	}

	// Same target as member (cannot see restricted parent Company): MUST NOT name parent or emit sibling!
	// Make age lessons done_today so add_parent surfaces within top 3!
	mustExec(`INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', 'www.northwind.example', NOW() - INTERVAL '1 hour')`,
		uuid.New().String(), wcID)
	mustExec(`INSERT INTO amass_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', 'www.northwind.example', NOW() - INTERVAL '1 hour')`,
		uuid.New().String(), wcID)
	mustExec(`INSERT INTO gospider_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', 'www.northwind.example', NOW() - INTERVAL '1 hour')`,
		uuid.New().String(), wcID)
	mustExec(`INSERT INTO consolidated_subdomains (scope_target_id, subdomain) VALUES ($1, 'www.northwind.example'), ($1, 'bf1.northwind.example')`, wcID)

	itemsMember, err := utils.ComputeTargetRecommendations(ctx, wcID, member, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	rawMember, _ := json.Marshal(itemsMember)
	if strings.Contains(string(rawMember), "Secret Parent Corp") || strings.Contains(string(rawMember), compID) {
		t.Fatalf("restricted parent leaked to member: %s", string(rawMember))
	}
	if len(itemsMember) == 0 || itemsMember[0].Kind != "add_parent" {
		t.Fatalf("expected add_parent first for member with hidden parent and done_today ages, got %+v", itemsMember)
	}

	// Now add a gospider-found subdomain in snapshot 3 (jsAt > bfAt AND jsAt > httpx) + unmerged subfinder subdomain ->
	// verifies merge (rule 1), httpx behind (rule 2), brute-force behind (rule 3)!
	tx2, err := dbPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = utils.RecordAssetSnapshotTx(ctx, tx2, wcID, utils.AssetKindSubdomains, []utils.AssetSnapshotEntry{
		{Item: "www.northwind.example", Label: "www.northwind.example", FoundBy: []string{"subfinder"}},
		{Item: "bf1.northwind.example", Label: "bf1.northwind.example", FoundBy: []string{"shuffledns"}},
		{Item: "bf2.northwind.example", Label: "bf2.northwind.example", FoundBy: []string{"shuffledns_custom"}},
		{Item: "js-api.northwind.example", Label: "js-api.northwind.example", FoundBy: []string{"gospider"}},
	}, jsAt, jsAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	mustExec(`INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', 'unmerged.northwind.example', NOW() - INTERVAL '30 minutes')`,
		uuid.New().String(), wcID)

	itemsTop, err := utils.ComputeTargetRecommendations(ctx, wcID, admin, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// Note: rule 1 (merge) and rule 2 (behind) both target consolidate-round-1 -> max 1 per lesson, so rule 1 wins,
	// then rule 3 (behind brute-force) comes second!
	if len(itemsTop) < 2 || itemsTop[0].Kind != "merge" || itemsTop[0].Section != "consolidate-round-1" ||
		itemsTop[1].Kind != "behind" || itemsTop[1].Section != "brute-force" {
		t.Fatalf("expected [merge consolidate-round-1, behind brute-force, ...], got %+v", itemsTop)
	}

	// Custom workflow WITHOUT brute-force: brute-force must NEVER be recommended!
	_, err = dbPool.Exec(ctx, `
		INSERT INTO custom_workflows (id, name, base, steps, created_by)
		VALUES ($1, 'No Brute Force', 'wildcard', '[{"id":"subdomain-scraping","parent":null},{"id":"consolidate-round-1","parent":null}]'::jsonb, $2)`,
		noBruteWfID, adminID)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = dbPool.Exec(ctx, `UPDATE scope_targets SET workflow_id = $1 WHERE id = $2`, noBruteWfID, wcID)
	itemsNoBF, err := utils.ComputeTargetRecommendations(ctx, wcID, admin, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range itemsNoBF {
		if it.Section == "brute-force" {
			t.Fatalf("custom workflow omits brute-force, must not recommend it: %+v", itemsNoBF)
		}
	}
}

func TestRecommendationsURLAllRulesAndIPNoAddParent(t *testing.T) {
	ctx := openToolScanTestDB(t)

	adminID := uuid.New().String()
	memberID := uuid.New().String()
	wcID := uuid.New().String()
	urlWithParentID := uuid.New().String()
	urlNoParentID := uuid.New().String()
	urlIPID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id IN ($1, $2, $3, $4)`, urlWithParentID, urlNoParentID, urlIPID, wcID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id IN ($1, $2)`, adminID, memberID)
	})
	_, _ = dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'admin')`,
		adminID, "rec-url-admin-"+adminID[:8]+"@northwind.example")
	_, _ = dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'member')`,
		memberID, "rec-url-mem-"+memberID[:8]+"@northwind.example")

	admin := &utils.AuthUser{ID: adminID, Email: "a@northwind.example", Role: "admin", AuthMethod: "session"}
	member := &utils.AuthUser{ID: memberID, Email: "m@northwind.example", Role: "member", AuthMethod: "session"}

	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Wildcard', 'Passive', '*.northwind.example', false, 'restricted', $2)`, wcID, adminID)
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, parent_id, created_by)
		VALUES ($1, 'URL', 'Active', 'https://shop.northwind.example', false, 'workspace', $2, $3)`, urlWithParentID, wcID, adminID)
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'URL', 'Active', 'https://portal.fabrikam.example', false, 'workspace', $2)`, urlNoParentID, adminID)
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'URL', 'Active', 'https://203.0.113.10', false, 'workspace', $2)`, urlIPID, adminID)

	old := time.Now().UTC().Add(-15 * 24 * time.Hour)
	_, _ = dbPool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, scope_target_id, status, result, created_at) VALUES ($1, $2, 'completed', 'shop.northwind.example\nadmin.northwind.example', $3)`,
		uuid.New().String(), wcID, old)
	_, _ = dbPool.Exec(ctx, `
		INSERT INTO target_urls (id, url, scope_target_id, status_code, title, roi_score, clues, newly_discovered, no_longer_live)
		VALUES ($1, 'https://shop.northwind.example', $2, 200, 'Shop', 20, '[{"id":"login","label":"Sign-in page","points":25}]'::jsonb, false, false),
		       ($3, 'https://admin.northwind.example', $2, 200, 'Admin', 65, '[{"id":"login","label":"Sign-in page","points":25},{"id":"gateway","label":"Citrix gateway","points":15},{"id":"mismatch","label":"Mismatched certificate","points":15}]'::jsonb, false, false)`,
		uuid.New().String(), wcID, uuid.New().String())
	_, _ = dbPool.Exec(ctx, `INSERT INTO katana_url_scans (scan_id, scope_target_id, status, created_at) VALUES ($1, $2, 'completed', $3)`,
		uuid.New().String(), urlWithParentID, old)

	// Admin sees parent Wildcard: expect [sibling(url-workflow, best_clues=3), age(parent subdomain-scraping), age(own live-crawling, enumeration)].
	itemsAdmin, err := utils.ComputeTargetRecommendations(ctx, urlWithParentID, admin, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(itemsAdmin) != 3 {
		t.Fatalf("expected 3 URL recommendations for admin, got %+v", itemsAdmin)
	}
	if itemsAdmin[0].Kind != "sibling" || itemsAdmin[0].Section != "url-workflow" || itemsAdmin[0].TargetID != wcID {
		t.Errorf("url[0] = %+v, want sibling url-workflow on parent", itemsAdmin[0])
	}
	if bc, _ := itemsAdmin[0].Facts["best_clues"].(int); bc != 3 {
		t.Errorf("best_clues = %v, want 3", itemsAdmin[0].Facts["best_clues"])
	}
	if itemsAdmin[1].Kind != "age" || itemsAdmin[1].Section != "subdomain-scraping" || itemsAdmin[1].TargetID != wcID {
		t.Errorf("url[1] = %+v, want age subdomain-scraping on parent", itemsAdmin[1])
	}
	if itemsAdmin[2].Kind != "age" || itemsAdmin[2].Section != "live-crawling" || itemsAdmin[2].Category != "enumeration" {
		t.Errorf("url[2] = %+v, want age live-crawling enumeration", itemsAdmin[2])
	}

	// Member cannot see restricted parent Wildcard: treated as no parent -> add_parent (*.northwind.example) + live-crawling, NEVER names parent ID!
	itemsMember, err := utils.ComputeTargetRecommendations(ctx, urlWithParentID, member, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(itemsMember) != 2 || itemsMember[0].Kind != "add_parent" || itemsMember[0].Facts["wildcard"] != "*.northwind.example" {
		t.Fatalf("expected [add_parent *.northwind.example, age live-crawling] for member with hidden parent, got %+v", itemsMember)
	}
	if itemsMember[0].TargetID == wcID {
		t.Fatalf("restricted parent ID leaked into recommendation")
	}

	// URL without parent on hostname -> add_parent (*.fabrikam.example) + live-crawling.
	itemsNoParent, err := utils.ComputeTargetRecommendations(ctx, urlNoParentID, admin, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(itemsNoParent) != 2 || itemsNoParent[0].Kind != "add_parent" || itemsNoParent[0].Facts["wildcard"] != "*.fabrikam.example" {
		t.Fatalf("expected add_parent *.fabrikam.example, got %+v", itemsNoParent)
	}

	// URL without parent on IP literal -> NO add_parent, only live-crawling!
	itemsIP, err := utils.ComputeTargetRecommendations(ctx, urlIPID, admin, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(itemsIP) != 1 || itemsIP[0].Kind != "age" || itemsIP[0].Section != "live-crawling" {
		t.Fatalf("IP URL must not suggest add_parent, got %+v", itemsIP)
	}
}
