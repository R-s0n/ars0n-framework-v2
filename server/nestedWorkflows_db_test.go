package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ars0n-framework-v2-server/migrations"
	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

func TestMigration0009IsIdempotent(t *testing.T) {
	ctx := openToolScanTestDB(t)
	if _, err := migrations.Apply(ctx, dbPool); err != nil {
		t.Fatalf("second migrations.Apply failed: %v", err)
	}
}

func TestNestedChildrenReuseAndRestrictedInheritance(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	creatorID := uuid.New().String()
	collabID := uuid.New().String()
	outsiderID := uuid.New().String()
	companyID := uuid.New().String()
	existingWildcardID := uuid.New().String()
	var createdWildcardID string

	t.Cleanup(func() {
		ids := []string{companyID, existingWildcardID}
		if createdWildcardID != "" {
			ids = append(ids, createdWildcardID)
		}
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, ids)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{creatorID, collabID, outsiderID})
	})

	for _, u := range []struct{ id, email, name string }{
		{creatorID, "nest-creator-" + creatorID[:8] + "@test.local", "Creator"},
		{collabID, "nest-collab-" + collabID[:8] + "@test.local", "Collab"},
		{outsiderID, "nest-outsider-" + outsiderID[:8] + "@test.local", "Outsider"},
	} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, 'member')`, u.id, u.email, u.name); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}

	// Restricted Company with creator + invited collaborator.
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'Company', 'Passive', 'Restricted Corp', false, 'restricted', $2)`, companyID, creatorID); err != nil {
		t.Fatalf("insert company: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by) VALUES ($1, $2, 'owner', $2), ($1, $3, 'editor', $2)`, companyID, creatorID, collabID); err != nil {
		t.Fatalf("insert company members: %v", err)
	}

	// Existing unlinked wildcard for one of the domains.
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES ($1, 'Wildcard', 'Passive', '*.existing.example', false, 'workspace', $2)`, existingWildcardID, creatorID); err != nil {
		t.Fatalf("insert existing wildcard: %v", err)
	}

	// Consolidated root domains on the company: one existing, one new.
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'existing.example', 'google_dorking'), ($1, 'fresh.example', 'google_dorking')`, companyID); err != nil {
		t.Fatalf("insert consolidated_company_domains: %v", err)
	}

	creator := &utils.AuthUser{ID: creatorID, Email: "creator@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	collab := &utils.AuthUser{ID: collabID, Email: "collab@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}
	outsider := &utils.AuthUser{ID: outsiderID, Email: "outsider@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	// Outsider cannot GET or POST children of a restricted parent.
	reqOut := httptest.NewRequest(http.MethodGet, "/scopetarget/"+companyID+"/children?type=Wildcard", nil)
	reqOut = reqOut.WithContext(utils.WithAuthUser(reqOut.Context(), outsider))
	recOut := httptest.NewRecorder()
	r.ServeHTTP(recOut, reqOut)
	if recOut.Code != http.StatusForbidden {
		t.Fatalf("outsider GET children returned %d, want 403", recOut.Code)
	}

	// GET children returns both existing.example (matched unlinked) and fresh.example (not_added).
	reqGet := httptest.NewRequest(http.MethodGet, "/scopetarget/"+companyID+"/children?type=Wildcard", nil)
	reqGet = reqGet.WithContext(utils.WithAuthUser(reqGet.Context(), creator))
	recGet := httptest.NewRecorder()
	r.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("creator GET children returned %d: %s", recGet.Code, recGet.Body.String())
	}
	var getResp struct {
		Items []struct {
			Name     string  `json:"name"`
			TargetID *string `json:"target_id"`
			Linked   bool    `json:"linked"`
			Status   string  `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(recGet.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode GET children: %v", err)
	}
	if len(getResp.Items) != 2 {
		t.Fatalf("expected 2 child rows, got %d: %+v", len(getResp.Items), getResp.Items)
	}

	// POST children with both domains: reuses existing.example (and links parent_id) and creates fresh.example as restricted with collab member.
	body := bytes.NewBufferString(`{"type":"Wildcard","values":["existing.example","fresh.example"]}`)
	reqPost := httptest.NewRequest(http.MethodPost, "/scopetarget/"+companyID+"/children", body)
	reqPost.Header.Set("Content-Type", "application/json")
	reqPost.Header.Set("X-CSRF-Token", "tok")
	reqPost = reqPost.WithContext(utils.WithAuthUser(reqPost.Context(), creator))
	recPost := httptest.NewRecorder()
	r.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusOK {
		t.Fatalf("creator POST children returned %d: %s", recPost.Code, recPost.Body.String())
	}
	var postResp struct {
		Created []string `json:"created"`
		Reused  []string `json:"reused"`
		Items   []struct {
			ID          string  `json:"id"`
			ScopeTarget string  `json:"scope_target"`
			ParentID    *string `json:"parent_id"`
			Visibility  string  `json:"visibility"`
			Created     bool    `json:"created"`
		} `json:"items"`
	}
	if err := json.Unmarshal(recPost.Body.Bytes(), &postResp); err != nil {
		t.Fatalf("decode POST children: %v", err)
	}
	if len(postResp.Reused) != 1 || postResp.Reused[0] != existingWildcardID {
		t.Fatalf("expected reused=[%s], got %+v", existingWildcardID, postResp.Reused)
	}
	if len(postResp.Created) != 1 {
		t.Fatalf("expected 1 created child, got %+v", postResp.Created)
	}
	createdWildcardID = postResp.Created[0]

	// Verify existing target now has parent_id = companyID and no duplicate was created.
	var countExisting int
	var linkedParent sql.NullString
	if err := dbPool.QueryRow(ctx, `SELECT count(*) FROM scope_targets WHERE type='Wildcard' AND LOWER(scope_target)='*.existing.example'`).Scan(&countExisting); err != nil || countExisting != 1 {
		t.Fatalf("expected exactly 1 *.existing.example row, got %d (err=%v)", countExisting, err)
	}
	if err := dbPool.QueryRow(ctx, `SELECT parent_id::text FROM scope_targets WHERE id = $1`, existingWildcardID).Scan(&linkedParent); err != nil || !linkedParent.Valid || linkedParent.String != companyID {
		t.Fatalf("existing wildcard parent_id = %+v, want %s", linkedParent, companyID)
	}

	// Verify newly created child is restricted, visible to collab, and blocked for outsider (403).
	var childVis string
	if err := dbPool.QueryRow(ctx, `SELECT visibility FROM scope_targets WHERE id = $1`, createdWildcardID).Scan(&childVis); err != nil || childVis != "restricted" {
		t.Fatalf("new child visibility = %q, want restricted", childVis)
	}
	if code, _ := fetchTargetData(t, r, outsider, createdWildcardID); code != http.StatusForbidden {
		t.Fatalf("outsider reading child of restricted company got %d, want 403", code)
	}
	if code, _ := fetchTargetData(t, r, collab, createdWildcardID); code != http.StatusOK {
		t.Fatalf("collaborator reading child of restricted company got %d, want 200", code)
	}
}

func TestRs0nImportParentIDThreeCases(t *testing.T) {
	ctx := openToolScanTestDB(t)

	// Run all three required .rs0n import tests for scope_targets.parent_id self-FK.
	companyID := uuid.New().String()
	childID := uuid.New().String()
	orphanChildID := uuid.New().String()
	missingParentID := uuid.New().String()
	foreignWorkflowID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{companyID, childID, orphanChildID})
	})

	// Case 1: Company and child exported together (child placed BEFORE company in JSON to prove
	// Pass-2 ordering works) -> both import with 0 failed rows and parent_id link intact, while
	// foreign workflow_id is ignored cleanly.
	bundle1 := map[string]interface{}{
		"export_metadata": map[string]interface{}{"format_version": "2.0"},
		"scope_targets": []map[string]interface{}{
			{
				"id":           childID,
				"type":         "Wildcard",
				"mode":         "Passive",
				"scope_target": "*.bundle-case1.example",
				"active":       false,
				"parent_id":    companyID,
				"workflow_id":  foreignWorkflowID,
			},
			{
				"id":           companyID,
				"type":         "Company",
				"mode":         "Passive",
				"scope_target": "Bundle Case 1 Corp",
				"active":       false,
				"parent_id":    nil,
			},
		},
		"table_data": map[string]interface{}{},
	}
	raw1, _ := json.Marshal(bundle1)
	targets1, _, _, failed1, _, err := utils.ImportBundleStreamForTest(ctx, bytes.NewReader(raw1))
	if err != nil {
		t.Fatalf("Case 1 import failed: %v", err)
	}
	if targets1 != 2 || failed1 != 0 {
		t.Fatalf("Case 1 imported=%d failed=%d, want 2 and 0", targets1, failed1)
	}
	var gotParent, gotWorkflow sql.NullString
	if err := dbPool.QueryRow(ctx, `SELECT parent_id::text, workflow_id::text FROM scope_targets WHERE id = $1`, childID).Scan(&gotParent, &gotWorkflow); err != nil {
		t.Fatalf("Case 1 query child: %v", err)
	}
	if !gotParent.Valid || gotParent.String != companyID {
		t.Fatalf("Case 1 child parent_id = %+v, want %s", gotParent, companyID)
	}
	if gotWorkflow.Valid {
		t.Fatalf("Case 1 child workflow_id = %q, want NULL (workflow_id must be excluded from .rs0n import)", gotWorkflow.String)
	}

	// Case 2: Child-only export referencing a parent_id that does NOT exist on this install ->
	// imports with parent_id = NULL and 0 failed rows (no FK error, no dangling pointer).
	bundle2 := map[string]interface{}{
		"export_metadata": map[string]interface{}{"format_version": "2.0"},
		"scope_targets": []map[string]interface{}{
			{
				"id":           orphanChildID,
				"type":         "Wildcard",
				"mode":         "Passive",
				"scope_target": "*.bundle-orphan.example",
				"active":       false,
				"parent_id":    missingParentID,
			},
		},
		"table_data": map[string]interface{}{},
	}
	raw2, _ := json.Marshal(bundle2)
	targets2, _, _, failed2, _, err := utils.ImportBundleStreamForTest(ctx, bytes.NewReader(raw2))
	if err != nil {
		t.Fatalf("Case 2 child-only import failed: %v", err)
	}
	if targets2 != 1 || failed2 != 0 {
		t.Fatalf("Case 2 imported=%d failed=%d, want 1 and 0", targets2, failed2)
	}
	var orphanParent sql.NullString
	if err := dbPool.QueryRow(ctx, `SELECT parent_id::text FROM scope_targets WHERE id = $1`, orphanChildID).Scan(&orphanParent); err != nil {
		t.Fatalf("Case 2 query orphan child: %v", err)
	}
	if orphanParent.Valid {
		t.Fatalf("Case 2 orphan child parent_id = %q, want NULL", orphanParent.String)
	}

	// Case 3: Older bundle WITHOUT parent_id key imported over existing DB that HAS parent_id ->
	// existing parent_id link stays intact!
	bundle3 := map[string]interface{}{
		"export_metadata": map[string]interface{}{"format_version": "2.0"},
		"scope_targets": []map[string]interface{}{
			{
				"id":           childID,
				"type":         "Wildcard",
				"mode":         "Passive",
				"scope_target": "*.bundle-case1.example",
				"active":       false,
			},
		},
		"table_data": map[string]interface{}{},
	}
	raw3, _ := json.Marshal(bundle3)
	targets3, _, _, failed3, _, err := utils.ImportBundleStreamForTest(ctx, bytes.NewReader(raw3))
	if err != nil {
		t.Fatalf("Case 3 legacy import failed: %v", err)
	}
	if targets3 != 1 || failed3 != 0 {
		t.Fatalf("Case 3 imported=%d failed=%d, want 1 and 0", targets3, failed3)
	}
	var preservedParent sql.NullString
	if err := dbPool.QueryRow(ctx, `SELECT parent_id::text FROM scope_targets WHERE id = $1`, childID).Scan(&preservedParent); err != nil {
		t.Fatalf("Case 3 query child: %v", err)
	}
	if !preservedParent.Valid || preservedParent.String != companyID {
		t.Fatalf("Case 3 legacy import overwrote parent_id: got %+v, want %s", preservedParent, companyID)
	}
}

func TestCreateScopeTargetRejectsUnknownTypeWith400(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID := uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Tester', 'member')`, userID, "type400-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	user := &utils.AuthUser{ID: userID, Email: "tester@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	req := httptest.NewRequest(http.MethodPost, "/scopetarget/add", bytes.NewBufferString(`{"type":"API","scope_target":"https://api.example"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", "tok")
	req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /scopetarget/add with type=API returned %d, want 400 (body=%s)", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("not supported yet")) {
		t.Fatalf("expected clear unsupported type message, got %q", rec.Body.String())
	}
}

func TestConsolidateAttackSurfacePreservesManualAssetsAndMatchesWildcardDomains(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	userID := uuid.New().String()
	companyID := uuid.New().String()
	wildcardID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{companyID, wildcardID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})

	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'Consolidator', 'member')`, userID, "cons-"+userID[:8]+"@test.local"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Company', 'Passive', 'Surface Co', false, 'workspace', $3),
		($2, 'Wildcard', 'Passive', '*.surface-co.example', false, 'workspace', $3)`, companyID, wildcardID, userID); err != nil {
		t.Fatalf("insert targets: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'surface-co.example', 'google_dorking')`, companyID); err != nil {
		t.Fatalf("insert consolidated_company_domains: %v", err)
	}
	// Wildcard Amass scan carrying an ASN and CIDR block; stored on *.surface-co.example.
	if _, err := dbPool.Exec(ctx, `INSERT INTO amass_scans (scan_id, domain, status, result, scope_target_id) VALUES ($1, 'surface-co.example', 'success', 'AS64512 198.51.100.0/24 app.surface-co.example', $2)`, uuid.New().String(), wildcardID); err != nil {
		t.Fatalf("insert amass_scans: %v", err)
	}

	user := &utils.AuthUser{ID: userID, Email: "cons@test.local", Role: "member", AuthMethod: "session", CSRFToken: "tok"}

	// Add a manual attack surface asset via the API.
	addReq := httptest.NewRequest(http.MethodPost, "/attack-surface-assets/add", bytes.NewBufferString(`{"scope_target_id":"`+companyID+`","asset_type":"fqdn","asset_identifier":"manual.surface-co.example"}`))
	addReq.Header.Set("Content-Type", "application/json")
	addReq.Header.Set("X-CSRF-Token", "tok")
	addReq = addReq.WithContext(utils.WithAuthUser(addReq.Context(), user))
	addRec := httptest.NewRecorder()
	r.ServeHTTP(addRec, addReq)
	if addRec.Code != http.StatusOK && addRec.Code != http.StatusCreated {
		t.Fatalf("POST /attack-surface-assets/add returned %d: %s", addRec.Code, addRec.Body.String())
	}

	// Run ConsolidateAttackSurface on the Company target.
	consReq := httptest.NewRequest(http.MethodPost, "/consolidate-attack-surface/"+companyID, nil)
	consReq.Header.Set("X-CSRF-Token", "tok")
	consReq = consReq.WithContext(utils.WithAuthUser(consReq.Context(), user))
	consRec := httptest.NewRecorder()
	r.ServeHTTP(consRec, consReq)
	if consRec.Code != http.StatusOK {
		t.Fatalf("POST /consolidate-attack-surface returned %d: %s", consRec.Code, consRec.Body.String())
	}

	// 1. Manually added asset must survive consolidation.
	var manualSource string
	if err := dbPool.QueryRow(ctx, `SELECT source FROM consolidated_attack_surface_assets WHERE scope_target_id = $1 AND asset_type = 'fqdn' AND asset_identifier = 'manual.surface-co.example'`, companyID).Scan(&manualSource); err != nil {
		t.Fatalf("manual asset was deleted by ConsolidateAttackSurface: %v", err)
	}
	if manualSource != "manual" {
		t.Fatalf("manual asset source = %q, want manual", manualSource)
	}

	// 2. Wildcard Amass ASN and CIDR block from *.surface-co.example must have flowed into the Company attack surface!
	var hasASN, hasCIDR bool
	_ = dbPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM consolidated_attack_surface_assets WHERE scope_target_id = $1 AND asset_type = 'asn' AND asn_number = '64512')`, companyID).Scan(&hasASN)
	_ = dbPool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM consolidated_attack_surface_assets WHERE scope_target_id = $1 AND asset_type = 'network_range' AND cidr_block = '198.51.100.0/24')`, companyID).Scan(&hasCIDR)
	if !hasASN || !hasCIDR {
		t.Fatalf("wildcard Amass results failed to flow into Company Full attack surface: hasASN=%v hasCIDR=%v", hasASN, hasCIDR)
	}
}
