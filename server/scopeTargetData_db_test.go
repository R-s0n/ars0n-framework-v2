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

func fetchTargetData(t *testing.T, r http.Handler, user *utils.AuthUser, targetID string) (int, map[string]bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/scopetarget/"+targetID+"/data", nil)
	if user != nil {
		req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var out map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode /scopetarget/%s/data: %v (body=%s)", targetID, err, rec.Body.String())
	}
	return rec.Code, out
}

func TestScopeTargetDataCompanyWildcardURLAndAccess(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()

	creatorID := uuid.New().String()
	outsiderID := uuid.New().String()
	companyID := uuid.New().String()
	wildcardID := uuid.New().String()
	urlID := uuid.New().String()

	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{companyID, wildcardID, urlID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{creatorID, outsiderID})
	})

	for _, u := range []struct{ id, email, name string }{
		{creatorID, "data-creator-" + creatorID[:8] + "@test.local", "Creator"},
		{outsiderID, "data-outsider-" + outsiderID[:8] + "@test.local", "Outsider"},
	} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, 'member')`, u.id, u.email, u.name); err != nil {
			t.Fatalf("insert user: %v", err)
		}
	}

	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Company', 'Passive', 'Data Co', false, 'restricted', $4),
		($2, 'Wildcard', 'Passive', '*.data-co.example', false, 'workspace', $4),
		($3, 'URL', 'Passive', 'https://app.data-co.example', false, 'workspace', $4)`,
		companyID, wildcardID, urlID, creatorID); err != nil {
		t.Fatalf("insert targets: %v", err)
	}

	creator := &utils.AuthUser{ID: creatorID, Email: "creator@test.local", Role: "member", AuthMethod: "session"}
	outsider := &utils.AuthUser{ID: outsiderID, Email: "outsider@test.local", Role: "member", AuthMethod: "session"}

	// Access control: unauthenticated -> 401, outsider on restricted target -> 403.
	if code, _ := fetchTargetData(t, r, nil, companyID); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /data returned %d, want 401", code)
	}
	if code, _ := fetchTargetData(t, r, outsider, companyID); code != http.StatusForbidden {
		t.Fatalf("outsider restricted /data returned %d, want 403", code)
	}

	// 1. Company starts all false.
	code, data := fetchTargetData(t, r, creator, companyID)
	if code != http.StatusOK {
		t.Fatalf("creator company /data returned %d", code)
	}
	for _, k := range []string{"network_ranges", "raw_network_ranges", "onprem_live_web_servers", "root_domains", "consolidated_root_domains", "attack_surface_assets"} {
		if data[k] {
			t.Errorf("fresh company key %s = true, want false", k)
		}
	}

	// Add raw intel network range -> raw_network_ranges flips true, network_ranges stays false.
	aiScanID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO amass_intel_scans (scan_id, company_name, status, scope_target_id) VALUES ($1, 'Data Co', 'success', $2)`, aiScanID, companyID); err != nil {
		t.Fatalf("insert amass_intel_scans: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO intel_network_ranges (scan_id, cidr_block) VALUES ($1, '198.51.100.0/24')`, aiScanID); err != nil {
		t.Fatalf("insert intel_network_ranges: %v", err)
	}
	_, data = fetchTargetData(t, r, creator, companyID)
	if !data["raw_network_ranges"] || data["network_ranges"] {
		t.Fatalf("after raw range: raw_network_ranges=%v network_ranges=%v, want true/false", data["raw_network_ranges"], data["network_ranges"])
	}

	// Add consolidated network range, ip_port_scan + live_web_server, google_dorking domain, consolidated domain, attack surface asset.
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_network_ranges (scope_target_id, cidr_block, source, scan_type) VALUES ($1, '198.51.100.0/24', 'amass_intel', 'amass_intel')`, companyID); err != nil {
		t.Fatalf("insert consolidated_network_ranges: %v", err)
	}
	ipScanID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`, ipScanID, companyID); err != nil {
		t.Fatalf("insert ip_port_scans: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES ($1, '198.51.100.10', 443, 'https', 'https://198.51.100.10')`, ipScanID); err != nil {
		t.Fatalf("insert live_web_servers: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO google_dorking_domains (scope_target_id, domain) VALUES ($1, 'data-co.example')`, companyID); err != nil {
		t.Fatalf("insert google_dorking_domains: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'data-co.example', 'google_dorking')`, companyID); err != nil {
		t.Fatalf("insert consolidated_company_domains: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_attack_surface_assets (scope_target_id, asset_type, asset_identifier) VALUES ($1, 'fqdn', 'app.data-co.example')`, companyID); err != nil {
		t.Fatalf("insert consolidated_attack_surface_assets: %v", err)
	}
	_, data = fetchTargetData(t, r, creator, companyID)
	for _, k := range []string{"network_ranges", "onprem_live_web_servers", "root_domains", "consolidated_root_domains", "attack_surface_assets"} {
		if !data[k] {
			t.Errorf("populated company key %s = false, want true", k)
		}
	}

	// 2. Wildcard checks (latest successful httpx non-empty, brute force, crawl).
	_, wData := fetchTargetData(t, r, creator, wildcardID)
	if wData["brute_force_results"] || wData["crawl_results"] || wData["live_web_servers"] {
		t.Fatalf("fresh wildcard data = %+v, want all false", wData)
	}
	t1 := time.Now().UTC().Add(-2 * time.Minute)
	t2 := time.Now().UTC().Add(-1 * time.Minute)
	if _, err := dbPool.Exec(ctx, `INSERT INTO httpx_scans (scan_id, domain, status, result, scope_target_id, created_at) VALUES ($1, 'data-co.example', 'success', '{"url":"https://app.data-co.example"}', $2, $3)`,
		uuid.New().String(), wildcardID, t1); err != nil {
		t.Fatalf("insert non-empty httpx: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO shuffledns_scans (scan_id, domain, status, result, scope_target_id) VALUES ($1, 'data-co.example', 'success', 'sub.data-co.example', $2)`,
		uuid.New().String(), wildcardID); err != nil {
		t.Fatalf("insert shuffledns: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO gospider_scans (scan_id, domain, status, result, scope_target_id) VALUES ($1, 'data-co.example', 'success', 'js.data-co.example', $2)`,
		uuid.New().String(), wildcardID); err != nil {
		t.Fatalf("insert gospider: %v", err)
	}
	_, wData = fetchTargetData(t, r, creator, wildcardID)
	if !wData["brute_force_results"] || !wData["crawl_results"] || !wData["live_web_servers"] {
		t.Fatalf("populated wildcard data = %+v, want all true", wData)
	}
	// A newer successful httpx scan with empty result must flip live_web_servers back to false.
	if _, err := dbPool.Exec(ctx, `INSERT INTO httpx_scans (scan_id, domain, status, result, scope_target_id, created_at) VALUES ($1, 'data-co.example', 'success', '   ', $2, $3)`,
		uuid.New().String(), wildcardID, t2); err != nil {
		t.Fatalf("insert empty httpx: %v", err)
	}
	_, wData = fetchTargetData(t, r, creator, wildcardID)
	if wData["live_web_servers"] {
		t.Fatalf("expected live_web_servers=false when latest successful httpx is empty")
	}

	// 3. URL checks (ParamEnumEligibility valid vs unverified, attack_vectors non-deleted).
	_, uData := fetchTargetData(t, r, creator, urlID)
	if uData["valid_endpoints"] || uData["attack_vectors"] {
		t.Fatalf("fresh url data = %+v, want all false", uData)
	}
	// Unverified endpoint should NOT unlock valid_endpoints.
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, domain, path, method, validation_status, is_direct) VALUES ($1, 'https://app.data-co.example/unverified', 'https://app.data-co.example/unverified', 'app.data-co.example', '/unverified', 'GET', 'unverified', true)`, urlID); err != nil {
		t.Fatalf("insert unverified endpoint: %v", err)
	}
	_, uData = fetchTargetData(t, r, creator, urlID)
	if uData["valid_endpoints"] {
		t.Fatalf("unverified endpoint unlocked valid_endpoints, want false")
	}
	// Valid endpoint unlocks valid_endpoints.
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, domain, path, method, validation_status, is_direct) VALUES ($1, 'https://app.data-co.example/api/items', 'https://app.data-co.example/api/items', 'app.data-co.example', '/api/items', 'GET', 'valid', true)`, urlID); err != nil {
		t.Fatalf("insert valid endpoint: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO attack_vectors (scope_target_id, vector_key, method, scheme, domain, path, insertion_point) VALUES ($1, 'GET:app.data-co.example:/api/items:q:query', 'GET', 'https', 'app.data-co.example', '/api/items', 'query')`, urlID); err != nil {
		t.Fatalf("insert attack_vector: %v", err)
	}
	_, uData = fetchTargetData(t, r, creator, urlID)
	if !uData["valid_endpoints"] || !uData["attack_vectors"] {
		t.Fatalf("populated url data = %+v, want both true", uData)
	}
}
