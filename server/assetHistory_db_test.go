package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"
	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func execAssetReq(t *testing.T, router *mux.Router, method, path string, user *utils.AuthUser) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if user != nil {
		req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestAssetHistoryThreeSnapshotsTagsMultiToolAnd24hWindow(t *testing.T) {
	ctx := openToolScanTestDB(t)

	r := buildRouter()
	adminID := uuid.New().String()
	wcID := uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, wcID)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, adminID)
	})
	_, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'admin')`,
		adminID, "asset-test-"+adminID[:8]+"@northwind.example")
	if err != nil {
		t.Fatal(err)
	}
	admin := &utils.AuthUser{ID: adminID, Email: "admin@northwind.example", Role: "admin", AuthMethod: "session"}

	_, err = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Wildcard', 'Passive', '*.northwind.example', false, 'workspace', $2)`, wcID, adminID)
	if err != nil {
		t.Fatal(err)
	}

	// Snapshot 1 (Day 1): www, partner, legacy-api, shared (found by subfinder + ctl).
	day1 := time.Date(2026, 10, 12, 10, 0, 0, 0, time.UTC)
	day15 := time.Date(2026, 10, 26, 10, 0, 0, 0, time.UTC)
	day30 := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	day30pm := time.Date(2026, 11, 23, 14, 0, 0, 0, time.UTC)
	day45 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	recordSnap := func(at time.Time, entries []utils.AssetSnapshotEntry) {
		t.Helper()
		tx, err := dbPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, _, err := utils.RecordAssetSnapshotTx(ctx, tx, wcID, utils.AssetKindSubdomains, entries, at, at); err != nil {
			t.Fatalf("record snapshot at %v: %v", at, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// Snap 1 (12 Oct): www, partner, legacy-api, shared
	recordSnap(day1, []utils.AssetSnapshotEntry{
		{Item: "www.northwind.example", Label: "www.northwind.example", FoundBy: []string{"subfinder", "ctl"}},
		{Item: "partner.northwind.example", Label: "partner.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "legacy-api.northwind.example", Label: "legacy-api.northwind.example", FoundBy: []string{"subfinder"}},
		{Item: "shared.northwind.example", Label: "shared.northwind.example", FoundBy: []string{"subfinder", "ctl"}},
	})
	// Only 1 snapshot -> nothing marked new/back/gone yet.
	rec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/assets?kind=subdomains&view=now", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /assets snap1 = %d: %s", rec.Code, rec.Body.String())
	}
	var res1 struct {
		Counts struct {
			Now  int `json:"now"`
			New  int `json:"new"`
			Back int `json:"back"`
			Gone int `json:"gone"`
		} `json:"counts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res1); err != nil {
		t.Fatal(err)
	}
	if res1.Counts.Now != 4 || res1.Counts.New != 0 || res1.Counts.Back != 0 || res1.Counts.Gone != 0 {
		t.Fatalf("snap 1 counts = %+v, want now=4, new=0, back=0, gone=0", res1.Counts)
	}

	// Snap 2 (26 Oct): partner leaves, shared now only found by ctl (NOT gone!), pay-beta arrives.
	recordSnap(day15, []utils.AssetSnapshotEntry{
		{Item: "www.northwind.example", Label: "www.northwind.example", FoundBy: []string{"subfinder", "ctl"}},
		{Item: "legacy-api.northwind.example", Label: "legacy-api.northwind.example", FoundBy: []string{"subfinder"}},
		{Item: "shared.northwind.example", Label: "shared.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "pay-beta.northwind.example", Label: "pay-beta.northwind.example", FoundBy: []string{"subfinder"}},
	})

	// Snap 3 (23 Nov morning): partner returns (Back!), legacy-api leaves (Gone!), grafana arrives (New!).
	recordSnap(day30, []utils.AssetSnapshotEntry{
		{Item: "www.northwind.example", Label: "www.northwind.example", FoundBy: []string{"subfinder", "ctl"}},
		{Item: "shared.northwind.example", Label: "shared.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "pay-beta.northwind.example", Label: "pay-beta.northwind.example", FoundBy: []string{"subfinder"}},
		{Item: "partner.northwind.example", Label: "partner.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "grafana.northwind.example", Label: "grafana.northwind.example", FoundBy: []string{"ctl"}},
	})
	// Snap 4 (23 Nov afternoon, 4h later, within 24h!): vpn2 arrives; grafana & partner MUST KEEP their tags!
	recordSnap(day30pm, []utils.AssetSnapshotEntry{
		{Item: "www.northwind.example", Label: "www.northwind.example", FoundBy: []string{"subfinder", "ctl"}},
		{Item: "shared.northwind.example", Label: "shared.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "pay-beta.northwind.example", Label: "pay-beta.northwind.example", FoundBy: []string{"subfinder"}},
		{Item: "partner.northwind.example", Label: "partner.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "grafana.northwind.example", Label: "grafana.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "vpn2.northwind.example", Label: "vpn2.northwind.example", FoundBy: []string{"subfinder"}},
	})

	// Even though "now" is weeks later (no new scan has run), marks from 23 Nov stay (never compared with wall clock).
	rec = execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/assets?kind=subdomains&view=now", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /assets snap4 = %d: %s", rec.Code, rec.Body.String())
	}
	var res4 struct {
		Counts struct {
			Now           int `json:"now"`
			New           int `json:"new"`
			Back          int `json:"back"`
			Gone          int `json:"gone"`
			GoneSinceLast int `json:"gone_since_last"`
		} `json:"counts"`
		Items []struct {
			Item    string   `json:"item"`
			Tag     string   `json:"tag"`
			FoundBy []string `json:"found_by"`
			InScans []bool   `json:"in_scans"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res4); err != nil {
		t.Fatal(err)
	}
	if res4.Counts.Now != 6 || res4.Counts.New != 2 || res4.Counts.Back != 1 || res4.Counts.Gone != 1 || res4.Counts.GoneSinceLast != 1 {
		t.Fatalf("snap4 (same-day 24h window) counts = %+v, want now=6 new=2 back=1 gone=1 gone_since_last=1", res4.Counts)
	}
	tags := map[string]string{}
	for _, it := range res4.Items {
		tags[it.Item] = it.Tag
	}
	if tags["grafana.northwind.example"] != "new" || tags["vpn2.northwind.example"] != "new" || tags["partner.northwind.example"] != "back" || tags["shared.northwind.example"] != "" {
		t.Fatalf("unexpected tags on snap4: %+v", tags)
	}

	// Snap 5 (30 Dec, >24h after 23 Nov): partner leaves AGAIN, grafana & vpn2 marks clear (compared with 23 Nov afternoon).
	recordSnap(day45, []utils.AssetSnapshotEntry{
		{Item: "www.northwind.example", Label: "www.northwind.example", FoundBy: []string{"subfinder", "ctl"}},
		{Item: "shared.northwind.example", Label: "shared.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "pay-beta.northwind.example", Label: "pay-beta.northwind.example", FoundBy: []string{"subfinder"}},
		{Item: "grafana.northwind.example", Label: "grafana.northwind.example", FoundBy: []string{"ctl"}},
		{Item: "vpn2.northwind.example", Label: "vpn2.northwind.example", FoundBy: []string{"subfinder"}},
	})
	rec = execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/assets?kind=subdomains&view=gone", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /assets gone = %d: %s", rec.Code, rec.Body.String())
	}
	var goneRes struct {
		Counts struct {
			New           int `json:"new"`
			Back          int `json:"back"`
			Gone          int `json:"gone"`
			GoneSinceLast int `json:"gone_since_last"`
		} `json:"counts"`
		Items []struct {
			Item          string `json:"item"`
			Tag           string `json:"tag"`
			GoneSinceLast bool   `json:"gone_since_last"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &goneRes); err != nil {
		t.Fatal(err)
	}
	if goneRes.Counts.New != 0 || goneRes.Counts.Back != 0 || goneRes.Counts.Gone != 2 || goneRes.Counts.GoneSinceLast != 1 {
		t.Fatalf("snap5 gone counts = %+v, want new=0 back=0 gone=2 gone_since_last=1", goneRes.Counts)
	}
	if len(goneRes.Items) != 2 || goneRes.Items[0].Item != "partner.northwind.example" || !goneRes.Items[0].GoneSinceLast || goneRes.Items[1].Item != "legacy-api.northwind.example" || goneRes.Items[1].GoneSinceLast {
		t.Fatalf("gone items order/flags unexpected: %+v", goneRes.Items)
	}

	// Verify /asset-scans chart chain.
	sRec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/asset-scans?kind=subdomains", admin)
	if sRec.Code != http.StatusOK {
		t.Fatalf("GET /asset-scans = %d: %s", sRec.Code, sRec.Body.String())
	}
	var scansRes struct {
		Scans []struct {
			Total int `json:"total"`
			New   int `json:"new"`
			Back  int `json:"back"`
			Gone  int `json:"gone"`
		} `json:"scans"`
	}
	if err := json.Unmarshal(sRec.Body.Bytes(), &scansRes); err != nil {
		t.Fatal(err)
	}
	// Chain drops snap 3 (within 24h of snap 4): [12 Oct, 26 Oct, 23 Nov pm, 30 Dec] -> 4 points!
	if len(scansRes.Scans) != 4 {
		t.Fatalf("asset-scans chain length = %d, want 4 (%+v)", len(scansRes.Scans), scansRes.Scans)
	}

	// Bad kind/view/section -> 400.
	if bad := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/assets?kind=bogus", admin); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid kind returned %d, want 400", bad.Code)
	}
	if bad := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/assets?kind=subdomains&view=bogus", admin); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid view returned %d, want 400", bad.Code)
	}
	if bad := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/asset-changes?section=BAD!", admin); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid section returned %d, want 400", bad.Code)
	}
}

func TestFreshPictureEmptyCompletedVsErrorAndStoppedPortScan(t *testing.T) {
	ctx := openToolScanTestDB(t)

	r := buildRouter()
	adminID := uuid.New().String()
	wcID := uuid.New().String()
	compID := uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, []string{wcID, compID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, adminID)
	})
	_, _ = dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'admin')`,
		adminID, "fresh-pic-"+adminID[:8]+"@northwind.example")
	admin := &utils.AuthUser{ID: adminID, Email: "admin@northwind.example", Role: "admin", AuthMethod: "session"}

	_, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Wildcard', 'Passive', '*.northwind.example', false, 'workspace', $2)`, wcID, adminID)
	if err != nil {
		t.Fatal(err)
	}

	t1 := time.Now().UTC().Add(-48 * time.Hour)
	t2 := time.Now().UTC().Add(-2 * time.Hour)
	t3 := time.Now().UTC().Add(-1 * time.Hour)

	// Subfinder run 1: finds a & b; CTL run 1: finds b.
	_, _ = dbPool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', $3, $4)`,
		uuid.New(), wcID, "a.northwind.example\nb.northwind.example\n", t1)
	_, _ = dbPool.Exec(ctx, `INSERT INTO ctl_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', $3, $4)`,
		uuid.New(), wcID, "b.northwind.example\n", t1)
	subs, err := utils.ConsolidateSubdomains(wcID)
	if err != nil || len(subs) != 2 {
		t.Fatalf("ConsolidateSubdomains #1 = %v, err=%v", subs, err)
	}

	// Subfinder run 2 fails with error -> MUST NOT remove anything.
	_, _ = dbPool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'error', '', $3)`,
		uuid.New(), wcID, t2)
	subs, err = utils.ConsolidateSubdomains(wcID)
	if err != nil || len(subs) != 2 {
		t.Fatalf("after error run: ConsolidateSubdomains = %v, err=%v; error must change nothing", subs, err)
	}

	// Subfinder run 3 finishes with status='completed' and empty result -> empties subfinder's share (a leaves, b stays via ctl!).
	_, _ = dbPool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'completed', '', $3)`,
		uuid.New(), wcID, t3)
	subs, err = utils.ConsolidateSubdomains(wcID)
	if err != nil || len(subs) != 1 || subs[0] != "b.northwind.example" {
		t.Fatalf("after empty completed run: ConsolidateSubdomains = %v, err=%v; want [b.northwind.example]", subs, err)
	}

	// Company port scans: finished scan #1 finds s1 & s2; finished scan #2 finds s1 only (s2 is gone);
	// later stopped (cancelled) scan #3 finds s3 (adds s3 without removing s1!).
	_, err = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Company', 'Passive', 'Northwind Group', false, 'workspace', $2)`, compID, adminID)
	if err != nil {
		t.Fatal(err)
	}
	p1, p2, p3 := uuid.New(), uuid.New(), uuid.New()
	_, _ = dbPool.Exec(ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status, created_at) VALUES ($1, $2, 'success', $3)`, p1, compID, t1)
	_, _ = dbPool.Exec(ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url, hostname) VALUES
		($1, '203.0.113.10', 443, 'https', 'https://s1.northwind.example', 's1.northwind.example'),
		($1, '203.0.113.11', 443, 'https', 'https://s2.northwind.example', 's2.northwind.example')`, p1)
	_, _ = dbPool.Exec(ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status, created_at) VALUES ($1, $2, 'success', $3)`, p2, compID, t2)
	_, _ = dbPool.Exec(ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url, hostname) VALUES
		($1, '203.0.113.10', 443, 'https', 'https://s1.northwind.example', 's1.northwind.example')`, p2)
	_, _ = dbPool.Exec(ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status, created_at) VALUES ($1, $2, 'cancelled', $3)`, p3, compID, t3)
	_, _ = dbPool.Exec(ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url, hostname) VALUES
		($1, '203.0.113.12', 443, 'https', 'https://s3.northwind.example', 's3.northwind.example')`, p3)

	// Check /children (uses collectParentCandidates section 2c) -> must contain s1 and s3, NOT s2!
	cRec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+compID+"/children?type=URL", admin)
	if cRec.Code != http.StatusOK {
		t.Fatalf("GET /children = %d: %s", cRec.Code, cRec.Body.String())
	}
	body := cRec.Body.String()
	if !strings.Contains(body, "https://s1.northwind.example") || !strings.Contains(body, "https://s3.northwind.example") || strings.Contains(body, "https://s2.northwind.example") {
		t.Fatalf("company /children did not honor newest finished + later stopped port scan rule: %s", body)
	}

	// Also verify GET /asset-changes?section=subdomain-scraping BEFORE Consolidate (pre-merge detection).
	_, _ = dbPool.Exec(ctx, `UPDATE asset_snapshots SET taken_at = $1 WHERE scope_target_id = $2::uuid AND kind = 'subdomains'`, t1, wcID)
	_, _ = dbPool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES ($1, $2, 'northwind.example', 'success', $3, $4)`,
		uuid.New(), wcID, "b.northwind.example\npay-beta.northwind.example\n", time.Now().UTC())
	chRec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/asset-changes?section=subdomain-scraping", admin)
	if chRec.Code != http.StatusOK {
		t.Fatalf("GET /asset-changes = %d: %s", chRec.Code, chRec.Body.String())
	}
	var chBody struct {
		Kind   string `json:"kind"`
		Merged bool   `json:"merged"`
		New    int    `json:"new"`
		Steps  map[string]struct {
			New  int `json:"new"`
			Back int `json:"back"`
		} `json:"steps"`
	}
	_ = json.Unmarshal(chRec.Body.Bytes(), &chBody)
	if chBody.Kind != "subdomains" || chBody.Merged || chBody.New != 1 || chBody.Steps["wildcard/subdomain-scraping/subfinder"].New != 1 {
		t.Fatalf("pre-consolidate /asset-changes unexpected: %+v (raw=%s)", chBody, chRec.Body.String())
	}

	// Check getLiveWebServersCount (main.go:3627) -> count must be 2 (s1 + s3, not s2).
	cntRec := execAssetReq(t, r, http.MethodGet, "/scope-target/"+compID+"/live-web-servers-count", admin)
	if cntRec.Code != http.StatusOK {
		t.Fatalf("GET live-web-servers-count = %d: %s", cntRec.Code, cntRec.Body.String())
	}
	var cntBody struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(cntRec.Body.Bytes(), &cntBody)
	if cntBody.Count != 2 {
		t.Fatalf("live-web-servers-count = %d, want 2", cntBody.Count)
	}
}

func TestAssetHistoryTrimmedGoneNestedBackfillBundleAndScale(t *testing.T) {
	ctx := openToolScanTestDB(t)

	r := buildRouter()
	adminID := uuid.New().String()
	memberID := uuid.New().String()
	compID := uuid.New().String()
	wcID := uuid.New().String()
	urlStayID := uuid.New().String()
	urlGoneID := uuid.New().String()
	urlManualID := uuid.New().String()
	urlSecretID := uuid.New().String()
	backfillID := uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`,
			[]string{urlStayID, urlGoneID, urlManualID, urlSecretID, wcID, compID, backfillID})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1::uuid[])`, []string{adminID, memberID})
	})
	_, _ = dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES
		($1, $2, 'h', 'admin'), ($3, $4, 'h', 'member')`,
		adminID, "adm-"+adminID[:8]+"@northwind.example", memberID, "mem-"+memberID[:8]+"@northwind.example")
	admin := &utils.AuthUser{ID: adminID, Email: "adm@northwind.example", Role: "admin", AuthMethod: "session", CSRFToken: "csrf-tok"}
	member := &utils.AuthUser{ID: memberID, Email: "mem@northwind.example", Role: "member", AuthMethod: "session"}

	// 1. Trimmed root domain: leaves list, NOT under Gone, tagged Back (with removed_at) when found again!
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Company', 'Passive', 'Northwind Group', false, 'workspace', $2)`, compID, adminID)
	t1 := time.Now().UTC().Add(-72 * time.Hour)
	t2 := time.Now().UTC().Add(-24 * time.Hour)
	_, _ = dbPool.Exec(ctx, `INSERT INTO ctl_company_scans (scan_id, scope_target_id, company_name, status, result, created_at)
		VALUES ($1, $2, 'Northwind Group', 'success', $3, $4)`, uuid.New(), compID, "northwind.example\nnoise.example\n", t1)
	if _, err := utils.ConsolidateCompanyDomains(compID); err != nil {
		t.Fatal(err)
	}
	// Backdate snapshot 1 to 72h ago so the next scan is >24h later.
	_, _ = dbPool.Exec(ctx, `UPDATE asset_snapshots SET taken_at = $1 WHERE scope_target_id = $2::uuid AND kind = 'root_domains'`, t1, compID)

	if err := utils.TrimCompanyDomains(ctx, compID, func() error {
		_, err := utils.DeleteCTLCompanyDomainFromTool(compID, "noise.example")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Trimmed domain must NOT appear under Gone.
	gRec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+compID+"/assets?kind=root_domains&view=gone", admin)
	if strings.Contains(gRec.Body.String(), "noise.example") {
		t.Fatalf("trimmed root domain appeared under Gone: %s", gRec.Body.String())
	}
	// Later scan finds noise.example again -> must be Back (never New) with removed_at!
	_, _ = dbPool.Exec(ctx, `INSERT INTO ctl_company_scans (scan_id, scope_target_id, company_name, status, result, created_at)
		VALUES ($1, $2, 'Northwind Group', 'success', $3, $4)`, uuid.New(), compID, "northwind.example\nnoise.example\n", t2)
	if _, err := utils.ConsolidateCompanyDomains(compID); err != nil {
		t.Fatal(err)
	}
	nRec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+compID+"/assets?kind=root_domains&view=new", admin)
	var newDomRes struct {
		Items []struct {
			Item      string     `json:"item"`
			Tag       string     `json:"tag"`
			RemovedAt *time.Time `json:"removed_at"`
		} `json:"items"`
	}
	_ = json.Unmarshal(nRec.Body.Bytes(), &newDomRes)
	if len(newDomRes.Items) != 1 || newDomRes.Items[0].Item != "noise.example" || newDomRes.Items[0].Tag != "back" || newDomRes.Items[0].RemovedAt == nil {
		t.Fatalf("returned trimmed domain want tag=back with removed_at, got: %s", nRec.Body.String())
	}

	// 2. Gone nested target + manual child + restricted target privacy.
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, parent_id) VALUES
		($1, 'Wildcard', 'Passive', '*.northwind.example', false, 'workspace', $6, NULL),
		($2, 'URL', 'Passive', 'https://shop.northwind.example', false, 'workspace', $6, $1),
		($3, 'URL', 'Passive', 'https://legacy.northwind.example', false, 'workspace', $6, $1),
		($4, 'URL', 'Passive', 'https://hand-added.northwind.example', false, 'workspace', $6, $1),
		($5, 'URL', 'Passive', 'https://secret.northwind.example', false, 'restricted', $6, $1)`,
		wcID, urlStayID, urlGoneID, urlManualID, urlSecretID, adminID)

	// Record web_servers snapshots: snap 1 had shop, legacy, secret; snap 2 (2 days later) has shop and secret only (legacy is gone!).
	// Note: hand-added was NEVER in any snapshot (added by hand), so it must still count!
	tx, _ := dbPool.Begin(ctx)
	_, _, _ = utils.RecordAssetSnapshotTx(ctx, tx, wcID, utils.AssetKindWebServers, []utils.AssetSnapshotEntry{
		{Item: "https://shop.northwind.example", Label: "https://shop.northwind.example", FoundBy: []string{"httpx"}},
		{Item: "https://legacy.northwind.example", Label: "https://legacy.northwind.example", FoundBy: []string{"httpx"}},
		{Item: "https://secret.northwind.example", Label: "https://secret.northwind.example", FoundBy: []string{"httpx"}},
	}, t1, t1)
	_, _, _ = utils.RecordAssetSnapshotTx(ctx, tx, wcID, utils.AssetKindWebServers, []utils.AssetSnapshotEntry{
		{Item: "https://shop.northwind.example", Label: "https://shop.northwind.example", FoundBy: []string{"httpx"}},
		{Item: "https://secret.northwind.example", Label: "https://secret.northwind.example", FoundBy: []string{"httpx"}},
	}, t2, t2)
	_ = tx.Commit(ctx)
	_, _ = dbPool.Exec(ctx, `INSERT INTO target_urls (scope_target_id, url, no_longer_live) VALUES
		($1, 'https://shop.northwind.example', false),
		($1, 'https://secret.northwind.example', false),
		($1, 'https://legacy.northwind.example', true)`, wcID)

	// Admin sees shop + hand-added + secret counted (found=3), legacy gone (gone=1).
	prog, err := utils.ComputeTargetProgress(ctx, wcID, admin)
	if err != nil {
		t.Fatal(err)
	}
	var urlNested *utils.NestedProgress
	for _, l := range prog.Lessons {
		if l.Path == "url-workflow" {
			urlNested = l.Nested
		}
	}
	if urlNested == nil || urlNested.Found != 3 || urlNested.Gone != 1 {
		t.Fatalf("expected nested found=3 (shop+hand-added+secret) gone=1 (legacy), got %+v", urlNested)
	}

	// Non-admin member calling GET /assets must NEVER receive target_id or percent for restricted secret.northwind.example!
	mRec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/assets?kind=web_servers&view=now", member)
	if mRec.Code != http.StatusOK {
		t.Fatalf("member GET /assets = %d: %s", mRec.Code, mRec.Body.String())
	}
	if strings.Contains(mRec.Body.String(), urlSecretID) {
		t.Fatalf("member /assets leaked restricted target_id %s: %s", urlSecretID, mRec.Body.String())
	}

	// 3. Backfill idempotency (run twice) + v2 bundle export/import does not clobber existing history.
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Wildcard', 'Passive', '*.legacy-backfill.example', false, 'workspace', $2)`, backfillID, adminID)
	_, _ = dbPool.Exec(ctx, `INSERT INTO consolidated_subdomains (scope_target_id, subdomain, created_at) VALUES
		($1, 'one.legacy-backfill.example', $2), ($1, 'two.legacy-backfill.example', $2)`, backfillID, t1)
	if err := utils.BackfillAssetHistorySync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := utils.BackfillAssetHistorySync(ctx); err != nil {
		t.Fatal(err)
	}
	var snapCount int
	_ = dbPool.QueryRow(ctx, `SELECT COUNT(*)::int FROM asset_snapshots WHERE scope_target_id = $1::uuid`, backfillID).Scan(&snapCount)
	if snapCount != 1 {
		t.Fatalf("backfill run twice produced %d snapshots, want 1", snapCount)
	}

	// Export v2 bundle for backfillID, then add snapshot #2 locally, then re-import the old bundle ->
	// existing history on backfillID must be preserved (still 2 snapshots, not overwritten!).
	var gzBuf bytes.Buffer
	expReq := httptest.NewRequest(http.MethodPost, "/api/database-export", strings.NewReader(`{"scope_target_ids":["`+backfillID+`"]}`))
	expReq.Header.Set("Content-Type", "application/json")
	expReq.Header.Set("X-CSRF-Token", admin.CSRFToken)
	expReq = expReq.WithContext(utils.WithAuthUser(expReq.Context(), admin))
	expRec := httptest.NewRecorder()
	r.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export returned %d: %s", expRec.Code, expRec.Body.String())
	}
	gzBuf.Write(expRec.Body.Bytes())
	gzr, err := gzip.NewReader(&gzBuf)
	if err != nil {
		t.Fatal(err)
	}
	var rawJSON bytes.Buffer
	_, _ = rawJSON.ReadFrom(gzr)
	_ = gzr.Close()

	// Add snapshot #2 locally before re-importing old snapshot #1 bundle.
	tx2, _ := dbPool.Begin(ctx)
	_, _, _ = utils.RecordAssetSnapshotTx(ctx, tx2, backfillID, utils.AssetKindSubdomains, []utils.AssetSnapshotEntry{
		{Item: "one.legacy-backfill.example", Label: "one.legacy-backfill.example", FoundBy: []string{"subfinder"}},
		{Item: "three.legacy-backfill.example", Label: "three.legacy-backfill.example", FoundBy: []string{"subfinder"}},
	}, t2, t2)
	_ = tx2.Commit(ctx)

	if _, _, _, _, _, err := utils.ImportBundleStreamForTest(ctx, bytes.NewReader(rawJSON.Bytes())); err != nil {
		t.Fatalf("re-import bundle: %v", err)
	}
	_ = dbPool.QueryRow(ctx, `SELECT COUNT(*)::int FROM asset_snapshots WHERE scope_target_id = $1::uuid`, backfillID).Scan(&snapCount)
	if snapCount != 2 {
		t.Fatalf("re-import altered existing snapshot count: got %d, want 2", snapCount)
	}
}

func TestAssetHistoryScale50000SubdomainsAndProgressQueryCount(t *testing.T) {
	ctx := openToolScanTestDB(t)

	r := buildRouter()
	adminID := uuid.New().String()
	wcID := uuid.New().String()
	parent1 := uuid.New().String()
	parent50 := uuid.New().String()
	var childIDs []string
	t.Cleanup(func() {
		all := append([]string{}, childIDs...)
		all = append(all, wcID, parent1, parent50)
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1::uuid[])`, all)
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = $1`, adminID)
	})
	_, _ = dbPool.Exec(ctx, `INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', 'admin')`,
		adminID, "scale-"+adminID[:8]+"@northwind.example")
	admin := &utils.AuthUser{ID: adminID, Email: "scale@northwind.example", Role: "admin", AuthMethod: "session"}

	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, 'Wildcard', 'Passive', '*.scale-northwind.example', false, 'workspace', $2)`, wcID, adminID)

	// Build 50,000 subdomains in one subfinder scan and run ConsolidateSubdomains + paginated GET /assets.
	var sb strings.Builder
	sb.Grow(50000 * 32)
	for i := 0; i < 50000; i++ {
		fmt.Fprintf(&sb, "h%05d.scale-northwind.example\n", i)
	}
	_, err := dbPool.Exec(ctx, `INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result) VALUES ($1, $2, 'scale-northwind.example', 'success', $3)`,
		uuid.New(), wcID, sb.String())
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	subs, err := utils.ConsolidateSubdomains(wcID)
	if err != nil {
		t.Fatalf("ConsolidateSubdomains(50000): %v", err)
	}
	if len(subs) != 50000 {
		t.Fatalf("got %d subdomains, want 50000", len(subs))
	}
	rec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/assets?kind=subdomains&view=now&q=h4999&limit=50&offset=0", admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /assets(50000) = %d: %s", rec.Code, rec.Body.String())
	}
	var listRes struct {
		Total int `json:"total"`
		Items []struct {
			Item string `json:"item"`
		} `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listRes)
	if listRes.Total != 10 || len(listRes.Items) != 10 {
		t.Fatalf("filtered 50k list total=%d items=%d, want 10/10", listRes.Total, len(listRes.Items))
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("50,000 subdomains Consolidate + /assets took %v (too slow)", elapsed)
	}

	// Verify /progress runs the EXACT same number of queries for 1 child target vs 50 child targets!
	_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Wildcard', 'Passive', '*.one-child.example', false, 'workspace', $3),
		($2, 'Wildcard', 'Passive', '*.fifty-child.example', false, 'workspace', $3)`, parent1, parent50, adminID)

	addChild := func(pid string, idx int) {
		cid := uuid.New().String()
		childIDs = append(childIDs, cid)
		u := fmt.Sprintf("https://app%02d.northwind.example", idx)
		_, _ = dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by, parent_id)
			VALUES ($1, 'URL', 'Passive', $2, false, 'workspace', $3, $4)`, cid, u, adminID, pid)
		_, _ = dbPool.Exec(ctx, `INSERT INTO target_urls (scope_target_id, url, no_longer_live) VALUES ($1, $2, false)`, pid, u)
	}
	addChild(parent1, 1)
	for i := 1; i <= 50; i++ {
		addChild(parent50, i)
	}
	_ = utils.RecordWebServersSnapshot(ctx, parent1, "Wildcard", time.Now().UTC())
	_ = utils.RecordWebServersSnapshot(ctx, parent50, "Wildcard", time.Now().UTC())

	countQueries := func(pid string) int {
		n := 0
		utils.SetProgressQueryHookForTests(func(string) { n++ })
		defer utils.SetProgressQueryHookForTests(nil)
		if _, err := utils.ComputeTargetProgress(ctx, pid, admin); err != nil {
			t.Fatal(err)
		}
		return n
	}
	q1 := countQueries(parent1)
	q50 := countQueries(parent50)
	if q1 != q50 {
		t.Fatalf("/progress query count grew with child targets: 1 child=%d queries, 50 children=%d queries", q1, q50)
	}
}

// An own tool can run while somebody consolidates. What it finds counts from its end, so the lesson
// shows it before the next Consolidate.
func TestOwnToolThatEndsAfterConsolidateShowsItsNewFinds(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	wcID := uuid.New().String()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, wcID)
	})
	exec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility) VALUES ($1, 'Wildcard', 'Passive', '*.northwind.example', false, 'workspace')`, wcID)
	exec(`INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at) VALUES (gen_random_uuid(), $1, 'northwind.example', 'success', 'www.northwind.example', now() - interval '20 days')`, wcID)
	if _, err := utils.ConsolidateSubdomains(wcID); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE asset_snapshots SET taken_at = now() - interval '20 days' WHERE scope_target_id = $1`, wcID)
	exec(`UPDATE subfinder_scans SET finished_at = now() - interval '20 days' WHERE scope_target_id = $1`, wcID)

	// It started an hour ago, somebody consolidated half an hour ago, and it ended just now.
	exec(`INSERT INTO asset_snapshots (scope_target_id, kind, number, taken_at, total) VALUES ($1, 'subdomains', 2, now() - interval '30 minutes', 1)`, wcID)
	runID := uuid.New().String()
	exec(`INSERT INTO custom_tool_runs (scan_id, scope_target_id, tool_slug, tool_name, tool_version, step_key, image, command, gives, status, created_at, finished_at)
		VALUES ($1, $2, 'my-finder', 'My finder', 1, 'x', 'x', '[]', 'subdomains', 'success', now() - interval '1 hour', now())`, runID, wcID)
	exec(`INSERT INTO custom_tool_items (scan_id, scope_target_id, value) VALUES ($1, $2, 'pay-beta.northwind.example')`, runID, wcID)

	admin := &utils.AuthUser{ID: uuid.New().String(), Email: "admin@northwind.example", Role: "admin", AuthMethod: "session"}
	rec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+wcID+"/asset-changes?section=consolidate-round-1", admin)
	var res struct {
		Steps map[string]struct {
			New int `json:"new"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %v: %s", rec.Code, err, rec.Body.String())
	}
	if res.Steps["wildcard/consolidate-round-1/consolidate"].New != 1 {
		t.Errorf("the own tool found a name after the last Consolidate, but the Consolidate step doesn't say so: %s", rec.Body.String())
	}
}

// Large companies often reach the time limit of the port scan. Its servers are there, so they belong
// in the history, and the ones it didn't get to are not gone.
func TestStoppedPortScanAddsItsServersToTheHistory(t *testing.T) {
	ctx := openToolScanTestDB(t)
	coID := uuid.New().String()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, coID)
	})
	exec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility) VALUES ($1, 'Company', 'Passive', 'Northwind Group', false, 'workspace')`, coID)
	scan := func(status, age string, urls ...string) {
		t.Helper()
		id := uuid.New().String()
		exec(`INSERT INTO ip_port_scans (scan_id, scope_target_id, status, created_at) VALUES ($1, $2, $3, now() - $4::interval)`, id, coID, status, age)
		for i, u := range urls {
			exec(`INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES ($1, $2, 443, 'https', $3)`, id, fmt.Sprintf("203.0.113.%d", i+1), u)
		}
		if err := utils.RecordWebServersSnapshot(ctx, coID, "Company", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	scan("success", "20 days", "https://203.0.113.1", "https://203.0.113.2")
	exec(`UPDATE asset_snapshots SET taken_at = now() - interval '20 days' WHERE scope_target_id = $1`, coID)
	scan("cancelled", "1 minute", "https://203.0.113.9")

	var now, gone int
	if err := dbPool.QueryRow(ctx, `SELECT COUNT(*) FILTER (WHERE to_number IS NULL), COUNT(*) FILTER (WHERE to_number IS NOT NULL)
		FROM asset_history WHERE scope_target_id = $1 AND kind = 'web_servers'`, coID).Scan(&now, &gone); err != nil {
		t.Fatal(err)
	}
	if now != 3 || gone != 0 {
		t.Errorf("after a stopped scan %d servers are there and %d gone, want 3 and 0", now, gone)
	}
}

// The list knows which tool found what, so a lesson still shows its new finds after they are in the
// list. Port scans are in it right away: without this nobody would hear of a new web server.
func TestLessonShowsNewFindsThatAreInTheListAlready(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	admin := &utils.AuthUser{ID: uuid.New().String(), Email: "admin@northwind.example", Role: "admin", AuthMethod: "session"}
	coID, wcID := uuid.New().String(), uuid.New().String()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1)`, []string{coID, wcID})
	})
	exec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility) VALUES
		($1, 'Company', 'Passive', 'Northwind Group', false, 'workspace'), ($2, 'Wildcard', 'Passive', '*.northwind.example', false, 'workspace')`, coID, wcID)

	portScan := func(age string, hosts ...int) {
		t.Helper()
		id := uuid.New().String()
		exec(`INSERT INTO ip_port_scans (scan_id, scope_target_id, status, created_at) VALUES ($1, $2, 'success', now() - $3::interval)`, id, coID, age)
		for _, h := range hosts {
			ip := fmt.Sprintf("203.0.113.%d", h)
			exec(`INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES ($1, $2, 443, 'https', $3)`, id, ip, "https://"+ip)
		}
		if err := utils.RecordWebServersSnapshot(ctx, coID, "Company", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE asset_snapshots SET taken_at = now() - $2::interval WHERE scope_target_id = $1 AND number = (SELECT MAX(number) FROM asset_snapshots WHERE scope_target_id = $1)`, coID, age)
	}
	portScan("20 days", 1, 2)
	portScan("1 minute", 2, 3, 4)

	subfinder := func(age, names string) {
		t.Helper()
		exec(`INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at, finished_at)
			VALUES (gen_random_uuid(), $1, 'northwind.example', 'success', $2, now() - $3::interval, now() - $3::interval)`, wcID, names, age)
		if _, err := utils.ConsolidateSubdomains(wcID); err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE asset_snapshots SET taken_at = now() - $2::interval WHERE scope_target_id = $1 AND number = (SELECT MAX(number) FROM asset_snapshots WHERE scope_target_id = $1)`, wcID, age)
	}
	subfinder("20 days", "www.northwind.example")
	subfinder("1 minute", "www.northwind.example\npay-beta.northwind.example")

	for _, tc := range []struct {
		target, section, step string
		news                  int
	}{
		{coID, "live-web-servers", "company/live-web-servers/ip-port", 2},
		{wcID, "subdomain-scraping", "wildcard/subdomain-scraping/subfinder", 1},
	} {
		rec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+tc.target+"/asset-changes?section="+tc.section, admin)
		var res struct {
			Merged bool `json:"merged"`
			New    int  `json:"new"`
			Steps  map[string]struct {
				New int `json:"new"`
			} `json:"steps"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %v: %s", tc.section, rec.Code, err, rec.Body.String())
		}
		if !res.Merged || res.New != tc.news || res.Steps[tc.step].New != tc.news {
			t.Errorf("%s: want %d new, in the list and on the step: %s", tc.section, tc.news, rec.Body.String())
		}
	}
}

// The first scan that finds something is the starting point. Nothing in it is new, no matter how many
// steps it took or how many empty scans came before it. From the next session on, only what the previous
// session didn't have is new.
func TestFirstSessionIsTheStartingPointAndMarksNothing(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	admin := &utils.AuthUser{ID: uuid.New().String(), Email: "admin@northwind.example", Role: "admin", AuthMethod: "session"}
	id := uuid.New().String()
	t.Cleanup(func() { _, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, id) })
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility)
		VALUES ($1, 'Company', 'Passive', 'Northwind Group', false, 'workspace')`, id); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(-30 * 24 * time.Hour)
	for _, step := range []struct {
		name     string
		after    time.Duration
		hosts    []string
		news     int
		sessions int
	}{
		{"an empty scan", 0, nil, 0, 1},
		{"ten hours later the first servers", 10 * time.Hour, []string{"a", "b"}, 0, 1},
		{"two hours later one more, still the same session", 12 * time.Hour, []string{"a", "b", "c"}, 0, 1},
		{"next evening, 23 hours after that, one more", 35 * time.Hour, []string{"a", "b", "c", "d"}, 1, 2},
		{"an hour later one more", 36 * time.Hour, []string{"a", "b", "c", "d", "e"}, 2, 2},
		{"next evening nothing changed", 58 * time.Hour, []string{"a", "b", "c", "d", "e"}, 0, 3},
	} {
		at := start.Add(step.after)
		var entries []utils.AssetSnapshotEntry
		for _, h := range step.hosts {
			u := "https://" + h + ".northwind.example"
			entries = append(entries, utils.AssetSnapshotEntry{Item: u, Label: u, FoundBy: []string{"ip_port_scan"}})
		}
		tx, err := dbPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := utils.RecordAssetSnapshotTx(ctx, tx, id, utils.AssetKindWebServers, entries, at, at); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}

		var list struct {
			Counts struct{ New, Back int } `json:"counts"`
		}
		var scans struct {
			Scans []struct{ New int } `json:"scans"`
		}
		for path, into := range map[string]any{"/assets?kind=web_servers&view=now": &list, "/asset-scans?kind=web_servers": &scans} {
			rec := execAssetReq(t, r, http.MethodGet, "/scopetarget/"+id+path, admin)
			if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("%s: %s: %d %v: %s", step.name, path, rec.Code, err, rec.Body.String())
			}
		}
		if list.Counts.New != step.news || list.Counts.Back != 0 {
			t.Errorf("%s: %d new and %d back, want %d and 0", step.name, list.Counts.New, list.Counts.Back, step.news)
		}
		if len(scans.Scans) != step.sessions || scans.Scans[len(scans.Scans)-1].New != step.news {
			t.Errorf("%s: the chart shows %+v, want %d bars, the last with %d new", step.name, scans.Scans, step.sessions, step.news)
		}
	}
}

// The target list shows a percentage next to every target. It is the same number the target's own page
// shows, and nobody learns about a target they can't open.
func TestPercentagesOfAllTargetsMatchTheirPagesAndHideRestrictedOnes(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	ownerID, memberID := uuid.New().String(), uuid.New().String()
	open, secret := uuid.New().String(), uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = ANY($1)`, []string{open, secret})
		_, _ = dbPool.Exec(ctx, `DELETE FROM users WHERE id = ANY($1)`, []string{ownerID, memberID})
	})
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
	}
	for id, role := range map[string]string{ownerID: "admin", memberID: "member"} {
		exec(`INSERT INTO users (id, email, password_hash, role) VALUES ($1, $2, 'h', $3)`, id, id[:8]+"@northwind.example", role)
	}
	exec(`INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by) VALUES
		($1, 'Wildcard', 'Passive', '*.pct.northwind.example', false, 'workspace', $3), ($2, 'Wildcard', 'Passive', '*.secret.northwind.example', false, 'restricted', $3)`, open, secret, ownerID)
	exec(`INSERT INTO subfinder_scans (scan_id, scope_target_id, domain, status, result, created_at, finished_at)
		VALUES (gen_random_uuid(), $1, 'pct.northwind.example', 'success', 'www.pct.northwind.example', now(), now())`, open)

	get := func(user *utils.AuthUser, path string, into any) {
		t.Helper()
		rec := execAssetReq(t, r, http.MethodGet, path, user)
		if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %v: %s", path, rec.Code, err, rec.Body.String())
		}
	}
	owner := &utils.AuthUser{ID: ownerID, Role: "admin", AuthMethod: "session"}
	member := &utils.AuthUser{ID: memberID, Role: "member", AuthMethod: "session"}
	var all, theirs struct {
		Percent map[string]int `json:"percent"`
	}
	var page struct {
		Percent int `json:"percent"`
	}
	get(owner, "/scope-target-percentages", &all)
	get(member, "/scope-target-percentages", &theirs)
	get(owner, "/scopetarget/"+open+"/progress", &page)

	if page.Percent == 0 || all.Percent[open] != page.Percent {
		t.Errorf("the list says %d%%, the target's page %d%%", all.Percent[open], page.Percent)
	}
	if n, there := all.Percent[secret]; !there || n != 0 {
		t.Errorf("a target without any scan has to be in the list with 0%%: %v", all.Percent)
	}
	if _, there := theirs.Percent[secret]; there || theirs.Percent[open] != page.Percent {
		t.Errorf("a member sees %v, want the open target only", theirs.Percent)
	}
}
