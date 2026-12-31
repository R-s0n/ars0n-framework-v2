package utils

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func TestInvestigateRunCancelOldRunAndAttackSurfaceParityDB(t *testing.T) {
	ctx := companyTestDB(t)

	prevBootstrap := ianaRDAPBootstrapURL
	prevRetry := rdapRetryWait
	prevAllowed := rdapTestAllowedHosts
	prevRDAPTr := rdapTestTransport
	prevVisitTr := investigateVisitTransportOverride
	prevASN := investigateASNBaseOverride
	prevIPs := lookupDomainIPs
	prevNS := lookupDomainNS
	t.Cleanup(func() {
		ianaRDAPBootstrapURL = prevBootstrap
		rdapRetryWait = prevRetry
		rdapTestAllowedHosts = prevAllowed
		rdapTestTransport = prevRDAPTr
		investigateVisitTransportOverride = prevVisitTr
		investigateASNBaseOverride = prevASN
		lookupDomainIPs = prevIPs
		lookupDomainNS = prevNS
		resetRDAPBootstrapCache()
	})
	rdapRetryWait = 5 * time.Millisecond
	resetRDAPBootstrapCache()

	// Mock RDAP registry & IANA bootstrap. It limits us on the confirmed domain at first, and always on
	// busy.example.
	var northwindAsked atomic.Int32
	regSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		switch r.URL.Path {
		case "/domain/busy.example":
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/domain/northwind.example":
			if northwindAsked.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = io.WriteString(w, `{
				"events":[{"eventAction":"registration","eventDate":"2004-05-01T00:00:00Z"}],
				"entities":[
					{"roles":["registrant"],"vcardArray":["vcard",[["org",{},"text","NWT Holdings, Inc."]]]},
					{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}
				]
			}`)
		case "/domain/other-shop.example":
			_, _ = io.WriteString(w, `{
				"events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"}],
				"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["org",{},"text","Other Shop LLC"]]]}]
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer regSrv.Close()

	bootSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"services":[[["example"],[%q]]]}`, regSrv.URL)
	}))
	defer bootSrv.Close()

	asnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"asn":"AS64512","org":"Northwind Net"}`)
	}))
	defer asnSrv.Close()

	siteSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Northwind-HTTP/1.0")
		_, _ = io.WriteString(w, `<html><title>Northwind Home</title><body>Welcome to Northwind Traders</body></html>`)
	}))
	defer siteSrv.Close()

	regU, _ := url.Parse(regSrv.URL)
	ianaRDAPBootstrapURL = bootSrv.URL + "/dns.json"
	rdapTestAllowedHosts = map[string]bool{regU.Host: true}
	rdapTestTransport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	investigateASNBaseOverride = func(provider, ip string) string {
		if provider == "ipapi" {
			return asnSrv.URL + "/" + ip
		}
		return ""
	}
	lookupDomainIPs = func(_ context.Context, domain string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("198.51.100.10")}}, nil
	}
	lookupDomainNS = func(_ context.Context, domain string) ([]*net.NS, error) {
		return []*net.NS{{Host: "ns1.northwind.example."}}, nil
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	investigateVisitTransportOverride = func() http.RoundTripper {
		return &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, siteSrv.Listener.Addr().String())
			},
		}
	}

	target := companyTestTarget(t, ctx)
	companyMustExec(t, ctx, `UPDATE scope_targets SET scope_target = 'Northwind' WHERE id = $1`, target)
	companyMustExec(t, ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES
		($1, 'northwind.example', 'ctl_company'),
		($1, 'other-shop.example', 'shodan_company')`, target)
	companyMustExec(t, ctx, `INSERT INTO ctl_company_scans (scan_id, scope_target_id, company_name, status, result, certificates) VALUES
		($1, $2, 'Northwind', 'success', $3, $4::jsonb)`,
		uuid.New(), target,
		"vpn.northwind.example\ndev.northwind.example\nwww.northwind.example\n",
		`{"northwind.example":[{"org":"Northwind Traders Co., Inc.","first":"2015-01-01","last":"2026-08-01","count":3}]}`)
	companyMustExec(t, ctx, `INSERT INTO shodan_company_scans (scan_id, scope_target_id, company_name, status, result) VALUES
		($1, $2, 'Northwind', 'success', $3)`,
		uuid.New(), target,
		`{"domains":["other-shop.example"],"found":{"other-shop.example":[{"how":"words","matched":"Northwind mentioned"}]},"meta":{"total":1}}`)

	// 1. Pre-first-run wildcard-candidates answers with suggestions and unchecked domains.
	getCandidates := func(targetID string) (int, map[string]any) {
		t.Helper()
		w := httptest.NewRecorder()
		req := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/scopetarget/"+targetID+"/wildcard-candidates", nil), map[string]string{"id": targetID})
		HandleGetWildcardCandidates(w, req)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	code, pre := getCandidates(target)
	if code != http.StatusOK {
		t.Fatalf("pre-run wildcard-candidates status=%d", code)
	}
	if suggs, ok := pre["suggestions"].([]any); !ok || len(suggs) != 1 {
		t.Errorf("expected 1 CTL suggestion before first run, got %+v", pre["suggestions"])
	}
	if pre["needs_certificate_search"] != false {
		t.Errorf("expected needs_certificate_search=false when certificates jsonb is stored")
	}

	// A certificate search that found nothing is done too: the page does not ask for it again.
	companyMustExec(t, ctx, `UPDATE ctl_company_scans SET certificates = '{}'::jsonb WHERE scope_target_id = $1`, target)
	if _, body := getCandidates(target); body["needs_certificate_search"] != false {
		t.Errorf("needs_certificate_search after an empty search = %v, want false", body["needs_certificate_search"])
	}
	companyMustExec(t, ctx, `UPDATE ctl_company_scans SET certificates = NULL WHERE scope_target_id = $1`, target)
	if _, body := getCandidates(target); body["needs_certificate_search"] != true {
		t.Errorf("needs_certificate_search for a search from before this version = %v, want true", body["needs_certificate_search"])
	}
	companyMustExec(t, ctx, `UPDATE ctl_company_scans SET certificates = $2::jsonb WHERE scope_target_id = $1`, target,
		`{"northwind.example":[{"org":"Northwind Traders Co., Inc.","first":"2015-01-01","last":"2026-08-01","count":3}]}`)

	// 2. Non-Company target returns 400 on wildcard-candidates.
	wcID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1, 'Wildcard', 'Passive', '*.northwind.example', false)`, wcID)
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, wcID) })
	if wcCode, _ := getCandidates(wcID); wcCode != http.StatusBadRequest {
		t.Errorf("non-Company target status = %d, want 400", wcCode)
	}

	// 3. POST /investigate/run rejects invalid confirmed_domain with 400.
	badReq := httptest.NewRequest(http.MethodPost, "/investigate/run", bytes.NewBufferString(`{"scope_target_id":"`+target+`","confirmed_domain":"co.uk"}`))
	badRec := httptest.NewRecorder()
	RunInvestigateScan(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Errorf("invalid confirmed_domain status = %d, want 400", badRec.Code)
	}

	// 4. Full ExecuteInvestigateScan stores confirmed, records, visit, and legacy fields.
	scanID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO investigate_scans (scan_id, scope_target_id, status, confirmed) VALUES ($1, $2, 'pending', '{"domain":"northwind.example","by_user":true}'::jsonb)`, scanID, target)
	ExecuteInvestigateScan(scanID, target)

	code, post := getCandidates(target)
	if code != http.StatusOK {
		t.Fatalf("post-run wildcard-candidates status=%d", code)
	}
	counts := post["counts"].(map[string]any)
	if int(counts["theirs"].(float64)) != 1 || int(counts["other"].(float64)) != 1 || int(counts["all"].(float64)) != 2 {
		t.Errorf("post-run counts = %+v, want theirs=1 other=1 all=2", counts)
	}
	// The refused lookup of the confirmed domain was read during the visits, and its owner is saved.
	var savedConfirmed InvestigateConfirmed
	var rawSaved []byte
	if err := dbPool.QueryRow(ctx, `SELECT confirmed FROM investigate_scans WHERE scan_id = $1`, scanID).Scan(&rawSaved); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawSaved, &savedConfirmed); err != nil || savedConfirmed.Owner != "NWT Holdings, Inc." || savedConfirmed.Since != "2004-05-01" || !savedConfirmed.ByUser {
		t.Errorf("confirmed = %s (%v), want the owner that was read late", rawSaved, err)
	}
	if run := post["run"].(map[string]any); run["records_missing"] != 0.0 || northwindAsked.Load() != 2 {
		t.Errorf("records_missing = %v after %d lookups, want 0 after 2", run["records_missing"], northwindAsked.Load())
	}
	// Verify existing Wildcard target ID is linked on northwind.example.
	doms := post["domains"].([]any)
	foundLinked := false
	for _, raw := range doms {
		m := raw.(map[string]any)
		if m["domain"] == "northwind.example" && m["target_id"] == wcID {
			foundLinked = true
		}
	}
	if !foundLinked {
		t.Errorf("expected northwind.example target_id=%s in %+v", wcID, doms)
	}

	// 5. Shodan domain deletion removes both domains entry and found entry.
	deleted, err := DeleteShodanCompanyDomainFromTool(target, "other-shop.example")
	if err != nil || !deleted {
		t.Fatalf("DeleteShodanCompanyDomainFromTool: deleted=%v err=%v", deleted, err)
	}
	var shodanAfter string
	if err := dbPool.QueryRow(ctx, `SELECT result FROM shodan_company_scans WHERE scope_target_id = $1 ORDER BY created_at DESC LIMIT 1`, target).Scan(&shodanAfter); err != nil {
		t.Fatal(err)
	}
	var shodanObj struct {
		Domains []string                       `json:"domains"`
		Found   map[string][]ShodanFoundReason `json:"found"`
	}
	if err := json.Unmarshal([]byte(shodanAfter), &shodanObj); err != nil {
		t.Fatal(err)
	}
	if len(shodanObj.Domains) != 0 || len(shodanObj.Found) != 0 {
		t.Errorf("expected empty shodan domains and found after delete, got %+v", shodanObj)
	}

	// 6. Cancel keeps partial results collected so far.
	cancelTarget := companyTestTarget(t, ctx)
	for i := 0; i < 6; i++ {
		companyMustExec(t, ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, $2, 'ctl_company')`, cancelTarget, fmt.Sprintf("cancel-%d.example", i))
	}
	cancelScanID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO investigate_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'pending')`, cancelScanID, cancelTarget)
	var visited atomic.Int32
	slowSiteSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if visited.Add(1) == 1 {
			_, _ = io.WriteString(w, "<html><title>Fast</title></html>")
			return
		}
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(w, "<html><title>Slow</title></html>")
	}))
	defer slowSiteSrv.Close()
	investigateVisitTransportOverride = func() http.RoundTripper {
		return &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, slowSiteSrv.Listener.Addr().String())
			},
		}
	}
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		ExecuteInvestigateScan(cancelScanID, cancelTarget)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for visited.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	_, _, _ = CancelScan(ctx, nil, "investigate", cancelScanID, "127.0.0.1", CancelOptions{})
	<-doneCh
	var cancelStatus, cancelResult string
	if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(result, '') FROM investigate_scans WHERE scan_id = $1`, cancelScanID).Scan(&cancelStatus, &cancelResult); err != nil {
		t.Fatal(err)
	}
	if cancelStatus != "cancelled" {
		t.Errorf("cancel status = %q, want cancelled", cancelStatus)
	}
	var partial []InvestigateResult
	if err := json.Unmarshal([]byte(cancelResult), &partial); err != nil || len(partial) != 6 {
		t.Errorf("a cancelled run keeps the public records of all 6 domains, got status=%s result=%s", cancelStatus, cancelResult)
	}
	for _, res := range partial {
		if res.Records == nil {
			t.Errorf("%s lost its public records on cancel", res.Domain)
		}
	}

	// A run that only waits for a registrar can be stopped, and keeps what it has.
	waitTarget, waitScanID := companyTestTarget(t, ctx), uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'busy.example', 'ctl_company')`, waitTarget)
	companyMustExec(t, ctx, `INSERT INTO investigate_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'pending')`, waitScanID, waitTarget)
	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		ExecuteInvestigateScan(waitScanID, waitTarget)
	}()
	var label string
	for end := time.Now().Add(10 * time.Second); label != "Owners" && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		_ = dbPool.QueryRow(ctx, `SELECT COALESCE(progress_label, '') FROM investigate_scans WHERE scan_id = $1`, waitScanID).Scan(&label)
	}
	if label != "Owners" {
		t.Errorf("progress label = %q, want Owners while the run waits for a registrar", label)
	}
	_, _, _ = CancelScan(ctx, nil, "investigate", waitScanID, "127.0.0.1", CancelOptions{})
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("a run that waits for a registrar did not stop")
	}
	var waitStatus, waitResult string
	if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(result, '') FROM investigate_scans WHERE scan_id = $1`, waitScanID).Scan(&waitStatus, &waitResult); err != nil {
		t.Fatal(err)
	}
	if waitStatus != "cancelled" || !strings.Contains(waitResult, `"busy.example"`) || !strings.Contains(waitResult, `"answer":"ok"`) {
		t.Errorf("stopped run = %s %s, want the visited domain", waitStatus, waitResult)
	}

	// 7. Old readers: consolidateAttackSurface gets identical rows from an old Investigate result
	// and a new Investigate result with records + visit added.
	oldTarget := companyTestTarget(t, ctx)
	newTarget := companyTestTarget(t, ctx)
	companyMustExec(t, ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'northwind.example', 'ctl_company')`, oldTarget)
	companyMustExec(t, ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'northwind.example', 'ctl_company')`, newTarget)

	oldResultJSON := `[{"domain":"northwind.example","ip_address":"198.51.100.10","ssl":{"domain":"northwind.example","issuer":"CN=Test","expiration":"2027-01-01T00:00:00Z","is_expired":false,"is_self_signed":false,"is_mismatched":false},"asn":{"provider":"Northwind Net","asn":"AS64512"},"http":{"status_code":200,"title":"Northwind Home","server":"Northwind-HTTP/1.0"},"company_match":true}]`
	newResultJSON := `[{"domain":"northwind.example","ip_address":"198.51.100.10","ssl":{"domain":"northwind.example","issuer":"CN=Test","expiration":"2027-01-01T00:00:00Z","is_expired":false,"is_self_signed":false,"is_mismatched":false},"asn":{"provider":"Northwind Net","asn":"AS64512"},"http":{"status_code":200,"title":"Northwind Home","server":"Northwind-HTTP/1.0"},"company_match":true,"records":{"state":"registered","owner":"NWT Holdings, Inc.","owner_hidden":false,"registrar":"Example Registrar","since":"2004-05-01","name_servers":["ns1.northwind.example"]},"visit":{"answer":"ok","goes_to":"","sign_in":false,"copyright_year":2026,"tracking":[],"icon":"","page":"sha256:abc","empty":false}}]`

	companyMustExec(t, ctx, `INSERT INTO investigate_scans (scan_id, scope_target_id, status, result) VALUES ($1, $2, 'success', $3)`, uuid.New(), oldTarget, oldResultJSON)
	companyMustExec(t, ctx, `INSERT INTO investigate_scans (scan_id, scope_target_id, status, result) VALUES ($1, $2, 'success', $3)`, uuid.New(), newTarget, newResultJSON)

	consolidateTestSurface(t, oldTarget)
	consolidateTestSurface(t, newTarget)

	rowSig := func(tid string) []string {
		return companyColumn(t, ctx, `SELECT COALESCE(asset_type,'') || '|' || COALESCE(asset_subtype,'') || '|' || COALESCE(asset_identifier,'') || '|' || COALESCE(status_code::text,'') || '|' || COALESCE(title,'') || '|' || COALESCE(web_server,'') FROM consolidated_attack_surface_assets WHERE scope_target_id = $1 ORDER BY 1`, tid)
	}
	assertStrings(t, rowSig(newTarget), rowSig(oldTarget), "attack surface rows old vs new investigate result")

	// Also verify old run still opens cleanly on GetInvestigateScansForScopeTarget and wildcard-candidates.
	oldCode, oldBody := getCandidates(oldTarget)
	if oldCode != http.StatusOK {
		t.Fatalf("old run wildcard-candidates status=%d", oldCode)
	}
	if oldRun, ok := oldBody["run"].(map[string]any); !ok || oldRun["legacy"] != true {
		t.Errorf("expected run.legacy=true for old investigate run, got %+v", oldBody["run"])
	}
}
