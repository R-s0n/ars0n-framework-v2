package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func TestNormalizeCompanyDomain(t *testing.T) {
	for raw, want := range map[string]string{
		" example.test ":                            "example.test",
		"https://www.Example.test/path?q=1#x":       "www.example.test",
		"http://user:pw@shop.example.test:8443/a@b": "shop.example.test",
		"*.lab.example.test":                        "lab.example.test",
		"*.*.example.test.":                         "example.test",
		"example.co.uk":                             "example.co.uk",
		"xn--exmple-cua.test":                       "xn--exmple-cua.test",
		"github.io":                                 "github.io", // somebody owns it, unlike co.uk
		"":                                          "",
		"not a domain":                              "",
		"localhost":                                 "",
		"com":                                       "",
		"co.uk":                                     "",
		"https://CO.UK/":                            "",
		"192.168.1.1":                               "",
		"http://192.168.1.1:8080/":                  "",
		"10.0.0":                                    "",
		"[2001:db8::1]:443":                         "",
		"2001:db8::1":                               "",
		"shop.*.example.test":                       "",
		"*.":                                        "",
		"https://":                                  "",
		"-bad.example.test":                         "",
	} {
		got, err := NormalizeCompanyDomain(raw)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("NormalizeCompanyDomain(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
}

func companyConsolidatedDomains(t *testing.T, ctx context.Context, target string) []string {
	return companyColumn(t, ctx, `SELECT domain || ' ' || source FROM consolidated_company_domains WHERE scope_target_id = $1 ORDER BY 1`, target)
}

func TestConsolidatedCompanyDomainsAreCheckedAndTrimmed(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)

	for _, domain := range []string{"https://www.Example.test/path", "not a domain", "co.uk", "192.168.1.1", "shared.test"} {
		companyMustExec(t, ctx, `INSERT INTO google_dorking_domains (scope_target_id, domain) VALUES ($1, $2)`, target, domain)
	}
	companyMustExec(t, ctx, `INSERT INTO ctl_company_scans (scan_id, scope_target_id, company_name, status, result)
		VALUES ($1, $2, 'Example', 'success', $3)`, uuid.New(), target, "*.Shared.test\n*.cert.test\n\n")
	companyMustExec(t, ctx, `INSERT INTO shodan_company_scans (scan_id, scope_target_id, company_name, status, result)
		VALUES ($1, $2, 'Example', 'success', $3)`, uuid.New(), target, `{"domains":["plain.test",{"domain":"object.test"},7]}`)

	if _, err := ConsolidateCompanyDomains(target); err != nil {
		t.Fatal(err)
	}
	assertStrings(t, companyConsolidatedDomains(t, ctx, target), []string{
		"cert.test ctl_company", "example.test google_dorking", "object.test shodan_company",
		"plain.test shodan_company", "shared.test google_dorking",
	}, "consolidated domains")

	trim := func(remove func() error) {
		t.Helper()
		if err := TrimCompanyDomains(ctx, target, remove); err != nil {
			t.Fatal(err)
		}
	}
	trim(func() error { _, err := DeleteGoogleDorkingDomainFromTool(target, "shared.test"); return err })
	trim(func() error { _, err := DeleteCTLCompanyDomainFromTool(target, "*.cert.test"); return err })
	trim(func() error {
		_, err := DeleteGoogleDorkingDomainFromTool(target, "https://www.Example.test/path")
		return err
	})
	assertStrings(t, companyConsolidatedDomains(t, ctx, target), []string{
		"object.test shodan_company", "plain.test shodan_company", "shared.test google_dorking",
	}, "a domain leaves the list only when no source holds it any more")

	trim(func() error { _, err := DeleteAllShodanCompanyDomainsFromTool(target); return err })
	trim(func() error { _, err := DeleteAllCTLCompanyDomainsFromTool(target); return err })
	assertStrings(t, companyConsolidatedDomains(t, ctx, target), []string{}, "after trimming whole sources")
}

func TestOnlyRootDomainsAreConsolidated(t *testing.T) {
	for _, c := range []struct {
		raw    string
		byHand bool
		want   string
	}{
		{"*.wild0.example.test", false, "example.test"},
		{"www.example.co.uk", false, "example.co.uk"},
		{"https://shop.example.test:8443/a", false, "example.test"},
		{"co.uk", false, ""},
		{"ec2-192-0-2-1.compute.amazonaws.com", false, ""},
		{"ec2-192-0-2-1.eu-west-1.compute.amazonaws.com", false, ""},
		{"d1.cloudfront.net", false, ""},
		{"example.github.io", false, ""},
		{"sni.cloudflaressl.com", false, ""},
		{"notamazonaws.com", false, "notamazonaws.com"},
		{"shop.example.test", true, "example.test"},
		{"github.io", true, "github.io"},
		{"amazonaws.com", true, "amazonaws.com"},
	} {
		if got := companyRootDomainOf(c.raw, c.byHand); got != c.want {
			t.Errorf("companyRootDomainOf(%q, %v) = %q, want %q", c.raw, c.byHand, got, c.want)
		}
	}

	// A list from before this rule can still be turned into targets.
	if got, ok := normalizeChildValue("Wildcard", "*.*.wild0.example.test"); got != "*.wild0.example.test" || !ok {
		t.Errorf("a wildcard name became the target %q", got)
	}
	if got, ok := normalizeChildValue("Wildcard", "*.shop.*.example.test"); ok {
		t.Errorf("a name with a wildcard inside became the target %q", got)
	}

	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	censys := uuid.New()
	companyMustExec(t, ctx, `INSERT INTO censys_company_scans (scan_id, scope_target_id, company_name, status, result)
		VALUES ($1, $2, 'Example', 'success', $3)`, censys, target, `{"domains":["*.wild0.example.test","www0.example.test","api.other.test","d1.cloudfront.net"]}`)
	if _, err := ConsolidateCompanyDomains(target); err != nil {
		t.Fatal(err)
	}
	assertStrings(t, companyConsolidatedDomains(t, ctx, target), []string{"example.test censys_company", "other.test censys_company"}, "root domains")

	// A list from before this rule holds the host names themselves.
	companyMustExec(t, ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'api.other.test', 'censys_company')`, target)
	if err := TrimCompanyDomains(ctx, target, func() error {
		_, err := dbPool.Exec(ctx, `UPDATE censys_company_scans SET result = '{"domains":["www0.example.test"]}' WHERE scan_id = $1`, censys)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	assertStrings(t, companyConsolidatedDomains(t, ctx, target), []string{"example.test censys_company"}, "after trimming other.test")
}

func TestTrimmingALiveServerDomainKeepsSimilarNames(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	scan := uuid.New()
	companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status, live_web_servers_found) VALUES ($1, $2, 'success', 4)`, scan, target)
	untouched := uuid.New()
	companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status, live_web_servers_found) VALUES ($1, $2, 'success', 7)`, untouched, target)
	found := func(scan uuid.UUID) (n int) {
		t.Helper()
		if err := dbPool.QueryRow(ctx, `SELECT live_web_servers_found FROM ip_port_scans WHERE scan_id = $1`, scan).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for i, url := range []string{"https://example.test:8443", "http://example.test/a", "https://notexample.test", "https://shop.example.test"} {
		companyMustExec(t, ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES ($1, '192.0.2.1', $2, 'https', $3)`,
			scan, 8000+i, url)
	}
	deleted, err := DeleteLiveWebServerDomainFromTool(target, "example.test")
	if err != nil || !deleted {
		t.Fatalf("delete: %v, %v", deleted, err)
	}
	assertStrings(t, companyColumn(t, ctx, `SELECT url FROM live_web_servers WHERE scan_id = $1 ORDER BY url`, scan),
		[]string{"https://notexample.test", "https://shop.example.test"}, "servers left")
	if found(scan) != 2 || found(untouched) != 7 {
		t.Errorf("the scans say %d and %d servers, want 2 and 7", found(scan), found(untouched))
	}

	if n, err := DeleteAllLiveWebServerDomainsFromTool(target); err != nil || n != 2 {
		t.Fatalf("delete all: %d, %v", n, err)
	}
	if found(scan) != 0 || found(untouched) != 7 {
		t.Errorf("after trimming all, the scans say %d and %d servers, want 0 and 7", found(scan), found(untouched))
	}
}

func TestTrimmedNetworkRangesLeaveThePortScan(t *testing.T) {
	ctx := companyTestDB(t)
	target, other := companyTestTarget(t, ctx), companyTestTarget(t, ctx)

	amassScan := func(target, status string, cidrs ...string) (string, []string) {
		scan, ids := uuid.New().String(), []string{}
		companyMustExec(t, ctx, `INSERT INTO amass_intel_scans (scan_id, scope_target_id, company_name, status) VALUES ($1, $2, 'Example', $3)`, scan, target, status)
		for _, cidr := range cidrs {
			id := uuid.New().String()
			companyMustExec(t, ctx, `INSERT INTO intel_network_ranges (id, scan_id, cidr_block, asn) VALUES ($1, $2, $3, 'AS64512')`, id, scan, cidr)
			ids = append(ids, id)
		}
		return scan, ids
	}
	oldScan, _ := amassScan(target, "success", "192.0.2.0/28", "192.0.2.16/28", "192.0.2.32/28")
	_, newRanges := amassScan(target, "success", "192.0.2.0/28", "192.0.2.32/28")
	otherScan, _ := amassScan(other, "success", "192.0.2.0/28")
	metabigorScan := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO metabigor_company_scans (scan_id, scope_target_id, company_name, status) VALUES ($1, $2, 'Example', 'success')`, metabigorScan, target)
	// No ASN on purpose: a NULL used to end the reading of the whole list.
	companyMustExec(t, ctx, `INSERT INTO metabigor_network_ranges (scan_id, cidr_block, scan_type) VALUES ($1, '192.0.2.32/28', 'net'), ($1, '198.51.100.0/28', 'net')`, metabigorScan)

	for _, id := range []string{target, other} {
		if _, err := ConsolidateNetworkRanges(id); err != nil {
			t.Fatal(err)
		}
	}
	listed := func(target string) []string {
		return companyColumn(t, ctx, `SELECT DISTINCT cidr_block FROM consolidated_network_ranges WHERE scope_target_id = $1 ORDER BY 1`, target)
	}
	assertStrings(t, listed(target), []string{"192.0.2.0/28", "192.0.2.32/28", "198.51.100.0/28"}, "consolidated (newest scan per tool only)")

	call := func(handler http.HandlerFunc, vars map[string]string) {
		t.Helper()
		w := httptest.NewRecorder()
		handler(w, mux.SetURLVars(httptest.NewRequest(http.MethodDelete, "/", nil), vars))
		if w.Code != http.StatusOK {
			t.Fatalf("delete answered %d: %s", w.Code, w.Body)
		}
	}
	call(DeleteIntelNetworkRange, map[string]string{"id": newRanges[0]})
	assertStrings(t, listed(target), []string{"192.0.2.32/28", "198.51.100.0/28"}, "after trimming one range")
	call(DeleteIntelNetworkRange, map[string]string{"id": newRanges[1]})
	assertStrings(t, listed(target), []string{"192.0.2.32/28", "198.51.100.0/28"}, "Metabigor still holds the trimmed range")
	call(DeleteAllIntelNetworkRanges, map[string]string{"scan_id": oldScan})
	call(DeleteAllMetabigorNetworkRanges, map[string]string{"scan_id": metabigorScan})
	assertStrings(t, listed(target), []string{}, "after trimming every scan")

	if _, err := ConsolidateNetworkRanges(target); err != nil {
		t.Fatal(err)
	}
	assertStrings(t, listed(target), []string{}, "a new consolidation must not bring a trimmed range back")
	assertStrings(t, listed(other), []string{"192.0.2.0/28"}, "the other target's list")
	assertStrings(t, companyColumn(t, ctx, `SELECT cidr_block FROM intel_network_ranges WHERE scan_id = $1`, otherScan), []string{"192.0.2.0/28"}, "the other target's scan")
}
