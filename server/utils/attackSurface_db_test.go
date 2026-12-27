package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func consolidateTestSurface(t *testing.T, target string) {
	t.Helper()
	w := httptest.NewRecorder()
	ConsolidateAttackSurface(w, mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", nil), map[string]string{"scope_target_id": target}))
	if w.Code != http.StatusOK {
		t.Fatalf("consolidate answered %d: %s", w.Code, w.Body)
	}
}

func TestAttackSurfaceListsOnlyTheCompanysAssetsOnce(t *testing.T) {
	ctx := companyTestDB(t)
	target, other := companyTestTarget(t, ctx), companyTestTarget(t, ctx)
	assets := func(assetType string) []string {
		t.Helper()
		return companyColumn(t, ctx, `SELECT asset_identifier FROM consolidated_attack_surface_assets
			WHERE scope_target_id = $1 AND asset_type = $2 ORDER BY 1`, target, assetType)
	}

	companyMustExec(t, ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, 'example.test', 'ctl_company')`, target)

	portScan := uuid.New()
	companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`, portScan, target)
	companyMustExec(t, ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url, status_code) VALUES
		($1, '192.0.2.10', 80, 'http', 'http://192.0.2.10:80', 200),
		($1, '192.0.2.10', 8443, 'https', 'https://192.0.2.10:8443', 403)`, portScan)
	companyMustExec(t, ctx, `INSERT INTO target_urls (scope_target_id, url, title, technologies, status_code, no_longer_live) VALUES
		($1, 'http://192.0.2.10', 'Welcome', ARRAY['nginx','php'], 200, false),
		($1, 'https://192.0.2.10:8443/', 'Admin', ARRAY['tomcat'], 403, false),
		($1, 'https://WWW.Example.test:443/', 'Shop', ARRAY[]::text[], 200, false),
		($1, 'https://app.example.test/login', 'Login', NULL, 200, false)`, target)

	// The address is in two ranges of this target and in one of somebody else's.
	for i, owner := range []string{target, other} {
		scan := uuid.New()
		companyMustExec(t, ctx, `INSERT INTO metabigor_company_scans (scan_id, scope_target_id, company_name, status, result) VALUES ($1, $2, 'Example', 'success', '{}')`, scan, owner)
		companyMustExec(t, ctx, `INSERT INTO metabigor_network_ranges (scan_id, cidr_block, asn, organization, scan_type) VALUES ($1, '192.0.2.0/24', 'AS64512', 'Example Org', 'net')`, scan)
		if i == 0 {
			companyMustExec(t, ctx, `INSERT INTO metabigor_network_ranges (scan_id, cidr_block, asn, organization, scan_type) VALUES ($1, '192.0.2.0/28', 'AS64513', 'Example Org EU', 'net')`, scan)
			companyMustExec(t, ctx, `INSERT INTO metabigor_asn_data (scan_id, asn_number, organization, country) VALUES ($1, 'AS64512', 'Example Org', NULL)`, scan)
		}
	}

	companyMustExec(t, ctx, `INSERT INTO dnsx_company_domain_results (scope_target_id, domain) VALUES ($1, 'example.test')`, target)
	companyMustExec(t, ctx, `INSERT INTO dnsx_company_dns_records (scope_target_id, root_domain, record, record_type) VALUES
		($1, 'example.test', 'zoe.ns.cloudflare.com', 'NS'),
		($1, 'example.test', 'ns1.example.test', 'NS'),
		($1, 'example.test', 'ns1.notexample.test', 'NS'),
		($1, 'example.test', 'mx1.mail.cloudflare.net', 'MX'),
		($1, 'example.test', 'd111111abcdef8.cloudfront.net', 'CNAME'),
		($1, 'example.test', 'shops.vendor.test', 'CNAME'),
		($1, 'example.test', 'Origin.Example.test', 'CNAME')`, target)
	companyMustExec(t, ctx, `INSERT INTO amass_enum_company_domain_results (scope_target_id, domain, raw_output) VALUES ($1, 'example.test', $2)`, target,
		"example.test (FQDN) --> ns_record --> zoe.ns.cloudflare.com (FQDN)\nexample.test (FQDN) --> mx_record --> mx1.mail.cloudflare.net (FQDN)")
	companyMustExec(t, ctx, `INSERT INTO amass_enum_company_dns_records (scope_target_id, root_domain, record, record_type) VALUES
		($1, 'example.test', 'example.test (FQDN) --> ns_record --> zoe.ns.cloudflare.com (FQDN)', 'NS')`, target)
	companyMustExec(t, ctx, `INSERT INTO amass_enum_company_cloud_domains (scope_target_id, root_domain, cloud_domain, type) VALUES ($1, 'example.test', 'zoe.ns.cloudflare.com', 'unknown')`, target)

	consolidateTestSurface(t, target)

	assertStrings(t, assets("live_web_server"), []string{
		"http://192.0.2.10", "https://192.0.2.10:8443", "https://app.example.test/login", "https://www.example.test",
	}, "live web servers")
	assertStrings(t, assets("fqdn"), []string{
		"app.example.test", "example.test", "ns1.example.test", "Origin.Example.test", "WWW.Example.test",
	}, "domain names")
	assertStrings(t, assets("cloud_asset"), []string{"d111111abcdef8.cloudfront.net"}, "cloud assets")
	assertStrings(t, assets("asn"), []string{"64512"}, "ASNs")
	assertStrings(t, assets("ip_address"), []string{"192.0.2.10"}, "IP addresses")
	assertStrings(t, companyColumn(t, ctx, `SELECT CONCAT_WS(' ', asset_subtype, title, technologies::text) FROM consolidated_attack_surface_assets
		WHERE scope_target_id = $1 AND asset_identifier = 'http://192.0.2.10'`, target),
		[]string{"ip_port Welcome {nginx,php}"}, "the merged server keeps what each source knows")
	assertStrings(t, companyColumn(t, ctx, `SELECT CONCAT_WS(' ', asn_organization, asn_country) FROM consolidated_attack_surface_assets
		WHERE scope_target_id = $1 AND asset_type = 'asn'`, target), []string{"Example Org Unknown"}, "ASN details")
}

func TestAttackSurfaceAssetsKeepTheirIDs(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	ids := func() []string {
		t.Helper()
		return companyColumn(t, ctx, `SELECT asset_type || ' ' || asset_identifier || ' ' || id FROM consolidated_attack_surface_assets
			WHERE scope_target_id = $1 ORDER BY 1`, target)
	}

	companyMustExec(t, ctx, `INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES
		($1, 'example.test', 'ctl_company'), ($1, 'gone.test', 'ctl_company'), ($1, 'assets.cloudfront.net', 'ctl_company')`, target)
	portScan := uuid.New()
	companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`, portScan, target)
	companyMustExec(t, ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES ($1, '192.0.2.10', 80, 'http', 'http://192.0.2.10:80')`, portScan)
	companyMustExec(t, ctx, `INSERT INTO consolidated_attack_surface_assets (scope_target_id, asset_type, asset_identifier, fqdn, source, last_updated)
		VALUES ($1, 'fqdn', 'manual.test', 'manual.test', 'manual', NOW() - INTERVAL '1 day')`, target)

	consolidateTestSurface(t, target)
	first := ids()
	if len(first) != 7 {
		t.Fatalf("expected 4 domains, 1 cloud asset, 1 address and 1 web server, got %q", first)
	}
	// What the Investigate button stores.
	companyMustExec(t, ctx, `UPDATE consolidated_attack_surface_assets SET status_code = 200, title = 'Home', ssl_issuer = 'Example CA', resolved_ips = ARRAY['192.0.2.10'], last_updated = NOW()
		WHERE scope_target_id = $1 AND asset_identifier = 'gone.test'`, target)

	consolidateTestSurface(t, target)
	assertStrings(t, ids(), first, "the same assets after a second rebuild")
	assertStrings(t, companyColumn(t, ctx, `SELECT CONCAT_WS(' ', status_code, title, ssl_issuer, resolved_ips::text) FROM consolidated_attack_surface_assets
		WHERE scope_target_id = $1 AND asset_identifier = 'gone.test'`, target), []string{"200 Home Example CA {192.0.2.10}"}, "investigated details")

	companyMustExec(t, ctx, `DELETE FROM consolidated_company_domains WHERE scope_target_id = $1 AND domain IN ('gone.test', 'assets.cloudfront.net')`, target)
	consolidateTestSurface(t, target)
	want := []string{}
	for _, row := range first {
		if name := row[:len(row)-37]; name != "fqdn gone.test" && name != "fqdn assets.cloudfront.net" && name != "cloud_asset assets.cloudfront.net" {
			want = append(want, row)
		}
	}
	assertStrings(t, ids(), want, "only the assets that are gone are removed")
	_ = context.Background
}

// Before web servers were named by their URL, one server could be listed once per source.
func TestAttackSurfaceKeepsSelectedServersWithOldNames(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	portScan := uuid.New()
	companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`, portScan, target)
	companyMustExec(t, ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES
		($1, '192.0.2.10', 80, 'http', 'http://192.0.2.10:80'),
		($1, '192.0.2.11', 443, 'https', 'https://192.0.2.11')`, portScan)
	companyMustExec(t, ctx, `INSERT INTO target_urls (scope_target_id, url, status_code, no_longer_live) VALUES ($1, 'http://192.0.2.10/', 200, false)`, target)

	old := map[string]string{}
	for name, url := range map[string]string{
		"192.0.2.10:80/http":   "http://192.0.2.10:80",
		"http://192.0.2.10/":   "http://192.0.2.10/",
		"192.0.2.11:443/https": "https://192.0.2.11",
		"192.0.2.12:443/https": "https://192.0.2.12",
	} {
		old[name] = uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO consolidated_attack_surface_assets (id, scope_target_id, asset_type, asset_identifier, url, last_updated)
			VALUES ($1, $2, 'live_web_server', $3, $4, NOW() - INTERVAL '1 day')`, old[name], target, name, url)
	}
	servers := func() []string {
		return companyColumn(t, ctx, `SELECT asset_identifier || ' ' || id FROM consolidated_attack_surface_assets
			WHERE scope_target_id = $1 AND asset_type = 'live_web_server' ORDER BY 1`, target)
	}
	for _, selected := range []string{"192.0.2.10:80/http", "http://192.0.2.10/"} {
		tx, err := dbPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO nuclei_configs (scope_target_id, targets) VALUES ($1, ARRAY[$2])`, target, old[selected]); err != nil {
			t.Fatal(err)
		}
		if err := renameOldWebServers(ctx, tx, target); err != nil {
			t.Fatal(err)
		}
		var id string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM consolidated_attack_surface_assets WHERE scope_target_id = $1 AND asset_identifier = 'http://192.0.2.10'`, target).Scan(&id); err != nil || id != old[selected] {
			t.Errorf("%s is selected, but the server kept the id %s (%v)", selected, id, err)
		}
		tx.Rollback(ctx)
	}

	companyMustExec(t, ctx, `INSERT INTO nuclei_configs (scope_target_id, targets) VALUES ($1, ARRAY[$2])`, target, old["http://192.0.2.10/"])
	want := []string{"http://192.0.2.10 " + old["http://192.0.2.10/"], "https://192.0.2.11 " + old["192.0.2.11:443/https"]}
	consolidateTestSurface(t, target)
	assertStrings(t, servers(), want, "servers after the first rebuild")
	consolidateTestSurface(t, target)
	assertStrings(t, servers(), want, "servers after the second rebuild")
}
