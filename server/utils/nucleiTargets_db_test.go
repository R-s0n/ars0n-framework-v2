package utils

import (
	"reflect"
	"strings"
	"testing"
)

func TestNucleiPicksItsTargetsWhenNobodyChose(t *testing.T) {
	ctx := wildcardTestDB(t)

	wildcard := wildcardTestTarget(t, ctx, "Wildcard", "*.nuclei-pick.test", "workspace", nil)
	targets, _, reason, err := NucleiTargetsWhenNoneChosen(ctx, wildcard)
	if err != nil || len(targets) != 0 || reason != "No httpx results for this target yet. Run httpx first." {
		t.Errorf("Wildcard without httpx: %v, %q, %v", targets, reason, err)
	}
	insertHttpxScan(t, ctx, wildcard, "success", `{"url":"https://a.nuclei-pick.test:443"}`)
	targets, mode, _, err := NucleiTargetsWhenNoneChosen(ctx, wildcard)
	if err != nil || mode != "httpx" || !reflect.DeepEqual(targets, []string{"https://a.nuclei-pick.test:443"}) {
		t.Errorf("Wildcard: %v, %q, %v", targets, mode, err)
	}

	site := wildcardTestTarget(t, ctx, "URL", "https://app.nuclei-pick.test", "workspace", nil)
	for _, row := range []struct{ url, status string }{
		{"https://app.nuclei-pick.test/", "valid"},
		{"https://app.nuclei-pick.test/search?q=1", "valid"},
		{"https://app.nuclei-pick.test/search?q=2", "valid"},
		{"https://app.nuclei-pick.test/dead", "invalid"},
		{"https://elsewhere.test/page", "valid"},
	} {
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, domain, path, validation_status, content_class)
			VALUES ($1, $2, $2, '', '', $3, 'html')`, site, row.url, row.status); err != nil {
			t.Fatalf("insert endpoint: %v", err)
		}
	}
	targets, mode, _, err = NucleiTargetsWhenNoneChosen(ctx, site)
	want := []string{"https://app.nuclei-pick.test", "https://app.nuclei-pick.test/search"}
	if err != nil || mode != "httpx" || !reflect.DeepEqual(targets, want) {
		t.Errorf("URL: %v, %q, %v, want %v", targets, mode, err, want)
	}

	company := wildcardTestTarget(t, ctx, "Company", "Example Pick", "workspace", nil)
	targets, mode, reason, err = NucleiTargetsWhenNoneChosen(ctx, company)
	if err != nil || len(targets) != 0 || mode != "attack_surface" || !strings.Contains(reason, "Consolidate the attack surface") {
		t.Errorf("Company without assets: %v, %q, %q, %v", targets, mode, reason, err)
	}
	var asset string
	if err := dbPool.QueryRow(ctx, `
		INSERT INTO consolidated_attack_surface_assets (scope_target_id, asset_type, asset_identifier)
		VALUES ($1, 'live_web_server', 'https://www.nuclei-pick.test') RETURNING id::text`, company).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	if targets, _, _, err = NucleiTargetsWhenNoneChosen(ctx, company); err != nil || !reflect.DeepEqual(targets, []string{asset}) {
		t.Errorf("Company: %v, %v", targets, err)
	}
}
