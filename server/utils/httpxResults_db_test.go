package utils

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

func insertTargetURL(t *testing.T, ctx context.Context, targetID, address string) {
	t.Helper()
	if _, err := dbPool.Exec(ctx,
		`INSERT INTO target_urls (url, scope_target_id, no_longer_live) VALUES ($1, $2, false)`, address, targetID); err != nil {
		t.Fatalf("insert %s: %v", address, err)
	}
}

func insertHttpxScan(t *testing.T, ctx context.Context, targetID, status, result string) {
	t.Helper()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO httpx_scans (scan_id, domain, status, result, scope_target_id, created_at)
		VALUES ($1, 'example.com', $2, $3, $4, clock_timestamp())`, uuid.New().String(), status, result, targetID); err != nil {
		t.Fatalf("insert httpx scan: %v", err)
	}
}

// noLongerLive reads the state every stored server of a target is in.
func noLongerLive(t *testing.T, ctx context.Context, targetID string) map[string]bool {
	t.Helper()
	rows, err := dbPool.Query(ctx, `SELECT url, no_longer_live FROM target_urls WHERE scope_target_id = $1`, targetID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var address string
		var gone bool
		if err := rows.Scan(&address, &gone); err != nil {
			t.Fatal(err)
		}
		out[address] = gone
	}
	return out
}

func TestHttpxRunMarksOnlyTheServersItAsked(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := wildcardTestTarget(t, ctx, "Wildcard", "*.httpx-mark.test", "workspace", nil)
	for _, address := range []string{
		"https://up.httpx-mark.test", // the same server httpx writes with its port
		"https://down.httpx-mark.test:443",
		"http://up.httpx-mark.test:80",      // this run did not ask port 80
		"https://later.httpx-mark.test:443", // this run did not ask this host
	} {
		insertTargetURL(t, ctx, target, address)
	}
	output := `{"url":"https://up.httpx-mark.test:443","status_code":200}` + "\n" +
		`{"url":"https://shop.other-company.test:443","status_code":200}` + "\n" +
		`{"url":"https://nothttpx-mark.test:443","status_code":200}` + "\n"

	status, result, notes := storeHttpxResults(ctx, target, "httpx-mark.test", output,
		[]string{"up.httpx-mark.test", "down.httpx-mark.test"}, []int{443}, nil)

	if status != "success" || strings.Contains(result, "other-company") || !strings.Contains(result, "up.httpx-mark.test:443") {
		t.Errorf("status %q, stored result %q: want only the hosts of this target's domain", status, result)
	}
	if !strings.Contains(notes, "nothttpx-mark.test, shop.other-company.test") {
		t.Errorf("the report %q does not name the hosts it left out", notes)
	}
	if !strings.Contains(notes, "1 server that answered before") {
		t.Errorf("the report %q does not say that a server is gone", notes)
	}
	want := map[string]bool{
		"https://up.httpx-mark.test":        false,
		"https://up.httpx-mark.test:443":    false,
		"https://down.httpx-mark.test:443":  true,
		"http://up.httpx-mark.test:80":      false,
		"https://later.httpx-mark.test:443": false,
	}
	if got := noLongerLive(t, ctx, target); !reflect.DeepEqual(got, want) {
		t.Errorf("no longer live:\n got %v\nwant %v", got, want)
	}
}

func TestAnEmptyHttpxRunIsTheOneLaterToolsUse(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := wildcardTestTarget(t, ctx, "Wildcard", "*.httpx-empty.test", "workspace", nil)
	if _, err := LatestLiveWebServers(ctx, target); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("before any run: got %v, want pgx.ErrNoRows", err)
	}
	insertHttpxScan(t, ctx, target, "success", `{"url":"https://a.httpx-empty.test:443"}`)
	insertTargetURL(t, ctx, target, "https://a.httpx-empty.test:443")
	if live, err := LatestLiveWebServers(ctx, target); err != nil || !reflect.DeepEqual(live, []string{"https://a.httpx-empty.test:443"}) {
		t.Fatalf("got %v, %v", live, err)
	}

	status, result, notes := storeHttpxResults(ctx, target, "httpx-empty.test", "", []string{"a.httpx-empty.test"}, []int{443}, nil)
	if status != "completed" || result != "" || !strings.HasPrefix(notes, "No live web servers found.") {
		t.Errorf("got status %q, result %q, notes %q", status, result, notes)
	}
	if got := noLongerLive(t, ctx, target); !got["https://a.httpx-empty.test:443"] {
		t.Error("the server that did not answer is still marked live")
	}
	insertHttpxScan(t, ctx, target, status, result)
	// A run that failed says nothing about the servers, so it is not the one to use.
	insertHttpxScan(t, ctx, target, "error", "")

	_, err := LatestLiveWebServers(ctx, target)
	if !errors.Is(err, ErrLastHttpxFoundNothing) {
		t.Fatalf("later tools got %v, want them to stop on the empty run", err)
	}
	if reason := noLiveServersReason(err); !strings.HasPrefix(reason, "The last httpx run found no live web servers.") {
		t.Errorf("they say %q", reason)
	}
	data, err := ComputeScopeTargetData(ctx, target, "Wildcard")
	if err != nil || data["live_web_servers"] {
		t.Errorf("live_web_servers = %v, %v", data["live_web_servers"], err)
	}
	if n, err := autoScanCount(context.Background(), liveServerCountQuery, target); err != nil || n != 0 {
		t.Errorf("Auto scan counts %d live servers, %v", n, err)
	}
	children, err := collectParentCandidates(ctx, target, "Wildcard", "URL")
	if err != nil || len(children) != 0 {
		t.Errorf("servers that are gone are still offered as URL targets: %v, %v", children, err)
	}

	for _, tool := range []struct{ table, run string }{
		{"gospider_scans", "gospider"}, {"subdomainizer_scans", "subdomainizer"}, {"nuclei_screenshots", "screenshots"},
	} {
		scanID := uuid.New().String()
		if _, err := dbPool.Exec(ctx, `INSERT INTO `+tool.table+` (scan_id, domain, status, scope_target_id) VALUES ($1, 'httpx-empty.test', 'pending', $2)`, scanID, target); err != nil {
			t.Fatal(err)
		}
		switch tool.run {
		case "gospider":
			executeAndParseGoSpiderScan(scanID, "httpx-empty.test")
		case "subdomainizer":
			executeAndParseSubdomainizerScan(scanID, "httpx-empty.test")
		case "screenshots":
			ExecuteAndParseNucleiScreenshotScan(scanID, "httpx-empty.test")
		}
		var stored, stderr string
		if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(stderr, '') FROM `+tool.table+` WHERE scan_id = $1`, scanID).Scan(&stored, &stderr); err != nil {
			t.Fatal(err)
		}
		if stored != "error" || !strings.HasPrefix(stderr, "The last httpx run found no live web servers.") {
			t.Errorf("%s: status %q, message %q", tool.run, stored, stderr)
		}
	}
}

func TestHttpxFiltersNeverMarkServersAsGone(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  *HttpxScanConfig
		want bool
	}{
		"no settings":           {nil, false},
		"ports only":            {&HttpxScanConfig{Ports: []int{80}}, false},
		"the default codes":     {&HttpxScanConfig{MatchCodes: defaultHttpxMatchCodes}, false},
		"more codes":            {&HttpxScanConfig{MatchCodes: defaultHttpxMatchCodes + ",599"}, false},
		"only some codes":       {&HttpxScanConfig{MatchCodes: "200, 301"}, true},
		"empty filter fields":   {&HttpxScanConfig{Filters: map[string]interface{}{"filterCode": "", "filterDuplicates": false}, Matchers: map[string]string{"matchString": ""}}, false},
		"a filter":              {&HttpxScanConfig{Filters: map[string]interface{}{"filterCode": "404"}}, true},
		"duplicates left out":   {&HttpxScanConfig{Filters: map[string]interface{}{"filterDuplicates": true}}, true},
		"only matching servers": {&HttpxScanConfig{Matchers: map[string]string{"matchString": "login"}}, true},
	} {
		if got := httpxConfigHidesServers(tc.cfg); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}

	ctx := wildcardTestDB(t)
	target := wildcardTestTarget(t, ctx, "Wildcard", "*.httpx-filter.test", "workspace", nil)
	insertTargetURL(t, ctx, target, "https://a.httpx-filter.test:443")
	_, _, notes := storeHttpxResults(ctx, target, "httpx-filter.test", "", []string{"a.httpx-filter.test"}, []int{443},
		&HttpxScanConfig{MatchCodes: "404"})
	if noLongerLive(t, ctx, target)["https://a.httpx-filter.test:443"] {
		t.Error("a server the filter left out was marked as no longer live")
	}
	if !strings.Contains(notes, "can hide servers that do answer") {
		t.Errorf("the report %q does not say why nothing was marked", notes)
	}
}

func TestHttpxKeepsTheFindingsOfMetadata(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := wildcardTestTarget(t, ctx, "Wildcard", "*.httpx-findings.test", "workspace", nil)
	const address = "https://a.httpx-findings.test:443"
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO target_urls (url, scope_target_id, findings_json) VALUES ($1, $2, $3::jsonb)`, address, target,
		`[{"template-id":"tech-detect","type":"http"},{"type":"technology","name":"Old:1"},{"type":"note","name":"mine"}]`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := UpdateTargetURLFromHttpx(target, map[string]interface{}{
			"url": address, "status_code": float64(200), "tech": []interface{}{"New:2"}}); err != nil {
			t.Fatal(err)
		}
	}
	var raw []byte
	if err := dbPool.QueryRow(ctx, `SELECT findings_json FROM target_urls WHERE scope_target_id = $1`, target).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var findings []map[string]interface{}
	if err := json.Unmarshal(raw, &findings); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		id, _ := f["template-id"].(string)
		name, _ := f["name"].(string)
		got = append(got, id+name)
	}
	if want := []string{"tech-detect", "mine", "New:2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("findings are %v, want %v", got, want)
	}
}

func TestTargetURLListsSayWhichServersAreGone(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := wildcardTestTarget(t, ctx, "Wildcard", "*.httpx-list.test", "workspace", nil)
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO target_urls (url, scope_target_id, no_longer_live, newly_discovered)
		VALUES ('https://gone.httpx-list.test', $1, true, false), ('https://new.httpx-list.test', $1, false, true)`, target); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"", "?lean=true", "?screenshot=false&response=false"} {
		req := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/"+query, nil), map[string]string{"id": target})
		rec := httptest.NewRecorder()
		GetTargetURLsForScopeTarget(rec, req)
		var rows []struct {
			URL             string `json:"url"`
			NoLongerLive    *bool  `json:"no_longer_live"`
			NewlyDiscovered *bool  `json:"newly_discovered"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil || len(rows) != 2 {
			t.Fatalf("%q: %d rows, %v", query, len(rows), err)
		}
		for _, row := range rows {
			gone := row.URL == "https://gone.httpx-list.test"
			if row.NoLongerLive == nil || *row.NoLongerLive != gone || row.NewlyDiscovered == nil || *row.NewlyDiscovered == gone {
				t.Errorf("%q: %+v does not carry its state", query, row)
			}
		}
	}
}

func TestHttpxUsesTheSettingsSavedForTheTarget(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := wildcardTestTarget(t, ctx, "Wildcard", "*.httpx-saved.test", "workspace", nil)
	if cfg := storedHttpxConfig(ctx, target); cfg != nil {
		t.Errorf("without saved settings got %+v", cfg)
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO httpx_configs (scope_target_id, config) VALUES ($1, '{"ports":[8080]}')`, target); err != nil {
		t.Fatal(err)
	}
	cfg := storedHttpxConfig(ctx, target)
	if cfg == nil || !reflect.DeepEqual(cfg.Ports, []int{8080}) || cfg.Retries != defaultHttpxRetries {
		t.Errorf("got %+v, want port 8080 and the default retries", cfg)
	}
}

func TestSameSiteHasOneMatchKey(t *testing.T) {
	for a, b := range map[string]string{
		"https://app.example.com:443":  "https://app.example.com",
		"HTTPS://App.Example.com/":     "https://app.example.com:443",
		"http://app.example.com:80/":   "http://app.example.com",
		"https://app.example.com/One/": "https://app.example.com:443/One",
	} {
		if normalizeURLMatchKey(a) != normalizeURLMatchKey(b) {
			t.Errorf("%s and %s are one site, got %q and %q", a, b, normalizeURLMatchKey(a), normalizeURLMatchKey(b))
		}
	}
	for a, b := range map[string]string{
		"https://app.example.com:80":  "https://app.example.com",
		"https://app.example.com":     "http://app.example.com",
		"https://app.example.com/One": "https://app.example.com/one",
	} {
		if normalizeURLMatchKey(a) == normalizeURLMatchKey(b) {
			t.Errorf("%s and %s are different, both got %q", a, b, normalizeURLMatchKey(a))
		}
	}
}
