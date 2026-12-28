package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// runURLTool runs a tool on a URL target the way its button does and returns what the run ended as.
func runURLTool(t *testing.T, ctx context.Context, table, target, address string, run func(scanID, targetURL, scopeTargetID string)) finishedRun {
	t.Helper()
	scanID := uuid.New().String()
	testExec(t, ctx, `INSERT INTO `+table+` (scan_id, url, status, scope_target_id) VALUES ($1, $2, 'pending', $3)`, scanID, address, target)
	run(scanID, address, target)
	var got finishedRun
	if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(result, ''), COALESCE(error, '') FROM `+table+` WHERE scan_id = $1`, scanID).
		Scan(&got.status, &got.result, &got.errText); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestACrawlNamesTheHostsItDidNotFollow(t *testing.T) {
	ctx := triageTestDB(t)
	var mu sync.Mutex
	asked := map[string]bool{}
	namedServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.Host] = true
		mu.Unlock()
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "http://login.example.test/in", http.StatusFound)
		}
	})
	const app = "http://app.example.test"
	useFakeDocker(t, app+"/a\nhttp://api.example.test/v1\nhttp://api.example.test/v2\nhttp://cdn.test/a.js\nhttp://off.example.test/x\n", 0)
	target := urlFlowTarget(t, ctx, app)
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'off.example.test', false)`, target)
	testExec(t, ctx, `INSERT INTO katana_url_configs (scope_target_id, config) VALUES ($1, '{"baseUrl": "`+app+`/start"}')`, target)

	got := runURLTool(t, ctx, "katana_url_scans", target, app, ExecuteAndParseKatanaURLScan)
	if got.status != "success" || got.errText != "" || !strings.HasPrefix(got.result, "Found 1 direct and ") {
		t.Errorf("the run ended as %+v", got)
	}
	for _, part := range []string{
		"app.example.test redirects to login.example.test, which is not in scope, because it was not opened while recording and nobody allowed it yet. " + howToAllowHost,
		"2 links were not followed because their host is not in scope: api.example.test. " + howToAllowHost,
	} {
		if strings.Count(got.result, part) != 1 {
			t.Errorf("%q does not say once: %s", got.result, part)
		}
	}
	want := "http://api.example.test/v1 http://api.example.test/v2 " + app + "/a http://cdn.test/a.js http://login.example.test/in"
	if found := strings.Join(discoveredURLs(t, ctx, target), " "); found != want {
		t.Errorf("stored %s\nwant   %s", found, want)
	}
	if len(asked) != 1 || !asked["app.example.test"] {
		t.Errorf("requests went to %v", asked)
	}
	hosts, err := addFoundHosts(target, LoadScanScope(target), nil)
	if err != nil || !slices.ContainsFunc(hosts, func(h CrawlHost) bool { return h.Host == "api.example.test" && h.State == hostStateWaiting }) {
		t.Errorf("api.example.test is not among the hosts to decide about: %+v, %v", hosts, err)
	}
}

func TestArchiveToolsAskAboutHostsInScopeAndNameTheOthers(t *testing.T) {
	ctx := triageTestDB(t)
	const app = "https://app.example.test"
	useFakeDocker(t, app+"/old\n", 0)
	namedServer(t, func(http.ResponseWriter, *http.Request) {})
	target := urlFlowTarget(t, ctx, app)
	record(t, target, crawlSession(t, ctx, target), page(app+"/"), page("https://shop.example.test/"),
		loaded("https://api.example.test/v1", "xmlhttprequest"), loaded("https://cdn.test/a.js", "script"))

	hosts := func(mode string, chosen ...string) (string, string) {
		t.Helper()
		targets, leftOut, err := ResolveScanHosts(target, mode, chosen)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, h := range SelectedScanHosts(targets) {
			names = append(names, h.Host)
		}
		return strings.Join(names, " "), unscannedHostsNote(LoadScanScope(target), mode, leftOut, "not queried")
	}
	// A host of another company that a page loaded something from is not worth a line in every run.
	asked, note := hosts("")
	if asked != "app.example.test shop.example.test" || !strings.HasPrefix(note, "1 recorded host was not queried because it is not in scope: api.example.test. ") {
		t.Errorf("asked about %s and said %q", asked, note)
	}
	asked, note = hosts(ArchiveHostModeCustom, "shop.example.test", "cdn.test")
	if asked != "shop.example.test" || !strings.HasPrefix(note, "1 chosen host was not queried because it is not in scope: cdn.test. ") {
		t.Errorf("with a choice: asked about %s and said %q", asked, note)
	}
	for table, run := range map[string]func(string, string, string){
		"gau_url_scans": ExecuteAndParseGAUURLScan, "waybackurls_scans": ExecuteAndParseWaybackURLsScan,
	} {
		got := runURLTool(t, ctx, table, target, app, run)
		if got.status != "success" || got.errText != "" || !strings.Contains(got.result, "not in scope: api.example.test. "+howToAllowHost) {
			t.Errorf("%s ended as %+v", table, got)
		}
	}

	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'api.example.test', true)`, target)
	if asked, note = hosts(""); !strings.Contains(asked, "api.example.test") || note != "" {
		t.Errorf("after the host was allowed: asked about %s and said %q", asked, note)
	}
}

// Many sites serve their own JavaScript from a host next to them.
func TestLinkFinderNamesTheHostsOfTheScriptsItDidNotRead(t *testing.T) {
	ctx := triageTestDB(t)
	const app = "http://app.example.test"
	useFakeDocker(t, "", 0)
	namedServer(t, func(http.ResponseWriter, *http.Request) {})
	target := urlFlowTarget(t, ctx, app)
	testExec(t, ctx, `INSERT INTO linkfinder_url_configs (scope_target_id, config) VALUES ($1, '{"inputSource": "both"}')`, target)
	seedDiscovered(t, ctx, target, app+"/own.js", "http://static.example.test/main.js?v=2", "http://static.example.test/vendor.js")
	record(t, target, crawlSession(t, ctx, target), page(app+"/"), loaded("http://static.example.test/main.js", "script"))

	want := "2 scripts were left out because their host is not in scope: static.example.test. " + howToAllowHost
	got := runURLTool(t, ctx, "linkfinder_url_scans", target, app, ExecuteAndParseLinkFinderURLScan)
	if got.status != "success" || !strings.Contains(got.result, want) || got.errText != "" {
		t.Errorf("the run ended as %+v", got)
	}
	rec := httptest.NewRecorder()
	GetLinkFinderJSFiles(rec, mux.SetURLVars(httptest.NewRequest("GET", "/", nil), map[string]string{"scope_target_id": target}))
	var plan map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil || plan["note"] != want || plan["available"] != float64(1) {
		t.Errorf("the settings show %v, %v", plan, err)
	}
}

func TestConsolidationNamesTheWaitingHostsAndLeavesTheirRowsAlone(t *testing.T) {
	ctx := triageTestDB(t)
	const app = "https://app.example.test"
	target := urlFlowTarget(t, ctx, app)
	allow := func(in bool) {
		testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'shop.example.test', $2)
			ON CONFLICT (scope_target_id, host) DO UPDATE SET in_scope = $2`, target, in)
	}
	allow(true)
	seedDiscovered(t, ctx, target, app+"/a", "https://shop.example.test/cart")
	consolidateOnce(t, ctx, target)

	testExec(t, ctx, `DELETE FROM scope_target_scope_hosts WHERE scope_target_id = $1`, target)
	testExec(t, ctx, `DELETE FROM discovered_endpoints WHERE scope_target_id = $1 AND url LIKE '%/a'`, target)
	seedDiscovered(t, ctx, target, app+"/b", "https://api.example.test/v1", "https://api.example.test/v2", "https://cdn.test/a.js", "https://off.example.test/x")
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'off.example.test', false)`, target)
	out := consolidateOnce(t, ctx, target)
	excluded := out["excluded"].(map[string]any)
	hosts, _ := json.Marshal(excluded["waiting_hosts"])
	if want := `[{"count":2,"host":"api.example.test","same_domain":true},{"count":1,"host":"shop.example.test","same_domain":true},` +
		`{"count":1,"host":"cdn.test","same_domain":false}]`; string(hosts) != want {
		t.Errorf("waiting hosts are %s\nwant %s", hosts, want)
	}
	if want := "3 URLs were left out because their hosts are not in scope: api.example.test (2), shop.example.test. " + howToAllowHost; excluded["note"] != want {
		t.Errorf("the run says %q, want %q", excluded["note"], want)
	}
	unseen := func(address string) (marked bool) {
		if err := dbPool.QueryRow(ctx, `SELECT unseen_since IS NOT NULL FROM consolidated_url_endpoints
			WHERE scope_target_id = $1 AND url = $2 AND deleted_at IS NULL`, target, address).Scan(&marked); err != nil {
			t.Fatalf("%s: %v", address, err)
		}
		return marked
	}
	if !unseen(app+"/a") || unseen(app+"/b") || unseen("https://shop.example.test/cart") {
		t.Error("only the endpoint in scope that no tool reported any more may be marked as unseen")
	}

	other := urlFlowTarget(t, ctx, "https://www.example.test")
	seedDiscovered(t, ctx, other, "https://api.example.test/v1", "https://cdn.test/a.js")
	warning, _ := consolidateOnce(t, ctx, other)["warning"].(string)
	if want := "None of the 2 URLs found so far were kept: 2 on a host that is not in scope. " +
		"Not in scope yet: api.example.test, cdn.test. " + howToAllowHost + " Then run this again."; warning != want {
		t.Errorf("the warning is %q\nwant %q", warning, want)
	}
}

func TestParameterToolsAndNucleiNameTheEndpointsTheyLeaveOut(t *testing.T) {
	ctx := triageTestDB(t)
	const app = "https://app.example.test"
	target := urlFlowTarget(t, ctx, app)
	add := func(address string) {
		testExec(t, ctx, `INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, domain, path, method, validation_status, validation_testable, content_class)
			VALUES ($1, $2, $2, '', '', 'GET', 'valid', TRUE, 'html')`, target, address)
	}
	add("https://api.example.test/v1")
	add("https://api.example.test/v2")
	note := "2 endpoints were left out because their host is not in scope: api.example.test. " + howToAllowHost

	scanID := uuid.New().String()
	testExec(t, ctx, `INSERT INTO arjun_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'pending')`, scanID, target)
	ExecuteArjunScan(scanID, target)
	var why string
	if err := dbPool.QueryRow(ctx, `SELECT error FROM arjun_scans WHERE scan_id = $1`, scanID).Scan(&why); err != nil || why != "No endpoints to scan. "+note {
		t.Errorf("Arjun without an endpoint in scope says %q, %v", why, err)
	}

	add(app + "/search")
	sel, err := SelectParamEnumTargets(ctx, target, ParamTargetOptions{Tool: "x8"})
	if err != nil || sel.Total != 1 || sel.LeftOut["api.example.test"] != 2 || sel.Note != note {
		t.Errorf("the selection is %+v, %v", sel, err)
	}
	code, list := callAs(t, nil, GetParamEnumTargets, target, "?tool=x8", nil)
	if code != http.StatusOK || list["note"] != note {
		t.Errorf("the list to choose from says %v (%d)", list["note"], code)
	}

	scope := LoadScanScope(target)
	nuclei := func(chosen ...string) string {
		_, refused := scope.Keep(chosen)
		return nucleiLeftOutNote(ctx, target, scope, chosen, refused)
	}
	all, _, _, err := NucleiTargetsWhenNoneChosen(ctx, target)
	if err != nil || !slices.Equal(all, []string{app, app + "/search"}) {
		t.Fatalf("Nuclei scans %v, %v", all, err)
	}
	if got := nuclei(all...); got != note {
		t.Errorf("a scan of everything says %q", got)
	}
	if got := nuclei(app); got != "" {
		t.Errorf("a scan of one chosen address says %q about endpoints that nobody chose", got)
	}
	if got := nuclei(app, "https://api.example.test/v1"); !strings.HasPrefix(got, "1 endpoint was left out because its host is not in scope: api.example.test. ") {
		t.Errorf("a chosen address that is not in scope: %q", got)
	}
	_, err = executeNucleiScan(ctx, uuid.New().String(), []string{"https://api.example.test/v1"}, nil, nil, nil, nil, nil, nil, nil, "", &bytes.Buffer{}, target)
	if err == nil || !strings.HasPrefix(err.Error(), "Nothing was sent. 1 endpoint was left out because its host is not in scope: api.example.test. ") {
		t.Errorf("a scan with nothing in scope ends with %v", err)
	}
}

func TestTheProbeRunsOnWhatThePickerShows(t *testing.T) {
	ctx := triageTestDB(t)
	const app = "https://app.example.test"
	target := urlFlowTarget(t, ctx, app)
	record(t, target, crawlSession(t, ctx, target), page(app+"/"), loaded("https://api.example.test/v1", "xmlhttprequest"))
	_, picker := callAs(t, nil, GetProbeCandidateEndpoints, target, "", nil)
	shown := picker["candidates"].([]any)
	if len(shown) != 1 || shown[0].(map[string]any)["url"] != app+"/" {
		t.Errorf("the picker shows %v", shown)
	}
	refusal := func(addresses ...string) string {
		var chosen []probeRunEndpoint
		for _, a := range addresses {
			chosen = append(chosen, probeRunEndpoint{URL: a})
		}
		_, _, err := planProbeRun(target, chosen, nil)
		if err == nil {
			return ""
		}
		return err.Error()
	}
	if got := refusal("https://api.example.test/v1"); got != "nothing was sent. https://api.example.test/v1 is not in scope, because it was not opened "+
		"while recording and nobody allowed it yet. "+howToAllowHost {
		t.Errorf("a host that is not in scope: %q", got)
	}
	if got := refusal(app + "/never"); !strings.Contains(got, "did not answer 200 while you recorded: "+app+"/never") || strings.Contains(got, "scope") {
		t.Errorf("an address nobody recorded: %q", got)
	}
	chosen := []probeRunEndpoint{{URL: app + "/"}, {URL: "https://api.example.test/v1"}}
	if got := probeTargetsLeftOut(LoadScanScope(target), chosen); !strings.HasPrefix(got, "1 endpoint was left out because its host is not in scope: api.example.test. ") {
		t.Errorf("a selection with a host that is not in scope any more: %q", got)
	}
}
