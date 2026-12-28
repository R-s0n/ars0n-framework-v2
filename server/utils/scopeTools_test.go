package utils

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// denies is a target app.example.test that must be left alone in two places: a whole host and one path.
func denies(t *testing.T) *ScanScope {
	t.Helper()
	return wholeDomainScope("app.example.test", scopeRulesFor(t, "!cdn.example.test", "!app.example.test/admin"))
}

func TestAClientFollowsRedirectsInScopeOnly(t *testing.T) {
	asked := map[string]bool{}
	namedServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked[r.Host+r.URL.Path] = true
		w.Header().Set("Location", map[string]string{
			"/to-host": "http://cdn.example.test/x", "/to-path": "http://app.example.test/admin/x", "/to-page": "/home",
		}[r.URL.Path])
		if w.Header().Get("Location") != "" {
			w.WriteHeader(http.StatusFound)
		}
	})
	client := &http.Client{Transport: statusCheckTransport, CheckRedirect: denies(t).FollowInScope(10)}
	for path, status := range map[string]int{"/to-host": 302, "/to-path": 302, "/to-page": 200} {
		resp, err := client.Get("http://app.example.test" + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("%s ended with %d, want %d", path, resp.StatusCode, status)
		}
	}
	if asked["cdn.example.test/x"] || asked["app.example.test/admin/x"] || !asked["app.example.test/home"] {
		t.Errorf("asked for %v", asked)
	}
}

func TestARecordedRequestIsSentInScopeOnly(t *testing.T) {
	scope := newScanScope("app.example.test", nil, scopeRulesFor(t, "!cdn.example.test", "!/logout", "@login.other.test"))
	for request, sent := range map[string]bool{
		"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n":                  true,
		"GET /account?x=/logout HTTP/1.1\r\nHost: app.example.test\r\n\r\n": true,
		"POST /token HTTP/1.1\r\nHost: login.other.test\r\n\r\n":            true,
		"GET /%6cogout HTTP/1.1\r\nHost: app.example.test\r\n\r\n":          false,
		"GET //a/../logout HTTP/1.1\r\nHost: app.example.test\r\n\r\n":      false,
		"GET /a.js HTTP/1.1\r\nHost: cdn.example.test\r\n\r\n":              false,
		"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n":                        false,
	} {
		why := replayRefusal(scope, request, "")
		if (why == "") != sent {
			t.Errorf("%q: refusal is %q, want sent=%v", request, why, sent)
		}
	}
	if _, _, _, _, err := sendInScope(scope, "", "GET /logout HTTP/1.1\r\nHost: app.example.test\r\n\r\n", "", nil); err == nil || !strings.Contains(err.Error(), "is not in scope") {
		t.Errorf("a request for a denied path ended with %v", err)
	}
}

func TestCrawlersOfAWildcardTargetGetTheRules(t *testing.T) {
	scope := denies(t)
	argv := goSpiderScopeArgs([]string{"gospider", "-s", "https://app.example.test", "--blacklist", `\.png$`}, "https://app.example.test", scope)
	value := func(flag string) *regexp.Regexp { return regexp.MustCompile(argv[slices.Index(argv, flag)+1]) }
	black, white := value("--blacklist"), value("--whitelist")
	for address, asked := range map[string]bool{
		"https://app.example.test/":               true,
		"https://api.example.test/a":              true,
		"https://app.example.test/administration": true,
		"https://app.example.test/Admin?x":        false,
		"https://cdn.example.test/a.js":           false,
		"https://app.example.test/a.png":          false,
		"https://other.test/":                     false,
	} {
		if got := white.MatchString(address) && !black.MatchString(address); got != asked {
			t.Errorf("GoSpider asks for %s: %v, want %v (%v)", address, got, asked, argv)
		}
	}
	if !slices.Contains(argv, "--no-redirect") {
		t.Error("GoSpider follows redirects, which it does not check against the scope")
	}

	if args := cewlScopeArgs(newScanScope("app.example.test", nil, scopeRulesFor(t, "!cdn.example.test")), "https://app.example.test", ""); args != nil {
		t.Errorf("CeWL got %v without a path rule. It stays on one host by itself", args)
	}
	args := cewlScopeArgs(scope, "https://app.example.test", "")
	if len(args) != 2 || !strings.Contains(args[1], "(?!") || !strings.Contains(args[1], "admin") {
		t.Errorf("CeWL got %v", args)
	}
}

func TestASignedInCrawlLeavesSignOutPagesOut(t *testing.T) {
	scope := newScanScope("app.example.test", nil, nil)
	const seed = "https://app.example.test/"
	signedIn := crawlAuth{Cookie: "sid=1", HostOnly: true}
	_, args := confineKatana(DefaultKatanaURLConfig(), seed, signedIn, scope)
	katana := regexp.MustCompile(args[slices.Index(args, "-cos")+1])
	spider, _ := confineGoSpider(GoSpiderURLConfig{}, seed, &signedIn, scope)
	goSpider := regexp.MustCompile(spider.Blacklist)
	for address, left := range map[string]bool{
		seed + "logout": true, seed + "users/sign_out": true, seed + "auth/Log-Off?next=/": true, seed + "logout.php": true,
		seed + "login": false, seed + "blog-offers": false, seed + "search?q=/logout": false, seed + "catalogout": false,
	} {
		if katana.MatchString(address) != left || goSpider.MatchString(address) != left {
			t.Errorf("%s: left out by Katana %v and GoSpider %v, want %v", address, katana.MatchString(address), goSpider.MatchString(address), left)
		}
	}
	if _, args := confineKatana(DefaultKatanaURLConfig(), seed, crawlAuth{}, scope); slices.Contains(args, "-cos") {
		t.Errorf("a crawl without a session left pages out: %v", args)
	}
}

func TestNucleiLeavesTemplatesForDeniedPathsOut(t *testing.T) {
	scope := newScanScope("app.example.test", nil, scopeRulesFor(t, "!cdn.example.test", "!app.example.test/shop/admin"))
	if pattern := nucleiDeniedPaths(newScanScope("app.example.test", nil, scopeRulesFor(t, "!cdn.example.test")), []string{"https://app.example.test"}); pattern != "" {
		t.Errorf("without a path rule the pattern is %s", pattern)
	}
	// A template appends its path to the address of the target, which can have one of its own.
	for target, lines := range map[string]map[string]bool{
		"https://app.example.test": {
			`  - "{{BaseURL}}/shop/admin/login"`: true, `GET /Shop/Admin HTTP/1.1`: true, `  - "{{BaseURL}}/shop/administration"`: false, `        - '/shop/admin/login.php'`: true, `      path: /shop/admin`: true, `  - "{{BaseURL}}/admin"`: false,
		},
		"https://app.example.test/shop": {`  - "{{BaseURL}}/admin"`: true, `  - "{{BaseURL}}/login"`: false},
	} {
		pattern := regexp.MustCompile("(?i)" + nucleiDeniedPaths(scope, []string{target}))
		for line, left := range lines {
			if pattern.MatchString(line) != left {
				t.Errorf("target %s, template line %q: left out %v, want %v", target, line, !left, left)
			}
		}
	}
	args, _, err := nucleiScopeArgs(context.Background(), newScanScope("app.example.test", nil, nil), "", []string{"https://app.example.test"}, "")
	if err != nil || !slices.Contains(args, "-fhr") {
		t.Errorf("Nuclei runs with %v (%v), so a template may follow a redirect to any host", args, err)
	}
}

func TestTheBrowserOfNucleiOpensNoDeniedHost(t *testing.T) {
	args := nucleiBrowserScopeArgs(newScanScope("example.test", nil, scopeRulesFor(t, "!dev.example.test", "!=one.example.test", "!*.below.example.test", "!/logout")))
	want := `"--host-resolver-rules=MAP dev.example.test ~NOTFOUND,MAP *.dev.example.test ~NOTFOUND,MAP one.example.test ~NOTFOUND,MAP *.below.example.test ~NOTFOUND"`
	if len(args) != 2 || args[0] != "-ho" || args[1] != want {
		t.Errorf("the browser gets %q, want %s", args, want)
	}
	if args := nucleiBrowserScopeArgs(newScanScope("example.test", nil, nil)); args != nil {
		t.Errorf("without a rule the browser gets %q", args)
	}
}

func TestDNSToolsLeaveDeniedNamesOut(t *testing.T) {
	scope := newScanScope("example.test", nil, scopeRulesFor(t, "!dev.example.test", "!=one.example.test", "!*.below.example.test", "!/logout", "!elsewhere.test"))
	pattern := regexp.MustCompile("(?i)" + dnsNamesOutOfScope(scope, "example.test"))
	for name, left := range map[string]bool{
		"dev.example.test": true, "api.dev.example.test": true, "one.example.test": true, "a.below.example.test": true,
		"mydev.example.test": false, "a.one.example.test": false, "below.example.test": false, "www.example.test": false,
	} {
		if pattern.MatchString(name) != left {
			t.Errorf("%s: left out %v, want %v", name, !left, left)
		}
	}
	if args := strings.Join(amassScopeArgs(scope), " "); !strings.Contains(args, "-bl dev.example.test") {
		t.Errorf("Amass got %q", args)
	}
	if !scope.shutsOutDomain("dev.example.test") || scope.shutsOutDomain("example.test") {
		t.Error("a denied domain must not be brute forced, and the rest of the target must")
	}
}

func TestFfufTriesNoWordThatLeadsOutOfScope(t *testing.T) {
	useFakeDocker(t, "", 0)
	useFuzzWordlists(t, map[string]string{"/words.txt": "admin login admin/users %61dmin"})
	ctx := context.Background()
	list, left, err := ffufWordlistInScope(ctx, denies(t), "https://app.example.test/FUZZ", "FUZZ", "", "/words.txt", "/copy.txt")
	if err != nil || list != "/copy.txt" || left != 3 {
		t.Errorf("list %q, %d left out, %v", list, left, err)
	}
	if list, left, err = ffufWordlistInScope(ctx, newScanScope("app.example.test", nil, nil), "https://app.example.test/FUZZ", "FUZZ", "", "/words.txt", "/copy.txt"); err != nil || list != "/words.txt" || left != 0 {
		t.Errorf("without a path rule: list %q, %d left out, %v", list, left, err)
	}
	if _, _, err = ffufWordlistInScope(ctx, denies(t), "https://cdn.example.test/FUZZ", "FUZZ", "", "/words.txt", "/copy.txt"); err == nil {
		t.Error("a run against a denied host was started")
	}
}

func TestHttpxAsksHostsInScopeOnly(t *testing.T) {
	scope := wholeDomainScope("example.test", scopeRulesFor(t, "!cdn.example.test", "!api.example.test/admin", "!/logout"))
	hosts := []string{"www.example.test", "cdn.example.test", "api.example.test"}
	for path, want := range map[string]string{"": "www.example.test api.example.test", "/admin": "www.example.test", "/x, /logout": ""} {
		kept, _ := KeepInScope(scope, hosts, httpxAddresses(scope, &HttpxScanConfig{Path: path}))
		if strings.Join(kept, " ") != want {
			t.Errorf("with the path %q httpx asks %v, want %s", path, kept, want)
		}
	}
}

func TestThePortScanLeavesDeniedAddressesOut(t *testing.T) {
	ctx := triageTestDB(t)
	company, _, _ := scopeFamily(t, ctx)
	saveRules(t, ctx, company, "!cdn.example.test", "!=192.0.2.7", "!=192.0.2.8:8443")
	prev := lookupHostAddrs
	lookupHostAddrs = func(_ context.Context, name string) ([]string, error) {
		return map[string][]string{"cdn.example.test": {"192.0.2.9"}}[name], nil
	}
	defer func() { lookupHostAddrs = prev }()

	scope := LoadScanScope(company)
	if out := addressesOfDeniedNames(ctx, company, scope); !out["192.0.2.9"] || out["192.0.2.8"] {
		t.Errorf("the addresses of denied hosts are %v", out)
	}
	plan := ipPortScanPlan{Scope: scope}
	for ip, want := range map[string]int{"192.0.2.7": 0, "192.0.2.8": 1, "192.0.2.10": 2} {
		if got := plan.portsInScope(ip, []int{443, 8443}); len(got) != want {
			t.Errorf("%s is asked on %v, want %d ports", ip, got, want)
		}
	}
}

func TestRunnersReadTheRules(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "*.example.test")
	if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET type = 'Wildcard' WHERE id = $1`, target); err != nil {
		t.Fatal(err)
	}
	saveRules(t, ctx, target, "!cdn.example.test", "!/logout")

	// The list every tool after httpx works from.
	runID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO httpx_scans (scan_id, domain, status, error, result, scope_target_id) VALUES ($1, 'example.test', 'success', 'Two hosts gave no answer', $2, $3)`,
		runID, `{"url":"https://app.example.test"}`+"\n"+`{"url":"https://cdn.example.test"}`, target); err != nil {
		t.Fatal(err)
	}
	kept, left, err := LiveWebServersInScope(ctx, target)
	if err != nil || strings.Join(kept, " ") != "https://app.example.test" || left != 1 {
		t.Errorf("kept %v, left out %d, %v", kept, left, err)
	}
	NoteLeftOut("httpx", runID, left)
	var note string
	if err := dbPool.QueryRow(ctx, `SELECT COALESCE(error, '') FROM httpx_scans WHERE scan_id = $1`, runID).Scan(&note); err != nil || note != "Two hosts gave no answer. "+LeftOutOfScope(1) {
		t.Errorf("the run says %q (%v), which does not show in full sentences that an address was left out", note, err)
	}

	// The repeater warns, sends nothing, and sends once the person says so.
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	send := func(confirmed bool) replaySendResponse {
		body, _ := json.Marshal(replaySendPayload{RawRequest: "GET /logout HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n",
			BaseURL: srv.URL, ScopeTargetID: target, SendOutOfScope: confirmed})
		rec := httptest.NewRecorder()
		SendReplayRequest(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body))))
		var got replaySendResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err, rec.Body.String())
		}
		return got
	}
	if got := send(false); !got.OutOfScope || hits != 0 || !strings.Contains(got.Error, "not in scope") {
		t.Errorf("without a yes: %+v, %d requests", got, hits)
	}
	if got := send(true); got.OutOfScope || hits != 1 {
		t.Errorf("with a yes: %+v, %d requests", got, hits)
	}
}

func saveRules(t *testing.T, ctx context.Context, targetID string, rules ...string) {
	t.Helper()
	for _, r := range scopeRulesFor(t, rules...) {
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO scope_rules (scope_target_id, effect, kind, value, within, port, path, blast, canonical)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''), NULLIF($6::int, 0), $7, 'narrow', $8)`,
			targetID, r.Effect, r.Kind, r.Value, r.Within, r.Port, r.Path, CanonicalScopeText(r)); err != nil {
			t.Fatal(err)
		}
	}
}
