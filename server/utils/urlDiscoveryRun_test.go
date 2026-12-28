package utils

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func scopeWithRules(rules ...ScopeRule) *ScanScope {
	for i := range rules {
		rules[i].Enabled = true
	}
	return newScanScope("app.example.test", nil, rules)
}

// The patterns are the only thing between a crawler and a denied host, so they have to agree with the
// scope on every address, tricks included.
func TestURLPatternsAgreeWithTheScope(t *testing.T) {
	addresses := []string{"https://app.example.test/", "https://app.example.test:8443/x", "https://ADMIN.example.test/x",
		"https://admin.example.test?x", "https://a.admin.example.test/", "https://example.test.evil.test/", "https://evil.test/app.example.test/",
		"https://evil.test/?u=https://app.example.test/", "https://app.example.test@evil.test/", "https://user@app.example.test/",
		"https://evil.test#@app.example.test/", "https://xapp.example.test", "https://appxexample.test/",
		"https://app.example.test/logout", "https://app.example.test//LogOut?next=/", "https://app.example.test/logout;jsessionid=1",
		"https://app.example.test/logouts", "https://app.example.test/shop", "https://app.example.test/shop/1", "https://app.example.test/Shop/1",
		"https://app.example.test/shopping", "https://other.test/logout", "https://other.test/x"}
	for name, s := range map[string]*ScanScope{
		"no rules": newScanScope("app.example.test", nil, nil),
		"deny": scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: "example.test"},
			ScopeRule{Effect: EffectDeny, Kind: KindSubtree, Value: "admin.example.test"}),
		"host":          scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindHost, Value: "app.example.test"}),
		"denied path":   newScanScope("app.example.test", nil, scopeRulesFor(t, "!/logout")),
		"allowed path":  newScanScope("app.example.test", nil, scopeRulesFor(t, "app.example.test/shop", "!app.example.test/shop/1")),
		"parent denies": newScanScope("app.example.test", nil, atLevel(1, scopeRulesFor(t, "!/logout", "!admin.example.test"))),
		"open company":  {open: true, rules: scopeRulesFor(t, "!/logout", "!app.example.test")},
	} {
		allow, deny, exact := s.URLPatterns()
		if !exact || strings.Contains(allow+deny, ",") {
			t.Fatalf("%s: exact=%v allow=%s deny=%s", name, exact, allow, deny)
		}
		for _, u := range addresses {
			got := (allow == "" || regexp.MustCompile(allow).MatchString(u)) && (deny == "" || !regexp.MustCompile(deny).MatchString(u))
			if got != s.AllowsURL(u) {
				t.Errorf("%s: the pattern says %v about %s and the scope says %v", name, got, u, s.AllowsURL(u))
			}
		}
	}
	// A port rule narrows what a pattern can promise, so the crawl has to stay on one host.
	if _, _, exact := scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindHost, Value: "app.example.test", Port: 8443}).URLPatterns(); exact {
		t.Error("a port rule was reported as fully expressed")
	}
}

func TestKatanaStaysInScopeAndWithItsCredentials(t *testing.T) {
	cfg := DefaultKatanaURLConfig()
	rules := scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: "example.test"},
		ScopeRule{Effect: EffectDeny, Kind: KindHost, Value: "admin.example.test"})

	const seed = "https://app.example.test/"
	open, args := confineKatana(cfg, seed, crawlAuth{}, rules)
	hosts := regexp.MustCompile(open.FieldScope)
	if !hosts.MatchString("api.example.test") || !hosts.MatchString("example.test") || hosts.MatchString("notexample.test") || !strings.Contains(joined(args), "-cs ") || !strings.Contains(joined(args), "-cos ") || !strings.Contains(joined(args), "-dr") ||
		!strings.Contains(joined(args), `admin\.example\.test`) {
		t.Errorf("a crawl without credentials runs with %s %v", open.FieldScope, args)
	}
	bound, args := confineKatana(cfg, seed, crawlAuth{Cookie: "session=a", HostOnly: true}, rules)
	hosts = regexp.MustCompile(bound.FieldScope)
	if !hosts.MatchString("app.example.test") || hosts.MatchString("api.example.test") || !strings.Contains(joined(args), "-do") {
		t.Errorf("a crawl with one host's session runs with %s %v", bound.FieldScope, args)
	}
	// Katana's own words lose every page that robots.txt or sitemap.xml names.
	cfg.FieldScope = "fqdn"
	if named, _ := confineKatana(cfg, seed, crawlAuth{}, rules); named.FieldScope != `(?i)^app\.example\.test$` {
		t.Errorf("fqdn went to Katana as %s", named.FieldScope)
	}
	cfg.FieldScope = "rdn"
	ip, args := confineKatana(cfg, "http://10.0.0.18:8080/", crawlAuth{}, newScanScope("10.0.0.18", nil, nil))
	if ip.FieldScope != `(?i)^10\.0\.0\.18$` || !strings.Contains(joined(args), "-dr") {
		t.Errorf("an address without rules went to Katana as %s %v", ip.FieldScope, args)
	}
	// Headers from the settings narrow the crawl to the target's own host and the names below it.
	typed := crawlAuth{}.addTyped("app.example.test", "app.example.test", []NameVal{{Name: "X-Key", Value: "a"}}, "")
	own, _ := confineKatana(cfg, seed, typed, rules)
	hosts = regexp.MustCompile(own.FieldScope)
	if !hosts.MatchString("app.example.test") || !hosts.MatchString("v2.app.example.test") || hosts.MatchString("api.example.test") {
		t.Errorf("a crawl with typed headers runs with %s", own.FieldScope)
	}
}

func TestGoSpiderReadsScriptsOnItsOwnHostOnly(t *testing.T) {
	rules := scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: "example.test"},
		ScopeRule{Effect: EffectDeny, Kind: KindHost, Value: "admin.example.test"})
	cfg, _ := confineGoSpider(GoSpiderURLConfig{Blacklist: `\.png$`}, "https://app.example.test/", &crawlAuth{}, rules)
	white, black := regexp.MustCompile(cfg.Whitelist), regexp.MustCompile(cfg.Blacklist)
	if !white.MatchString("https://app.example.test/a.js") || white.MatchString("https://cdn.test/a.js") {
		t.Errorf("whitelist is %s", cfg.Whitelist)
	}
	if !black.MatchString("https://admin.example.test/") || !black.MatchString("https://app.example.test/a.png") ||
		black.MatchString("https://app.example.test/a") {
		t.Errorf("blacklist is %s", cfg.Blacklist)
	}
	if bare, _ := confineGoSpider(GoSpiderURLConfig{}, "https://app.example.test/", &crawlAuth{}, newScanScope("app.example.test", nil, nil)); !cfg.NoRedirect || !bare.NoRedirect {
		t.Error("GoSpider follows redirects, which it does not check against the scope")
	}
	own, _ := confineGoSpider(GoSpiderURLConfig{Whitelist: "mine"}, "https://app.example.test/", &crawlAuth{}, rules)
	white = regexp.MustCompile(own.Whitelist)
	if !white.MatchString("https://api.example.test/mine") || white.MatchString("https://api.example.test/") || white.MatchString("https://cdn.test/mine") {
		t.Errorf("the operator's own whitelist became %s", own.Whitelist)
	}
	// With credentials a whitelist may not lead off the hosts they are for.
	sent := crawlAuth{Cookie: "sid=1", HostOnly: true}
	own, _ = confineGoSpider(GoSpiderURLConfig{Whitelist: `/shop/`}, "https://app.example.test/", &sent, rules)
	white = regexp.MustCompile(own.Whitelist)
	if !white.MatchString("https://app.example.test/shop/1") || white.MatchString("https://evil.test/shop/1") ||
		white.MatchString("https://evil.test/?u=https://app.example.test/shop/1") || !sent.sends() {
		t.Errorf("a whitelist with a session became %s", own.Whitelist)
	}
	every, note := confineGoSpider(GoSpiderURLConfig{Whitelist: `^https://.*`}, "https://app.example.test/", &sent, rules)
	white = regexp.MustCompile(every.Whitelist)
	if note == "" || !sent.sends() || !white.MatchString("https://app.example.test/a") || white.MatchString("https://api.example.test/a") {
		t.Errorf("a whitelist that admits every host became %s, with the note %q", every.Whitelist, note)
	}
}

func TestAWhitelistIsHeldToTheHostsOfItsCredentials(t *testing.T) {
	hosts, _ := scopeRuleHostPattern(ScopeRule{Kind: KindSubtree, Value: "example.test"})
	for whitelist, want := range map[string]struct{ in, out string }{
		"app.example.test":     {"https://app.example.test/a", "https://evil.test/?u=app.example.test"},
		`app\.example\.test`:   {"https://v2.app.example.test/", "https://api.example.test/"},
		"app.example.test/api": {"https://app.example.test:8443/api/1", "https://app.example.test/x"},
		`\.js$`:                {"https://cdn.example.test/a.js", "https://cdn.test/a.js"},
	} {
		got, ok := bindWhitelist([]string{whitelist, ""}, hosts)
		if !ok || !regexp.MustCompile(got).MatchString(want.in) || regexp.MustCompile(got).MatchString(want.out) {
			t.Errorf("%s became %s, %v", whitelist, got, ok)
		}
	}
	for _, whitelist := range []string{"^https://", "https?://evil", "cdn.test", "("} {
		if got, ok := bindWhitelist([]string{whitelist}, hosts); ok {
			t.Errorf("%s was accepted as %s", whitelist, got)
		}
	}
}

func TestTypedCredentialsGoToTheTargetsOwnHost(t *testing.T) {
	for host, want := range map[string]bool{"app.example.test": true, "V2.App.example.test": true, "example.test": false,
		"api.example.test": false, "xapp.example.test": false, "app.example.test.evil.test": false, "": false} {
		if TypedCredentialsGoTo("App.example.test", host) != want {
			t.Errorf("%q: want %v", host, want)
		}
	}
	if TypedCredentialsGoTo("", "") {
		t.Error("a target without an address got credentials")
	}
	other := crawlAuth{Cookie: "saved=1"}.addTyped("app.example.test", "api.example.test", []NameVal{{Name: "X-Key", Value: "a"}}, "sid=1")
	if other.sendsTyped() || !strings.Contains(other.Withheld, "api.example.test") || other.Cookie == "" {
		t.Errorf("a neighbour is sent %+v", other)
	}
}

// namedServer answers for every host name, so a test can redirect from one to another.
func namedServer(t *testing.T, answer http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(answer)
	prev := statusCheckTransport
	statusCheckTransport = &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}
	t.Cleanup(func() { statusCheckTransport = prev; srv.Close() })
}

// The crawlers may not follow redirects, so the api finds the first page. It asks no host outside the
// scope, and each host gets only what it may be sent.
func TestACrawlStartsWhereItsFirstAddressLeads(t *testing.T) {
	var asked []string
	namedServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Host+r.URL.Path+" "+r.Header.Get("Cookie"))
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/app", http.StatusFound)
		case "/app":
			http.Redirect(w, r, "login?next=%2Fapp#form", http.StatusFound)
		case "/out":
			http.Redirect(w, r, "http://evil.test/x", http.StatusFound)
		case "/api":
			http.Redirect(w, r, "http://api.example.test/x", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	})
	const app = "http://app.example.test"
	authFor := func(host string) crawlAuth { return crawlAuth{Cookie: "for=" + host} }
	for name, scope := range map[string]*ScanScope{"no rules": wholeDomainScope("app.example.test", nil),
		"allowed host": newScanScope("app.example.test", []string{"api.example.test"}, nil), "rules": scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: "example.test"})} {
		for from, want := range map[string]string{"/": app + "/login?next=%2Fapp", "/out": app + "/out", "/loop": app + "/loop",
			"/plain": app + "/plain", "/api": "http://api.example.test/x"} {
			got, auth, refused := crawlStart(context.Background(), app+from, scope, authFor)
			if got != want || auth.Cookie != "for="+extractDomain(want) {
				t.Errorf("%s: %s starts at %s with %s, want %s", name, from, got, auth.Cookie, want)
			}
			if (refused != "") != (from == "/out") || (from == "/out" && refused != "http://evil.test/x") {
				t.Errorf("%s: %s was refused at %q", name, from, refused)
			}
		}
	}
	for _, line := range asked {
		host, cookie, _ := strings.Cut(line, " ")
		host, _, _ = strings.Cut(host, "/")
		if host == "evil.test" || cookie != "for="+host {
			t.Errorf("a request went out as %q", line)
		}
	}
}

// x8 follows no redirect itself. The page a GET address leads to is found for it, on the same host only.
func TestX8IsGivenThePageBehindARedirect(t *testing.T) {
	namedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "app.example.test" && r.Header.Get("X-Key") != "" {
			t.Errorf("%s was sent the headers of app.example.test", r.Host)
		}
		switch {
		case r.URL.Path == "/old" && r.Header.Get("X-Key") == "a":
			http.Redirect(w, r, "/new?b=1", http.StatusFound)
		case r.URL.Path == "/api":
			http.Redirect(w, r, "http://api.example.test/x", http.StatusFound)
		}
	})
	const app = "http://app.example.test"
	g := VerbGroup{Verb: "GET", Host: "app.example.test", Targets: []ParamTarget{{URL: app + "/old"}, {URL: app + "/api"}, {URL: app + "/plain"}}}
	got := followX8Redirects(context.Background(), g, []map[string]string{{"X-Key": "a"}}, newScanScope("app.example.test", nil, nil))
	for i, want := range []string{"/new?b=1", "/api", "/plain"} {
		if got[i].RequestURL() != app+want {
			t.Errorf("x8 is given %s, want %s", got[i].RequestURL(), want)
		}
	}
	if g.Targets[0].ObservedURL != "" {
		t.Error("the plan itself was changed")
	}
	if args := buildX8Args(X8Config{FollowRedirects: true}, g.Mode, "in", "out", []string{"GET"}); strings.Contains(joined(args), "redirect") {
		t.Errorf("x8 is told to follow redirects: %v", args)
	}
}

func TestCompanyKatanaKeepsThePagesOfRobotsAndSitemap(t *testing.T) {
	tool, _ := CompanyToolByKey("katana_company")
	for word, want := range map[string]string{"": `(?i)(?:^|\.)example\.test$`, "fqdn": `(?i)^www\.example\.test$`, "dn": `(?i)example`} {
		settings := map[string]any{"knownFiles": "all"}
		if word != "" {
			settings["fieldScope"] = word
		}
		args, _ := katanaCompanyCommandArgs("https://www.example.test", tool, settings)
		if !containsFlagValue(args, "-fs", want) || countFlag(args, "-fs") != 1 {
			t.Errorf("scope %q: %v", word, args)
		}
	}
	if args, _ := katanaCompanyCommandArgs("https://www.example.test", tool, nil); containsFlag(args, "-fs") {
		t.Errorf("a crawl without those files got a scope of its own: %v", args)
	}
}

// The api's own status check is a request like any other.
func TestStatusCheckStaysInScope(t *testing.T) {
	ctx := triageTestDB(t)
	srv, hits := hitServer(t)
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	target := urlFlowTarget(t, ctx, srv.URL)
	got := processURLGroup(ctx, []string{srv.URL + "/in", "http://localhost" + port + "/out"}, false, uuid.New().String(), "gau", target, LoadScanScope(target))
	// The link itself is worth keeping. Asking its server about it is not allowed.
	if len(got) != 2 || strings.Join(hits(), " ") != "127.0.0.1/in" {
		t.Errorf("kept %d URLs and requested %v, want both kept and only the first requested", len(got), hits())
	}
}

func TestStatusCheckReadsASelfSignedHost(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	defer srv.Close()
	if got := fetchStatusCode(context.Background(), srv.URL); got != http.StatusTeapot {
		t.Errorf("status is %d, want 418", got)
	}
}

type answerFunc func(*http.Request) (int, string, string)

func (f answerFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	status, location, body := f(r)
	resp := &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"text/plain"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}
	if location != "" {
		resp.Header.Set("Location", location)
	}
	return resp, nil
}

// A server that sends every address to https used to make every address look real.
func TestValidateJudgesWhatIsBehindAnHTTPSRedirect(t *testing.T) {
	client := NewScanClient(nil, 5*time.Second, "", nil)
	client.http = NewNoFollowClient(&http.Client{Transport: answerFunc(func(r *http.Request) (int, string, string) {
		if r.URL.Scheme == "http" {
			return http.StatusMovedPermanently, "https://" + r.Host + r.URL.RequestURI(), ""
		}
		if r.URL.Path == "/real" && r.URL.RawQuery == "a=1" {
			return http.StatusOK, "", "the real page, long enough to be compared with something else"
		}
		return http.StatusNotFound, "", "not found"
	})})
	run := &validationRun{ctx: context.Background(), client: client, budget: NewHostBudget(), notFoundOK: true,
		controls: map[string]ResponseFingerprint{}, controlBad: map[string]bool{}, controlURLs: map[string]string{}}
	for u, want := range map[string]string{
		"http://app.example.test/real?a=1": "valid.distinct",
		"http://app.example.test/gone":     "ruled_out.hard_404",
	} {
		c := validationCandidate{id: "1", key: "k", url: u, canonicalURL: "http://app.example.test/x", method: "GET",
			path: u[len("http://app.example.test"):]}
		if v := run.probeEndpoint(c); v.ReasonCode != want || v.URL != c.canonicalURL || v.Evidence["requested_url"] != u {
			t.Errorf("%s: %s about %s (%v), want %s", u, v.ReasonCode, v.URL, v.Evidence["requested_url"], want)
		} else if v.MovedTo != strings.Replace(u, "http:", "https:", 1) {
			t.Errorf("%s: later tools are sent to %q", u, v.MovedTo)
		}
	}
}

func TestATransportRedirectIsFollowedBeforeJudging(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"http://app.example.test/a?b=1", "https://app.example.test/a?b=1", true},
		{"http://app.example.test/", "https://app.example.test", true},
		{"https://app.example.test:443/a", "https://app.example.test/a", true},
		{"http://app.example.test:8443/a", "https://app.example.test:8443/a", true},
		{"http://app.example.test/a", "https://app.example.test/", false},
		{"http://app.example.test/a", "https://www.example.test/a", false},
		{"http://app.example.test/a?b=1", "https://app.example.test/a", false},
		{"http://app.example.test/a", "https://app.example.test:8443/a", false},
		{"http://app.example.test/a", "http://app.example.test/a", false},
		{"http://app.example.test/a", "/a", false},
	} {
		if got := redirectOnlyChangesTransport(c.from, c.to); got != c.want {
			t.Errorf("%s to %s: got %v, want %v", c.from, c.to, got, c.want)
		}
	}
}

func TestFfufSaysWhyAStepDidNotStart(t *testing.T) {
	out := "Encountered error(s): 2 errors occured.\n\t* stat /wordlists/a: no such file or directory\n\t* Either -w or --input-cmd flag is required\n\nFuzz Faster U Fool - v2.1.0\n"
	if got := ffufErrorLine(out); got != "stat /wordlists/a: no such file or directory" {
		t.Errorf("reason is %q", got)
	}
	if got := ffufErrorLine("[Status: 200] * 1"); got != "" {
		t.Errorf("a normal run gave the reason %q", got)
	}
}

// The host line carries the port, and a rule about a port has to see it.
func TestAFuzzStepIsCheckedWithItsPort(t *testing.T) {
	raw := "GET /{{p01}}?a=1 HTTP/1.1\r\nHost: App.example.test:8443\r\n\r\nHost: elsewhere.test"
	got := fuzzRequestURL(raw, "")
	if got != "https://app.example.test:8443/{{p01}}?a=1" {
		t.Errorf("the step goes to %q", got)
	}
	scope := scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindHost, Value: "app.example.test"},
		ScopeRule{Effect: EffectDeny, Kind: KindHost, Value: "app.example.test", Port: 8443})
	if scope.AllowsURL(got) || !scope.AllowsURL("https://app.example.test/x") {
		t.Error("the port rule did not decide")
	}
}

func TestAWordlistPathFfufCannotReadIsNotHandedOver(t *testing.T) {
	if got, err := readableWordlistPath("id", "/app/wordlists/ffuf/plain.txt"); err != nil || got != "/app/wordlists/ffuf/plain.txt" {
		t.Errorf("a plain name became %q, %v", got, err)
	}
	if got, err := readableWordlistPath("id", "/etc/a,b.txt"); err == nil {
		t.Errorf("a file outside the wordlist folder was accepted as %q", got)
	}
}
