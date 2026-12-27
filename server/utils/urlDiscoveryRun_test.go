package utils

import (
	"context"
	"io"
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
		"https://evil.test#@app.example.test/", "https://xapp.example.test", "https://appxexample.test/"}
	for name, s := range map[string]*ScanScope{
		"no rules": newScanScope("app.example.test", nil, nil),
		"deny": scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: "example.test"},
			ScopeRule{Effect: EffectDeny, Kind: KindSubtree, Value: "admin.example.test"}),
		"host": scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindHost, Value: "app.example.test"}),
	} {
		allow, deny, exact := s.URLPatterns()
		if !exact || strings.Contains(allow+deny, ",") {
			t.Fatalf("%s: exact=%v allow=%s deny=%s", name, exact, allow, deny)
		}
		for _, u := range addresses {
			got := regexp.MustCompile(allow).MatchString(u) && (deny == "" || !regexp.MustCompile(deny).MatchString(u))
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
	if ip.FieldScope != `(?i)^10\.0\.0\.18$` || strings.Contains(joined(args), "-dr") {
		t.Errorf("an address without rules went to Katana as %s %v", ip.FieldScope, args)
	}
}

func TestGoSpiderReadsScriptsOnItsOwnHostOnly(t *testing.T) {
	rules := scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: "example.test"},
		ScopeRule{Effect: EffectDeny, Kind: KindHost, Value: "admin.example.test"})
	cfg := confineGoSpider(GoSpiderURLConfig{Blacklist: `\.png$`}, "https://app.example.test/", crawlAuth{}, rules)
	white, black := regexp.MustCompile(cfg.Whitelist), regexp.MustCompile(cfg.Blacklist)
	if !white.MatchString("https://app.example.test/a.js") || white.MatchString("https://cdn.test/a.js") {
		t.Errorf("whitelist is %s", cfg.Whitelist)
	}
	if !black.MatchString("https://admin.example.test/") || !black.MatchString("https://app.example.test/a.png") ||
		black.MatchString("https://app.example.test/a") {
		t.Errorf("blacklist is %s", cfg.Blacklist)
	}
	if !cfg.NoRedirect {
		t.Error("a target with scope rules lets GoSpider follow redirects, which it does not check")
	}
	if own := confineGoSpider(GoSpiderURLConfig{Whitelist: "mine"}, "https://app.example.test/", crawlAuth{}, rules); own.Whitelist != "mine" {
		t.Errorf("the operator's own whitelist became %s", own.Whitelist)
	}
}

// The crawlers may not follow redirects where that could leave the scope, so the api finds the first page.
func TestACrawlStartsWhereItsFirstAddressLeads(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/app", http.StatusFound)
		case "/app":
			http.Redirect(w, r, "login?next=%2Fapp#form", http.StatusFound)
		case "/away":
			http.Redirect(w, r, strings.Replace("http://"+r.Host, "127.0.0.1", "localhost", 1)+"/x", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	defer srv.Close()
	scope := newScanScope("127.0.0.1", nil, nil)
	for from, want := range map[string]string{"/": "/login?next=%2Fapp", "/away": "/away", "/loop": "/loop", "/plain": "/plain"} {
		if got := crawlStart(context.Background(), srv.URL+from, crawlAuth{}, scope); got != srv.URL+want {
			t.Errorf("%s starts at %s, want %s", from, got, want)
		}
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
