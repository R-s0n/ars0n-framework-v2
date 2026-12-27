package utils

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Building a context by hand, because the real loaders read the database. What is under test is the
// lookup and merge rules, which is where the defects were.
func ctxWith(host, domain *ScopedAuthMaterial, hostKey, domainKey string) *ScopedAuthContext {
	c := &ScopedAuthContext{
		byHost:   map[string]*ScopedAuthMaterial{},
		byDomain: map[string]*ScopedAuthMaterial{},
	}
	if host != nil {
		c.byHost[hostKey] = host
	}
	if domain != nil {
		c.byDomain[domainKey] = domain
	}
	return c
}

// The defect that made the Session Manager a no-op: a token scoped to a registrable domain was
// filed as though the domain were a host, so no real host ever matched it.
func TestDeclaredDomainHeaderReachesHostsUnderThatDomain(t *testing.T) {
	c := &ScopedAuthContext{
		byHost:   map[string]*ScopedAuthMaterial{},
		byDomain: map[string]*ScopedAuthMaterial{},
	}
	c.addDomainHeader("fabrikam.example", "Authorization", "Bearer live-token")

	for _, host := range []string{"api.dev.fabrikam.example", "global.cdn.mercury-dev.fabrikam.example", "fabrikam.example"} {
		m, why := c.For(host)
		if m == nil {
			t.Errorf("%s: no material (%s); a declared domain token must reach hosts under it", host, why)
			continue
		}
		if m.Headers["Authorization"] != "Bearer live-token" {
			t.Errorf("%s: Authorization = %q", host, m.Headers["Authorization"])
		}
	}

	// It must still not travel outside the declared domain.
	if m, _ := c.For("api.example.com"); m != nil {
		t.Errorf("token leaked to an unrelated host: %+v", m)
	}
}

// The documented contract: the Session Manager overlays the guesses. It could not, because inferred
// material was keyed by host and declared material by domain, so For() returned the guess and never
// looked at the declaration.
func TestDeclaredTokenOverridesInferredCapture(t *testing.T) {
	inferred := &ScopedAuthMaterial{
		Host:    "api.dev.fabrikam.example",
		Headers: map[string]string{"Authorization": "Bearer STALE-from-capture"},
		Cookies: "sid=old",
		Source:  "manual_crawl",
	}
	c := ctxWith(inferred, nil, "api.dev.fabrikam.example", "")
	c.addDomainHeader("fabrikam.example", "Authorization", "Bearer FRESH-declared")

	m, _ := c.For("api.dev.fabrikam.example")
	if m == nil {
		t.Fatal("no material")
	}
	if m.Headers["Authorization"] != "Bearer FRESH-declared" {
		t.Errorf("Authorization = %q, want the declared token to win", m.Headers["Authorization"])
	}
	// The parts the operator did not replace survive.
	if m.Cookies != "sid=old" {
		t.Errorf("cookies = %q, want the inferred cookie kept", m.Cookies)
	}
}

// An inferred header must never travel across a domain, which is the rule the domain layer had to
// preserve while being made reachable.
func TestInferredHostHeaderDoesNotTravel(t *testing.T) {
	inferred := &ScopedAuthMaterial{
		Host:    "app.fabrikam.example",
		Headers: map[string]string{"Authorization": "Bearer captured-on-app"},
		Source:  "manual_crawl",
	}
	c := ctxWith(inferred, nil, "app.fabrikam.example", "")

	if m, _ := c.For("api.fabrikam.example"); m != nil {
		t.Errorf("an inferred header reached a sibling host: %+v", m)
	}
}

// A domain-scoped cookie still behaves like a browser cookie.
func TestDomainCookieStillTravels(t *testing.T) {
	c := &ScopedAuthContext{
		byHost:   map[string]*ScopedAuthMaterial{},
		byDomain: map[string]*ScopedAuthMaterial{},
	}
	c.addDomainCookie("fabrikam.example", "sid=abc")

	m, _ := c.For("api.dev.fabrikam.example")
	if m == nil || m.Cookies != "sid=abc" {
		t.Fatalf("domain cookie did not reach a subdomain: %+v", m)
	}
}

// Query-borne credentials were parsed, stored, previewed in the UI, exercised by Validate, and then
// never sent by any scan. They have to reach the wire.
func TestQueryParamCredentialIsAppliedToTheURL(t *testing.T) {
	c := &ScopedAuthContext{
		byHost:   map[string]*ScopedAuthMaterial{},
		byDomain: map[string]*ScopedAuthMaterial{},
	}
	c.addScopedQueryParam(true, "fabrikam.example", "access_token", "secret123")

	m, _ := c.For("api.fabrikam.example")
	if m == nil {
		t.Fatal("no material for a query-scoped token")
	}

	req, err := http.NewRequest("GET", "https://api.fabrikam.example/v1/me?page=2", nil)
	if err != nil {
		t.Fatal(err)
	}
	applied, withheld := m.Apply(req)
	if !applied {
		t.Fatalf("query credential not applied: %s", withheld)
	}
	q := req.URL.Query()
	if q.Get("access_token") != "secret123" {
		t.Errorf("access_token = %q", q.Get("access_token"))
	}
	// The caller's own parameters must survive; a credential that eats the query changes the request
	// being measured.
	if q.Get("page") != "2" {
		t.Errorf("existing query parameter was lost: page = %q", q.Get("page"))
	}
}

// Apply reports honestly, because a result row records whether it was measured authenticated.
func TestApplyReportsNothingWhenThereIsNothing(t *testing.T) {
	var m *ScopedAuthMaterial
	req, _ := http.NewRequest("GET", "https://example.com/", nil)
	if applied, why := m.Apply(req); applied || why == "" {
		t.Errorf("nil material reported applied=%v why=%q", applied, why)
	}

	empty := &ScopedAuthMaterial{Host: "example.com"}
	if applied, why := empty.Apply(req); applied || why == "" {
		t.Errorf("empty material reported applied=%v why=%q", applied, why)
	}
}

// authMaterialSource must never return an empty string, which would render as an authenticated row
// with no stated provenance.
func TestAuthMaterialSourceIsAlwaysNamed(t *testing.T) {
	if got := authMaterialSource(nil); got != "none" {
		t.Errorf("nil -> %q, want none", got)
	}
	if got := authMaterialSource(&ScopedAuthMaterial{}); got != "unknown" {
		t.Errorf("sourceless -> %q, want unknown", got)
	}
	if got := authMaterialSource(&ScopedAuthMaterial{Source: "session_manager"}); got != "session_manager" {
		t.Errorf("got %q", got)
	}
}

// merge must not mutate either operand: For() calls it on shared map entries on every lookup, so a
// mutating merge would accumulate one host's credentials onto another's.
func TestMergeDoesNotMutateOperands(t *testing.T) {
	host := &ScopedAuthMaterial{Headers: map[string]string{"X-A": "1"}, Cookies: "c=1", Source: "manual_crawl"}
	domain := &ScopedAuthMaterial{Headers: map[string]string{"X-B": "2"}, Source: "session_manager"}

	got := host.merge("h", domain)
	if len(host.Headers) != 1 || host.Headers["X-B"] != "" {
		t.Errorf("host operand was mutated: %+v", host.Headers)
	}
	if len(domain.Headers) != 1 || domain.Headers["X-A"] != "" {
		t.Errorf("domain operand was mutated: %+v", domain.Headers)
	}
	if got.Headers["X-A"] != "1" || got.Headers["X-B"] != "2" {
		t.Errorf("merge lost a header: %+v", got.Headers)
	}
	if got.Cookies != "c=1" {
		t.Errorf("merge lost the cookie: %q", got.Cookies)
	}
}

// jwtWithExp builds an unsigned JWT carrying only an exp claim. expiredBearer never verifies a
// signature, so a real one would add nothing to the test.
func jwtWithExp(exp int64) string {
	body := base64.RawURLEncoding.EncodeToString([]byte(
		`{"exp":` + strconv.FormatInt(exp, 10) + `}`))
	return "Bearer eyJhbGciOiJSUzI1NiJ9." + body + ".c2ln"
}

// The defect this guards: a captured or configured bearer whose exp has passed used to be sent
// anyway, and the resulting 401s were recorded as evidence about the endpoint rather than as a dead
// credential. Measured against a target issuing 900-second tokens.
func TestExpiredBearerRecognisesADeadToken(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{"expired an hour ago", jwtWithExp(time.Now().Add(-time.Hour).Unix()), true},
		{"expired just past the skew", jwtWithExp(time.Now().Add(-90 * time.Second).Unix()), true},
		{"still live", jwtWithExp(time.Now().Add(10 * time.Minute).Unix()), false},
		{"milliseconds, expired", jwtWithExp(time.Now().Add(-time.Hour).UnixMilli()), true},
		{"milliseconds, live", jwtWithExp(time.Now().Add(10 * time.Minute).UnixMilli()), false},

		// Everything below must read as NOT expired. Refusing to send a credential merely because it
		// is unfamiliar would break every non-JWT the loader handles: API keys, opaque session
		// strings, CSRF tokens.
		{"opaque api key", "0f8b2c1d4e", false},
		{"not three segments", "Bearer aaa.bbb", false},
		{"undecodable payload", "Bearer eyJhbGciOiJIUzI1NiJ9.!!!not-base64!!!.sig", false},
		{"no exp claim", "Bearer eyJhbGciOiJIUzI1NiJ9." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u1"}`)) + ".sig", false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := expiredBearer(tc.value); got != tc.want {
				t.Errorf("expiredBearer(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

// A token expiring within the skew window is still sent. Without the allowance, a token with four
// seconds left would be dropped and the request would go out anonymous, which is strictly worse than
// sending something that is about to expire.
func TestExpiredBearerAllowsSkew(t *testing.T) {
	if expiredBearer(jwtWithExp(time.Now().Add(-5 * time.Second).Unix())) {
		t.Error("a token five seconds past exp should still be sent; the skew allowance is 30s")
	}
}

// Contexts assembled by hand - every test above, and the crawler path in urlCrawlerConfigUtils.go -
// carry no scope target, so there is nothing to re-read. refreshIfStale must leave them completely
// alone no matter how old loadedAt looks, or For() would blank material that was set deliberately.
func TestHandBuiltContextIsNeverRefreshed(t *testing.T) {
	c := ctxWith(&ScopedAuthMaterial{
		Headers: map[string]string{"Authorization": "Bearer live"},
	}, nil, "app.target.com", "")
	c.loadedAt = time.Now().Add(-24 * time.Hour) // far past the TTL

	material, reason := c.For("app.target.com")
	if material == nil {
		t.Fatalf("hand-built material was dropped by the refresh path: %s", reason)
	}
	if material.Headers["Authorization"] != "Bearer live" {
		t.Errorf("header lost: %+v", material.Headers)
	}
	if !c.HasAny() {
		t.Error("HasAny went false on a hand-built context")
	}
}

// For() is called from concurrent request goroutines and now takes locks and can swap the maps.
// Run with -race: this fails loudly if the refresh path and the readers disagree about locking.
func TestConcurrentLookupsAreSafe(t *testing.T) {
	c := ctxWith(&ScopedAuthMaterial{
		Headers: map[string]string{"Authorization": "Bearer live"},
		Cookies: "s=1",
	}, nil, "app.target.com", "")

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if m, _ := c.For("app.target.com"); m == nil {
				t.Error("lost material under concurrent lookup")
			}
			_ = c.HasAny()
		}()
	}
	wg.Wait()
}

// The credential loaders are reached from the request-flow runner and the parameter tools now, and
// those have unit tests that exercise the send path with no database. pgxpool panics on a nil
// receiver rather than returning an error, so a missing guard is a crash and not a failed query.
func TestCredentialLoadersSurviveWithNoDatabase(t *testing.T) {
	if dbPool != nil {
		t.Skip("this test is about the no-database case")
	}
	// Each of these reaches a dbPool call and must not panic.
	if c := buildScopedAuthContext("some-target-id"); c == nil || c.HasAny() {
		t.Errorf("expected an empty context with no database, got %+v", c)
	}
	if _, host, _ := ScopeTargetBase("some-target-id"); host != "" {
		t.Errorf("expected no host with no database, got %q", host)
	}
	if got := ParamAuthHeaders(LoadScopedAuthContext("some-target-id"), "example.com", []map[string]string{{"X-A": "1"}}); len(got) != 1 {
		t.Errorf("configured headers should survive with no database, got %v", got)
	}
}

// ---------------------------------------------------------------------------------------------
// Which cookie a request carries
// ---------------------------------------------------------------------------------------------

func TestMergeCookieHeadersKeepsOneCookiePerName(t *testing.T) {
	cases := []struct{ base, over, want string }{
		{"sid=old; theme=dark", "sid=new", "sid=new; theme=dark"},
		{"", "sid=new", "sid=new"},
		{"sid=old", "", "sid=old"},
		{"sid=a; sid=b", "", "sid=a"},
		{"a=1;b=x=y ;", "c=3", "a=1; b=x=y; c=3"},
	}
	for _, tc := range cases {
		if got := mergeCookieHeaders(tc.base, tc.over); got != tc.want {
			t.Errorf("mergeCookieHeaders(%q, %q) = %q, want %q", tc.base, tc.over, got, tc.want)
		}
	}
}

func TestCookiePrecedenceAcrossTheFourLayers(t *testing.T) {
	c := ctxWith(
		&ScopedAuthMaterial{Cookies: "a=host; b=host; c=host", Source: "manual_crawl"},
		&ScopedAuthMaterial{Cookies: "a=elsewhere; b=elsewhere; c=elsewhere; d=elsewhere", Source: "manual_crawl"},
		"app.fabrikam.example", "fabrikam.example")
	c.addDomainCookie("fabrikam.example", "a=domain-token")
	c.addDomainCookie("fabrikam.example", "b=domain-token")
	c.addHostCookie("app.fabrikam.example", "a=host-token")

	m, _ := c.For("app.fabrikam.example")
	if m == nil {
		t.Fatal("no material")
	}
	if want := "a=host-token; b=domain-token; c=host; d=elsewhere"; m.Cookies != want {
		t.Errorf("cookies = %q, want %q", m.Cookies, want)
	}
	if m.Source != "manual_crawl+session_manager" {
		t.Errorf("source = %q", m.Source)
	}
}

func TestSettableCookieDomain(t *testing.T) {
	cases := []struct{ attribute, host, want string }{
		{".fabrikam.example", "app.fabrikam.example", "fabrikam.example"},
		{"app.fabrikam.example", "app.fabrikam.example", "app.fabrikam.example"},
		{"", "app.fabrikam.example", ""},
		{"other.example", "app.fabrikam.example", ""},
		{"api.fabrikam.example", "app.fabrikam.example", ""},
		{"example", "app.fabrikam.example", ""},
		{"co.uk", "app.fabrikam.co.uk", ""},
		{"10.0.0.18", "10.0.0.18", ""},
	}
	for _, tc := range cases {
		if got := settableCookieDomain(tc.attribute, tc.host); got != tc.want {
			t.Errorf("settableCookieDomain(%q, %q) = %q, want %q", tc.attribute, tc.host, got, tc.want)
		}
	}
}

// scanCredTarget is a URL target on a subdomain with one crawl session to hang captures on.
func scanCredTarget(t *testing.T, ctx context.Context) (target, session string) {
	t.Helper()
	target = triageTestTarget(t, ctx)
	if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET scope_target = $2 WHERE id = $1`,
		target, "http://app-"+target[:8]+".fabrikam.example:8080/"); err != nil {
		t.Fatalf("set target: %v", err)
	}
	if err := dbPool.QueryRow(ctx, `
		INSERT INTO manual_crawl_sessions (scope_target_id, target_url, status)
		VALUES ($1, 'http://app.fabrikam.example:8080', 'completed') RETURNING id::text`, target).Scan(&session); err != nil {
		t.Fatalf("insert crawl session: %v", err)
	}
	return target, session
}

func scanCredCapture(t *testing.T, ctx context.Context, target, session, rawURL, cookie, setCookie string, status int, at time.Time) {
	t.Helper()
	headers, response := map[string]interface{}{}, map[string]interface{}{}
	if cookie != "" {
		headers["cookie"] = cookie
	}
	if setCookie != "" {
		response["set-cookie"] = []string{setCookie}
	}
	h, _ := json.Marshal(headers)
	r, _ := json.Marshal(response)
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO manual_crawl_captures
		  (session_id, scope_target_id, url, endpoint, method, status_code, headers, response_headers, timestamp)
		VALUES ($1,$2,$3,$3,'GET',$4,$5,$6,$7)`, session, target, rawURL, status, h, r, at); err != nil {
		t.Fatalf("insert capture: %v", err)
	}
}

// The reported case: an expired cookie in the crawl, the newest capture on a sibling host, and a fresh
// cookie pasted into the Session Manager. The scan of the app must send the pasted one, once.
func TestAPastedCookieReplacesTheCapturedOne(t *testing.T) {
	ctx := triageTestDB(t)
	target, session := scanCredTarget(t, ctx)
	app, base := scopeTargetHost(target), time.Now().UTC().Add(-time.Hour)
	scanCredCapture(t, ctx, target, session, "http://"+app+":8080/me", "sid=OLD; theme=dark", "", 200, base)
	scanCredCapture(t, ctx, target, session, "http://cdn.fabrikam.example:8080/a.js", "_ga=GA1.2.3", "", 200, base.Add(time.Minute))

	for _, scope := range [][]string{{app}, {"fabrikam.example"}} {
		if _, err := dbPool.Exec(ctx, `DELETE FROM session_tokens WHERE scope_target_id = $1`, target); err != nil {
			t.Fatal(err)
		}
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO session_tokens (scope_target_id, name, token_type, cookie_name, token_value, scope_domains, is_active)
			VALUES ($1,'sid','cookie','sid','NEW',$2,TRUE)`, target, scope); err != nil {
			t.Fatal(err)
		}
		m, why := LoadScopedAuthContext(target).For(app)
		if m == nil {
			t.Fatalf("scope %v: no material (%s)", scope, why)
		}
		if m.Cookies != "sid=NEW; theme=dark" {
			t.Errorf("scope %v: cookies = %q, want the pasted sid once and the captured theme", scope, m.Cookies)
		}
	}
}

// A cookie seen only in a request to one host goes to that host only. One whose Set-Cookie named a
// Domain goes to the hosts that domain covers, and no further.
func TestCapturedCookiesFollowTheirDomain(t *testing.T) {
	ctx := triageTestDB(t)
	target, session := scanCredTarget(t, ctx)
	base := time.Now().UTC().Add(-time.Hour)
	scanCredCapture(t, ctx, target, session, "http://app.fabrikam.example:8080/login", "", "sso=first; Domain=.fabrikam.example; Path=/", 302, base)
	scanCredCapture(t, ctx, target, session, "http://app.fabrikam.example:8080/again", "", "sso=second; Domain=.fabrikam.example; Path=/", 302, base.Add(time.Second))
	scanCredCapture(t, ctx, target, session, "http://app.fabrikam.example:8080/x", "", "deep=1; Domain=app.fabrikam.example", 200, base.Add(2*time.Second))
	scanCredCapture(t, ctx, target, session, "http://app.fabrikam.example:8080/me", "sid=SECRET; sso=second", "", 200, base.Add(3*time.Second))

	creds := LoadScopedAuthContext(target)
	for host, want := range map[string]string{
		"app.fabrikam.example":     "sso=second; deep=1; sid=SECRET",
		"api.app.fabrikam.example": "sso=second; deep=1",
		"cdn.fabrikam.example":     "sso=second",
	} {
		m, _ := creds.For(host)
		if m == nil {
			t.Errorf("%s: no material", host)
			continue
		}
		if m.Cookies != want {
			t.Errorf("%s: cookies = %q, want %q", host, m.Cookies, want)
		}
	}
	if m, _ := creds.For("cdn.adatum.example"); m != nil {
		t.Errorf("a cookie left its domain: %+v", m)
	}
}

// The probe is signed in like the crawlers, and only on the host that the session is for.
func TestTheProbeIsSignedInWithTheSavedSession(t *testing.T) {
	ctx := triageTestDB(t)
	target, session := scanCredTarget(t, ctx)
	app := scopeTargetHost(target)
	scanCredCapture(t, ctx, target, session, "http://"+app+":8080/me", "sid=SECRET", "", 200, time.Now().UTC().Add(-time.Hour))
	sent := func(address string) interface{} {
		probe := map[string]interface{}{"url": address}
		attachFFUFAuth(target, probe)
		attachSavedSession(target, probe)
		return probe["auth"].(map[string]interface{})["cookies"]
	}
	if got := sent("http://" + app + ":8080/me"); got != "sid=SECRET" {
		t.Errorf("the probe sends %v", got)
	}
	if got := sent("http://cdn.adatum.example/"); got != nil {
		t.Errorf("the session went to another site: %v", got)
	}
}

// One upload stores a login page and the page after it with the same created_at, so the request time
// has to decide which cookie is current.
func TestTheNewestCaptureInOneUploadWins(t *testing.T) {
	ctx := triageTestDB(t)
	target, session := scanCredTarget(t, ctx)
	base := time.Now().UTC().Add(-time.Hour)
	scanCredCapture(t, ctx, target, session, "http://app.fabrikam.example:8080/me", "sid=auth", "", 200, base.Add(time.Second))
	scanCredCapture(t, ctx, target, session, "http://app.fabrikam.example:8080/login", "sid=anon", "", 200, base)
	if _, err := dbPool.Exec(ctx, `UPDATE manual_crawl_captures SET created_at = $2 WHERE scope_target_id = $1`, target, base); err != nil {
		t.Fatal(err)
	}
	m, _ := LoadScopedAuthContext(target).For("app.fabrikam.example")
	if m == nil || m.Cookies != "sid=auth" {
		t.Fatalf("material = %+v, want sid=auth", m)
	}
}
