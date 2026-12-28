package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// callAs runs a handler for a target and returns what it answered.
func callAs(t *testing.T, user *AuthUser, handler http.HandlerFunc, target, query string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/"+query, strings.NewReader(string(raw)))
	if user != nil {
		req = req.WithContext(WithAuthUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	handler(rec, mux.SetURLVars(req, map[string]string{"scope_target_id": target, "rule_id": target}))
	got := map[string]any{}
	if json.Unmarshal(rec.Body.Bytes(), &got) != nil {
		got["message"] = rec.Body.String()
	}
	return rec.Code, got
}

func assistant() *AuthUser {
	return &AuthUser{ID: uuid.New().String(), Role: "admin", AuthMethod: "token", TokenClientType: "mcp"}
}

func crawlSession(t *testing.T, ctx context.Context, target string) (id string) {
	t.Helper()
	if err := dbPool.QueryRow(ctx, `INSERT INTO manual_crawl_sessions (scope_target_id, target_url, status)
		VALUES ($1, 'https://app.example.com', 'active') RETURNING id`, target).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// record stores captures the way the extension sends them.
func record(t *testing.T, target, session string, captures ...CaptureRequest) {
	t.Helper()
	if stored, _, _, err := insertManualCrawlCaptures(session, target, captures); err != nil || stored != len(captures) {
		t.Fatalf("stored %d of %d: %v", stored, len(captures), err)
	}
}

func page(address string) CaptureRequest {
	return CaptureRequest{URL: address, Endpoint: "/", Method: "GET", StatusCode: 200, ResourceType: "main_frame"}
}

func loaded(address, kind string) CaptureRequest {
	c := page(address)
	c.ResourceType = kind
	return c
}

// The boundary of a URL target, asked in every form the framework uses: for one address, as SQL, as the
// patterns that crawlers get and as the hosts a session keeper may reach. They have to agree, because one
// picks the rows and another sends the requests.
func TestAURLTargetCoversItsHostAndWhatTheUserOpenedOrAllowed(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://www.example.com/start")
	session := crawlSession(t, ctx, target)
	record(t, target, session,
		page("https://www.example.com/"), page("https://shop.example.com/cart"), page("https://login.example.com/"),
		page("https://pay.other.test/checkout"), page("https://off.example.com/"),
		loaded("https://cdn.example.com/a.js", "script"), loaded("https://api.example.com/v1", "xmlhttprequest"),
		loaded("https://frame.example.com/", "sub_frame"))
	for host, row := range map[string][2]bool{ // in_scope, auth_host
		"allowed.example.com": {true, false}, "partner.test": {true, false}, "off.example.com": {false, false},
		"login.example.com": {false, true}, "id.other.test": {false, true}, "both.example.com": {true, true},
	} {
		testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, auth_host)
			VALUES ($1, $2, $3, $4)`, target, host, row[0], row[1])
	}

	own := map[string]string{
		"www.example.com": hostStateOwn, "example.com": hostStateOwn, "shop.example.com": hostStateVisited,
		"allowed.example.com": hostStateAllowed, "partner.test": hostStateAllowed, "both.example.com": hostStateAllowed,
		"login.example.com": hostStateSignIn, "id.other.test": hostStateSignIn, "sub.id.other.test": hostStateSignIn,
		"off.example.com": hostStateOff, "sub.off.example.com": hostStateOff,
		"cdn.example.com": hostStateWaiting, "api.example.com": hostStateWaiting, "frame.example.com": hostStateWaiting,
		"sub.shop.example.com": hostStateWaiting, "sub.allowed.example.com": hostStateWaiting,
		"sub.www.example.com": hostStateWaiting, "sub.login.example.com": hostStateWaiting,
		"pay.other.test": hostStateWaiting, "sub.partner.test": hostStateWaiting, "notexample.com": hostStateWaiting,
	}
	whole := map[string]string{}
	for host, state := range own {
		if state == hostStateWaiting && hostWithinDomain(host, "example.com") {
			state = hostStateWholeDomain
		}
		whole[host] = state
	}
	check := func(name string, want map[string]string) {
		t.Helper()
		s := LoadScanScope(target)
		allow, deny, exact := s.URLPatterns()
		allows, denies := regexp.MustCompile(allow), regexp.MustCompile(deny)
		if !exact {
			t.Errorf("%s: the patterns are not exact", name)
		}
		for host, state := range want {
			in := slices.Contains([]string{hostStateOwn, hostStateVisited, hostStateAllowed, hostStateWholeDomain}, state)
			address := "https://" + host + "/x"
			var sql bool
			if err := dbPool.QueryRow(ctx, `SELECT `+s.InScopeHostSQL("capture_host($1)"), address).Scan(&sql); err != nil {
				t.Fatal(err)
			}
			if got := s.HostState(host); got != state {
				t.Errorf("%s: %s is %q, want %q", name, host, got, state)
			}
			for form, got := range map[string]bool{
				"AllowsURL": s.AllowsURL(address), "Allows": s.Allows(host), "AllowsNarrow": s.AllowsNarrow(address), "SQL": sql,
				"patterns":     allows.MatchString(address) && !(deny != "" && denies.MatchString(address)),
				"keeper hosts": hostAllowed(host, s.KeeperHosts().inScope) && !(deny != "" && denies.MatchString(address)),
			} {
				if got != in {
					t.Errorf("%s: %s says %v for %s, want %v", name, form, got, host, in)
				}
			}
			if s.AllowsForAuth(address) != (in || state == hostStateSignIn) {
				t.Errorf("%s: %s may be used for signing in: %v", name, host, s.AllowsForAuth(address))
			}
		}
	}
	check("own host", own)
	narrow := LoadScanScope(target).version()
	testExec(t, ctx, `UPDATE scope_targets SET whole_domain = TRUE WHERE id = $1`, target)
	check("whole domain", whole)
	if LoadScanScope(target).version() == narrow {
		t.Error("the extension cannot tell that the scope changed")
	}
}

func TestWhatATargetNextToOthersCovers(t *testing.T) {
	for host, want := range map[string][2]string{ // the same name with or without www, the domain on offer
		"example.com":               {"www.example.com", "example.com"},
		"www.example.com":           {"example.com", "example.com"},
		"app.example.com":           {"", "example.com"},
		"www.app.example.com":       {"app.example.com", "example.com"},
		"shop.example.co.uk":        {"", "example.co.uk"},
		"example.co.uk":             {"www.example.co.uk", "example.co.uk"},
		"mine.github.io":            {"", ""},
		"www.mine.s3.amazonaws.com": {"", ""}, // another bucket than mine
		"www.github.io":             {"", ""},
		"mine.herokuapp.com":        {"", ""},
		"10.0.0.18":                 {"", ""},
		"localhost":                 {"", ""},
		"":                          {"", ""},
	} {
		if got := [2]string{wwwTwin(host), WholeDomainOf(host)}; got != want {
			t.Errorf("%q: %v, want %v", host, got, want)
		}
	}
}

// Which recordings are a page the user opened is decided when they arrive. Recordings from before that are
// judged by the database, with the same answer.
func TestAPageTheUserOpened(t *testing.T) {
	yes, no := true, false
	with := func(c CaptureRequest, change func(*CaptureRequest)) CaptureRequest { change(&c); return c }
	header := func(name, value string) func(*CaptureRequest) {
		return func(c *CaptureRequest) { c.Headers = map[string]interface{}{name: value} }
	}
	status := func(code int) func(*CaptureRequest) { return func(c *CaptureRequest) { c.StatusCode = code } }
	explicit := func(v *bool) func(*CaptureRequest) { return func(c *CaptureRequest) { c.PageOpened = v } }
	document := loaded("https://a.example.com/", "document")

	old := map[string]struct {
		capture CaptureRequest
		want    bool
	}{
		"page":              {page("https://a.example.com/"), true},
		"not found":         {with(page("https://a.example.com/"), status(404)), true},
		"cached":            {with(page("https://a.example.com/"), status(304)), true},
		"redirect":          {with(page("https://a.example.com/"), status(302)), false},
		"no answer":         {with(page("https://a.example.com/"), status(0)), false},
		"loaded ahead":      {with(page("https://a.example.com/"), header("sec-purpose", "prefetch;prerender")), false},
		"document":          {with(document, header("sec-fetch-dest", "document")), true},
		"document in frame": {with(document, header("sec-fetch-dest", "iframe")), false},
		"document, unknown": {document, false},
		"frame":             {loaded("https://a.example.com/", "sub_frame"), false},
		"script":            {loaded("https://a.example.com/", "script"), false},
		"fetch":             {loaded("https://a.example.com/", "xmlhttprequest"), false},
	}
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	session := crawlSession(t, ctx, target)
	for name, c := range old {
		if got := isOpenedPage(c.capture); got != c.want {
			t.Errorf("%s: opened %v, want %v", name, got, c.want)
		}
		c.capture.CaptureUID = uuid.New().String()
		record(t, target, session, c.capture)
		testExec(t, ctx, `UPDATE manual_crawl_captures SET page_opened = FALSE WHERE id = $1`, c.capture.CaptureUID)
		testExec(t, ctx, `UPDATE manual_crawl_captures c SET page_opened = TRUE WHERE id = $1 AND `+openedPageSQL, c.capture.CaptureUID)
		var stored bool
		if err := dbPool.QueryRow(ctx, `SELECT page_opened FROM manual_crawl_captures WHERE id = $1`, c.capture.CaptureUID).Scan(&stored); err != nil || stored != c.want {
			t.Errorf("%s: the database says %v (%v), want %v", name, stored, err, c.want)
		}
	}
	for name, c := range map[string]struct {
		capture CaptureRequest
		want    bool
	}{
		"said so":           {with(document, explicit(&yes)), true},
		"said no":           {with(page("https://a.example.com/"), explicit(&no)), false},
		"said so, redirect": {with(with(document, explicit(&yes)), status(301)), false},
	} {
		if got := isOpenedPage(c.capture); got != c.want {
			t.Errorf("%s: opened %v, want %v", name, got, c.want)
		}
	}
}

func TestAnAssistantCannotOpenAHostByRecordingAPage(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	session := crawlSession(t, ctx, target)
	for _, user := range []*AuthUser{assistant(), nil} {
		code, got := callAs(t, user, CaptureManualCrawlBatch, target, "", map[string]any{"sessionId": session,
			"observedOutOfScope": map[string]int{"fonts.other.test": 3, "": 1},
			"captures":           []CaptureRequest{page("https://shop.example.com/")}})
		if code != http.StatusOK {
			t.Fatalf("%d %v", code, got)
		}
		if in := LoadScanScope(target).Allows("shop.example.com"); in != (user == nil) {
			t.Errorf("recorded by an assistant %v: in scope %v", user != nil, in)
		}
	}
}

func hostsOf(t *testing.T, got map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	list, _ := got["hosts"].([]any)
	for _, entry := range list {
		h := entry.(map[string]any)
		out[h["host"].(string)] = h
	}
	return out
}

func TestTheHostListShowsWhatWaits(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://www.example.com")
	session := crawlSession(t, ctx, target)
	record(t, target, session, page("https://www.example.com/"), loaded("https://api.example.com/v1", "fetch"))
	storeObservedHosts(session, map[string]int{"fonts.other.test": 7, "bad host": 1})
	testExec(t, ctx, `INSERT INTO discovered_endpoints (id, scan_id, scan_type, scope_target_id, url, domain, path, normalized_path)
		VALUES (gen_random_uuid(), gen_random_uuid(), 'katana', $1, 'https://dev.example.com/a', 'dev.example.com', '/a', '/a')`, target)

	_, plain := callAs(t, nil, GetManualCrawlHosts, target, "", nil)
	if hosts := hostsOf(t, plain); len(hosts) != 2 || plain["waiting_count"] != 1.0 {
		t.Errorf("without the found ones: %v", plain)
	}
	_, got := callAs(t, nil, GetManualCrawlHosts, target, "?found=1", nil)
	hosts := hostsOf(t, got)
	for host, want := range map[string]map[string]any{
		"www.example.com":  {"state": hostStateOwn, "in_scope": true, "pages_opened": 1.0, "within_target_domain": true, "same_domain": true},
		"api.example.com":  {"state": hostStateWaiting, "in_scope": false, "pages_opened": 0.0, "same_domain": true, "within_target_domain": false},
		"dev.example.com":  {"state": hostStateWaiting, "same_domain": true, "example": "https://dev.example.com/a", "endpoints": 1.0},
		"fonts.other.test": {"state": hostStateWaiting, "same_domain": false},
	} {
		for field, value := range want {
			if hosts[host][field] != value {
				t.Errorf("%s: %s is %v, want %v", host, field, hosts[host][field], value)
			}
		}
	}
	if len(hosts) != 4 || got["waiting_count"] != 2.0 {
		t.Errorf("waiting %v, hosts %v", got["waiting_count"], hosts)
	}
	boundary, _ := got["boundary"].(map[string]any)
	if boundary["host"] != "www.example.com" || boundary["www_host"] != "example.com" || boundary["domain"] != "example.com" ||
		boundary["whole_domain"] != false {
		t.Errorf("boundary %v", boundary)
	}
}

func TestDecidingAboutAHost(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	session := crawlSession(t, ctx, target)
	record(t, target, session, page("https://opened.example.com/"))
	set := func(user *AuthUser, body map[string]any) (int, map[string]any) {
		return callAs(t, user, SetManualCrawlHostScope, target, "", body)
	}
	state := func(host string) string { return LoadScanScope(target).HostState(host) }
	one := func(host string, more map[string]any) map[string]any {
		more["hosts"] = []string{host}
		return more
	}

	for _, step := range []struct {
		do   map[string]any
		host string
		want string
	}{
		{one("api.example.com", map[string]any{"in_scope": true}), "api.example.com", hostStateAllowed},
		{one("https://API.example.com/x", map[string]any{"in_scope": false}), "api.example.com", hostStateOff},
		{one("api.example.com", map[string]any{"clear": true}), "api.example.com", hostStateWaiting},
		// A host marked for signing in is not opened by the mark, and does not come up again without it.
		{one("login.example.com", map[string]any{"auth_host": true}), "login.example.com", hostStateSignIn},
		{one("login.example.com", map[string]any{"clear": true}), "login.example.com", hostStateWaiting},
		// One that is in scope already stays in scope.
		{one("opened.example.com", map[string]any{"auth_host": true}), "opened.example.com", hostStateAllowed},
		{one("opened.example.com", map[string]any{"clear": true}), "opened.example.com", hostStateVisited},
		{one("app.example.com", map[string]any{"auth_host": true, "in_scope": false}), "app.example.com", hostStateOwn},
	} {
		code, got := set(nil, step.do)
		if now := state(step.host); code != http.StatusOK || now != step.want {
			t.Errorf("%v: %d %v, the host is %q, want %q", step.do, code, got, now, step.want)
		} else if answered := hostsOf(t, got)[step.host]["state"]; answered != step.want {
			t.Errorf("%v: answered %v, want %q", step.do, answered, step.want)
		}
	}
	for name, body := range map[string]map[string]any{
		"the target itself": one("app.example.com", map[string]any{"in_scope": false}),
		"a wildcard":        one("*.example.com", map[string]any{"in_scope": true}),
		"nothing to do":     one("api.example.com", map[string]any{}),
	} {
		if code, got := set(nil, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, code, got)
		}
	}

	// A host stays shut when a rule shuts it, and the answer says so.
	saveRules(t, ctx, target, "!dev.example.com")
	_, got := set(nil, one("dev.example.com", map[string]any{"in_scope": true}))
	if h := hostsOf(t, got)["dev.example.com"]; h["in_scope"] != false || !strings.Contains(h["reason"].(string), "DENY dev.example.com") {
		t.Errorf("allowed a denied host: %v", h)
	}

	// An assistant names what the user agreed to. Shutting a host needs nobody's yes.
	open := one("cdn.example.com", map[string]any{"in_scope": true})
	if code, got := set(assistant(), open); code != http.StatusPreconditionRequired || got["error"] != "ask_the_user" || state("cdn.example.com") != hostStateWaiting {
		t.Errorf("an assistant opened a host by itself: %d %v", code, got)
	}
	open["confirm_hosts"] = []string{"cdn.example.com"}
	if code, _ := set(assistant(), open); code != http.StatusOK || state("cdn.example.com") != hostStateAllowed {
		t.Errorf("the user agreed, and it is %q (%d)", state("cdn.example.com"), code)
	}
	if code, _ := set(assistant(), one("cdn.example.com", map[string]any{"in_scope": false})); code != http.StatusOK || state("cdn.example.com") != hostStateOff {
		t.Errorf("an assistant could not shut a host: %d", code)
	}
	if code, _ := set(assistant(), one("cdn.example.com", map[string]any{"clear": true})); code != http.StatusPreconditionRequired {
		t.Errorf("an assistant lifted an exclusion by itself: %d", code)
	}
}

func TestIncludingTheWholeDomain(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	set := func(user *AuthUser, id string, body map[string]any) (int, map[string]any) {
		return callAs(t, user, SetWholeDomain, id, "", body)
	}
	in := func() bool { return LoadScanScope(target).Allows("anything.example.com") }

	if code, got := set(assistant(), target, map[string]any{"whole_domain": true}); code != http.StatusPreconditionRequired || in() {
		t.Errorf("an assistant opened a domain by itself: %d %v", code, got)
	}
	if code, got := set(assistant(), target, map[string]any{"whole_domain": true, "confirm_whole_domain": "example.com"}); code != http.StatusOK || !in() {
		t.Errorf("the user agreed: %d %v", code, got)
	}
	if code, _ := set(assistant(), target, map[string]any{"whole_domain": false}); code != http.StatusOK || in() {
		t.Errorf("could not go back to the own host: %d", code)
	}
	if code, _ := set(nil, target, map[string]any{"whole_domain": true}); code != http.StatusOK || !in() {
		t.Errorf("a user could not include the domain: %d", code)
	}
	for _, address := range []string{"https://mine.github.io", "http://10.0.0.18:8080", "http://localhost:3000"} {
		if code, got := set(nil, urlFlowTarget(t, ctx, address), map[string]any{"whole_domain": true}); code != http.StatusBadRequest {
			t.Errorf("%s has a domain to include: %d %v", address, code, got)
		}
	}
	_, wildcard, _ := scopeFamily(t, ctx)
	if code, _ := set(nil, wildcard, map[string]any{"whole_domain": true}); code != http.StatusBadRequest {
		t.Errorf("a Wildcard target took it: %d", code)
	}

	add := func(user *AuthUser, body map[string]any) (int, map[string]any) {
		return callAs(t, user, CreateScopeTarget, "", "", body)
	}
	name := "https://app." + strings.ToLower(uuid.New().String()[:8]) + ".example"
	if code, _ := add(assistant(), map[string]any{"type": "URL", "scope_target": name, "whole_domain": true}); code != http.StatusPreconditionRequired {
		t.Errorf("an assistant added a whole domain by itself: %d", code)
	}
	code, got := add(nil, map[string]any{"type": "URL", "scope_target": name, "whole_domain": true})
	if code != http.StatusCreated {
		t.Fatalf("%d %v", code, got)
	}
	id := got["id"].(string)
	t.Cleanup(func() { testExec(t, ctx, `DELETE FROM scope_targets WHERE id = $1`, id) })
	if s := LoadScanScope(id); !s.Allows("x." + WholeDomainOf(s.primary)) {
		t.Errorf("added with its whole domain, and it covers %s", s.Describe())
	}
	if code, _ := add(nil, map[string]any{"type": "Wildcard", "scope_target": "*.example.org", "whole_domain": true}); code != http.StatusBadRequest {
		t.Errorf("a Wildcard target took it: %d", code)
	}
}

func TestAnAssistantAsksBeforeARuleOpensSomething(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	add := func(typed, confirm string) (int, map[string]any) {
		return callAs(t, assistant(), CreateScopeRule, "", "", map[string]any{"scope_target_id": target, "typed": typed, "confirm_wide": confirm})
	}
	if code, got := add("=app.example.com", ""); code != http.StatusPreconditionRequired || !strings.Contains(got["message"].(string), `confirm_wide exactly as "=app.example.com"`) {
		t.Errorf("an allow rule: %d %v", code, got)
	}
	code, allow := add("=app.example.com", "=app.example.com")
	if code != http.StatusCreated {
		t.Fatalf("%d %v", code, allow)
	}
	code, deny := add("!app.example.com/logout", "")
	if code != http.StatusCreated {
		t.Fatalf("a rule that shuts something needs nobody's yes: %d %v", code, deny)
	}
	for _, rule := range []map[string]any{allow, deny} {
		id := rule["id"].(string)
		for name, handler := range map[string]http.HandlerFunc{"delete": DeleteScopeRule, "switch off": SetScopeRuleEnabled} {
			if code, _ := callAs(t, assistant(), handler, id, "", map[string]any{"enabled": false}); code != http.StatusPreconditionRequired {
				t.Errorf("%s %v: %d", name, rule["canonical"], code)
			}
		}
		if code, got := callAs(t, assistant(), SetScopeRuleEnabled, id, "", map[string]any{"enabled": false, "confirm_wide": rule["canonical"]}); code != http.StatusOK {
			t.Errorf("the user agreed: %d %v", code, got)
		}
		if code, got := callAs(t, assistant(), DeleteScopeRule, id, "", nil); code != http.StatusOK {
			t.Errorf("deleting a rule that is off changes nothing: %d %v", code, got)
		}
	}
}

// Whoever saved a login wants it used, although the scanners stay away from its host.
func TestASavedLoginMayBeUsedOnItsOwnDomain(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	var flow string
	if err := dbPool.QueryRow(ctx, `INSERT INTO auth_flows (scope_target_id, category, name, base_url)
		VALUES ($1, 'login', 'Login', 'https://app.example.com') RETURNING id`, target).Scan(&flow); err != nil {
		t.Fatal(err)
	}
	for i, raw := range []string{
		"POST /login HTTP/1.1\r\nHost: login.example.com\r\n\r\n", "GET / HTTP/1.1\r\nHost: sso.other.test\r\n\r\n",
		"POST /token HTTP/1.1\r\nHost: off.example.com\r\n\r\n",
	} {
		testExec(t, ctx, `INSERT INTO auth_flow_steps (auth_flow_id, step_order, raw_request) VALUES ($1, $2, $3)`, flow, i+1, raw)
	}
	testExec(t, ctx, `INSERT INTO session_keepers (scope_target_id, name, target_url, login_url)
		VALUES ($1, 'keeper', 'https://app.example.com', 'https://keeper.example.com/login')`, target)
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'off.example.com', false)`, target)
	scope := LoadScanScope(target)
	for host, want := range map[string]bool{
		"login.example.com": true, "keeper.example.com": true, "app.example.com": true,
		"sso.other.test": false, "off.example.com": false, "api.example.com": false, "a.login.example.com": false,
	} {
		if scope.AllowsForAuth("https://"+host+"/") != want {
			t.Errorf("%s may be used for signing in: %v", host, !want)
		}
		if scope.Allows(host) != (host == "app.example.com") {
			t.Errorf("%s: a saved login changed what is scanned", host)
		}
	}
	saveRules(t, ctx, target, "!login.example.com")
	if LoadScanScope(target).AllowsForAuth("https://login.example.com/") {
		t.Error("a deny rule does not hold for a saved login")
	}
}

// A host above the target that was switched off must not end the work on the target itself.
func TestSwitchingOffTheDomainAboveTheTarget(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'example.com', false)`, target)
	if s := LoadScanScope(target); !s.Allows("app.example.com") || s.Allows("example.com") {
		t.Errorf("the target %v, the domain %v", s.Allows("app.example.com"), s.Allows("example.com"))
	}
}

func TestPurgeLeavesWaitingHostsAlone(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	session := crawlSession(t, ctx, target)
	record(t, target, session, page("https://app.example.com/"), loaded("https://api.example.com/v1", "fetch"),
		loaded("https://off.example.com/v1", "fetch"), loaded("https://login.example.com/", "fetch"))
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, auth_host)
		VALUES ($1, 'off.example.com', false, false), ($1, 'login.example.com', false, true)`, target)
	if _, got := callAs(t, nil, PurgeOutOfScopeCaptures, target, "", map[string]any{"dry_run": false}); got["deleted_captures"] != 1.0 {
		t.Errorf("deleted %v", got)
	}
	var left int
	if err := dbPool.QueryRow(ctx, `SELECT count(*) FROM manual_crawl_captures WHERE scope_target_id = $1 AND url NOT LIKE '%off.%'`, target).Scan(&left); err != nil || left != 3 {
		t.Errorf("%d recordings left (%v)", left, err)
	}
}

func TestAddingAHostAsATargetDoesNotOpenItHere(t *testing.T) {
	ctx := triageTestDB(t)
	_, wildcard, target := scopeFamily(t, ctx)
	session := crawlSession(t, ctx, target)
	record(t, target, session, loaded("https://api.example.test/v1", "fetch"))
	saveRules(t, ctx, wildcard, "!cdn.example.test")
	code, got := callAs(t, nil, PromoteManualCrawlHosts, target, "", map[string]any{"hosts": []string{"api.example.test", "cdn.example.test"}})
	if code != http.StatusOK {
		t.Fatalf("%d %v", code, got)
	}
	var id, parent string
	if err := dbPool.QueryRow(ctx, `SELECT id::text, COALESCE(parent_id::text, '') FROM scope_targets
		WHERE type = 'URL' AND scope_target LIKE '%api.example.test%' ORDER BY created_at DESC LIMIT 1`).Scan(&id, &parent); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { testExec(t, ctx, `DELETE FROM scope_targets WHERE id = $1`, id) })
	if parent != wildcard {
		t.Errorf("the new target is below %q, want the Wildcard", parent)
	}
	if LoadScanScope(target).Allows("api.example.test") {
		t.Error("adding a target opened its host on another one")
	}
	if failed, _ := got["failed"].(map[string]any); failed["cdn.example.test"] == nil {
		t.Errorf("an excluded host became a target: %v", got)
	}
}

// The reason is asked for with an address and with a bare host name, and has to be the same for both.
func TestTheReasonNamesAnotherDomainOnlyForAnotherDomain(t *testing.T) {
	ctx := triageTestDB(t)
	scope := LoadScanScope(urlFlowTarget(t, ctx, "https://app.example.com"))
	for address, want := range map[string]string{
		"api.example.com":              "it was not opened while recording and nobody allowed it yet",
		"https://api.example.com/v1":   "it was not opened while recording and nobody allowed it yet",
		"pay.partner.test":             "it is on another domain and nobody allowed it yet",
		"https://pay.partner.test/pay": "it is on another domain and nobody allowed it yet",
		"notexample.com":               "it is on another domain and nobody allowed it yet",
		"https://app.example.com/":     "",
	} {
		if got := scope.WhyNot(address); got != want {
			t.Errorf("%s: the reason is %q, want %q", address, got, want)
		}
	}
}

// The screens and the extension walk the list, so a new target has to answer an empty one and not null.
func TestANewTargetHasAnEmptyHostList(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://fresh.example.com")
	code, got := callAs(t, nil, GetManualCrawlHosts, target, "", nil)
	if hosts, ok := got["hosts"].([]any); code != http.StatusOK || !ok || len(hosts) != 0 {
		t.Errorf("a target without recordings answers %d with hosts %v", code, got["hosts"])
	}

	// A host that was opened and then switched off is not named as part of the scope.
	record(t, target, crawlSession(t, ctx, target), page("https://docs.example.com/"))
	_, got = callAs(t, nil, SetManualCrawlHostScope, target, "", map[string]any{"hosts": []string{"docs.example.com"}, "in_scope": false})
	if s := got["scope"].(string); s != "fresh.example.com" {
		t.Errorf("the scope reads %q", s)
	}
	if list, ok := got["not_accepted"].([]any); !ok || len(list) != 0 {
		t.Errorf("not_accepted is %v", got["not_accepted"])
	}
}

// A data file from before recordings said which pages were opened must not leave its target with less
// than the same target has after an update in place. A newer file says it itself.
func TestImportedRecordingsKeepTheirOpenedPages(t *testing.T) {
	ctx := triageTestDB(t)
	for name, c := range map[string]struct {
		extra map[string]interface{}
		want  bool
	}{
		"older file": {nil, true},
		"newer file": {map[string]interface{}{"page_opened": false}, false},
	} {
		t.Run(name, func(t *testing.T) {
			b := newQuietBundle(t)
			session := uuid.New().String()
			capture := func(url, kind string, status int) map[string]interface{} {
				row := map[string]interface{}{"id": uuid.New().String(), "session_id": session, "scope_target_id": b.target,
					"url": url, "endpoint": "/", "method": "GET", "status_code": status, "resource_type": kind,
					"capture_source": "webrequest", "timestamp": "2025-07-23T18:00:00Z"}
				for k, v := range c.extra {
					row[k] = v
				}
				return row
			}
			data := b.build(t, "2.0", map[string][]map[string]interface{}{
				"manual_crawl_sessions": {{"id": session, "scope_target_id": b.target, "status": "completed",
					"target_url": "https://quiet.invalid", "started_at": "2025-07-23T18:00:00Z"}},
				"manual_crawl_captures": {
					capture("https://www.quiet.invalid/", "main_frame", 200),
					capture("https://static.quiet.invalid/a.js", "script", 200),
					capture("https://old.quiet.invalid/", "main_frame", 302),
				},
			})
			if _, _, _, failed, _, err := importBundleStreamV2(ctx, bytes.NewReader(data)); err != nil || failed != 0 {
				t.Fatalf("import: %d failed, %v", failed, err)
			}
			var opened, total int
			if err := dbPool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE page_opened), count(*)
				FROM manual_crawl_captures WHERE scope_target_id = $1`, b.target).Scan(&opened, &total); err != nil {
				t.Fatal(err)
			}
			want := 0
			if c.want {
				want = 1
			}
			if total != 3 || opened != want {
				t.Errorf("%d of %d recordings count as opened, want %d of 3", opened, total, want)
			}
		})
	}
}

// A Wildcard target covers what it always did, and nothing next to it, also for the keeper's browser.
func TestAWildcardTargetIsUntouchedByTheHostRules(t *testing.T) {
	scope := scopeOfTarget("Wildcard", "*.eu.example.com", nil)
	if got := strings.Join(scope.KeeperHosts().all(), " "); got != "*.eu.example.com eu.example.com" {
		t.Errorf("the keeper of a Wildcard target may reach %s", got)
	}
	if got := scope.HowToAllow("app.example.com"); strings.Contains(got, "Manual crawling") {
		t.Errorf("a Wildcard target has no host list, but the advice is %q", got)
	}
}

func TestSavedLoginsKeepTheirHost(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	flow := uuid.New().String()
	testExec(t, ctx, `INSERT INTO auth_flows (id, scope_target_id, name, category, base_url)
		VALUES ($1, $2, 'login', 'login', '')`, flow, target)
	big := "POST /signin HTTP/1.1\r\nCookie: " + strings.Repeat("a=b; ", 3000) + "\r\nHost: login.example.com\r\n\r\n"
	testExec(t, ctx, `INSERT INTO auth_flow_steps (auth_flow_id, step_order, raw_request, recorded_origin)
		VALUES ($1, 1, $2, '')`, flow, big)
	// Switching off the bare domain above the target is about that one name.
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, auth_host)
		VALUES ($1, 'example.com', FALSE, FALSE)`, target)
	hosts, err := AuthHosts(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := hosts["login.example.com"]; !ok {
		t.Errorf("the host of a saved login is not one to sign in on: %v", hosts)
	}
}

// What the scope is, in words, names what tools may reach and nothing that is kept out anyway.
func TestTheScopeInWordsLeavesOutWhatIsKeptOut(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	for host, inScope := range map[string]bool{"api.example.com": true, "admin.example.com": true, "docs.example.com": false} {
		testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, $2, $3)`, target, host, inScope)
	}
	saveRules(t, ctx, target, "!admin.example.com")
	if got := LoadScanScope(target).Describe(); got != "app.example.com, api.example.com, without !admin.example.com" {
		t.Errorf("the scope reads %q", got)
	}
	testExec(t, ctx, `UPDATE scope_targets SET whole_domain = TRUE WHERE id = $1`, target)
	if got := LoadScanScope(target).Describe(); !strings.Contains(got, "*.example.com") || !strings.Contains(got, "!docs.example.com") {
		t.Errorf("with the whole domain the scope reads %q", got)
	}
}
