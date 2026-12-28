package utils

// Logins and sessions against the scope of a URL target: signing in may use more hosts than the scanners do,
// and a check that scope keeps from asking says nothing about a session.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func switchHost(t *testing.T, ctx context.Context, target, host string, inScope, auth bool) {
	t.Helper()
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope, auth_host) VALUES ($1, $2, $3, $4)
		ON CONFLICT (scope_target_id, host) DO UPDATE SET in_scope = EXCLUDED.in_scope, auth_host = EXCLUDED.auth_host`,
		target, host, inScope, auth)
}

// loginKeeper is a keeper that has everything for logging in but the login page.
func loginKeeper(t *testing.T, ctx context.Context, target string) SessionKeeper {
	t.Helper()
	k := keeperFor(t, ctx, target, "default")
	name := "alice"
	if err := SetKeeperCredentials(ctx, k.ID, &name, "a password"); err != nil {
		t.Fatal(err)
	}
	return k
}

// saveLogin sends what the Session Manager sends when a login page is saved with auto-login switched on.
func saveLogin(t *testing.T, k SessionKeeper, address string) (int, string) {
	t.Helper()
	code, out := callSession(t, SetSessionKeeperLoginConfigHandler, map[string]string{"id": k.ID}, map[string]any{
		"login_url": address, "auto_login_enabled": true, "success_probe": map[string]string{"kind": "bearer"},
		"fill_sequence": []map[string]string{{"selector": "#user", "action": "type", "value_ref": "username"},
			{"selector": "#pass", "action": "type", "value_ref": "password"}, {"selector": "#go", "action": "submit"}},
	})
	why, _ := out["error"].(string)
	return code, why
}

func desiredFor(t *testing.T, ctx context.Context, id string) keeperDesired {
	t.Helper()
	k, err := GetSessionKeeper(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	d, err := keeperDesiredFor(ctx, k)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAKeeperLogsInOnTheTargetsOwnDomain(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	switchHost(t, ctx, target, "off.example.com", false, false)
	saveRules(t, ctx, target, "!denied.example.com")
	k := loginKeeper(t, ctx, target)

	const mark = "mark it for signing in"
	for address, want := range map[string]string{
		"https://app.example.com/login":    "",
		"https://login.example.com/":       "",
		"https://sso.other.test/login":     mark,
		"https://off.example.com/login":    mark,
		"https://denied.example.com/login": "Change the scope rules",
		"https://notexample.com/login":     mark,
	} {
		code, why := saveLogin(t, k, address)
		if want == "" && code != http.StatusOK || want != "" && (code != http.StatusBadRequest || !strings.Contains(why, want)) {
			t.Errorf("%s: %d %q, want %q", address, code, why, want)
		}
		if want != "" && !strings.Contains(why, hostOf(address)) {
			t.Errorf("%s: the answer does not name the host: %q", address, why)
		}
	}

	if code, why := saveLogin(t, k, "https://login.example.com/"); code != http.StatusOK {
		t.Fatalf("%d %s", code, why)
	}
	if d := desiredFor(t, ctx, k.ID); d.AutoLogin == nil || !hostAllowed("login.example.com", d.Allowlist) || d.AutoLoginBlocked != "" {
		t.Errorf("the saved login does not run: armed %v, may open %v, blocked %q", d.AutoLogin != nil, d.Allowlist, d.AutoLoginBlocked)
	}
	// Changing only the address of a login that is on is checked as well.
	code, out := callSession(t, SetSessionKeeperLoginConfigHandler, map[string]string{"id": k.ID},
		map[string]string{"login_url": "https://sso.other.test/login"})
	if stored, err := GetSessionKeeper(ctx, k.ID); code != http.StatusBadRequest || err != nil || stored.LoginURL != "https://login.example.com/" {
		t.Errorf("a login page nobody allowed: %d %v, stored %q %v", code, out, stored.LoginURL, err)
	}

	switchHost(t, ctx, target, "sso.other.test", false, true)
	if code, why := saveLogin(t, k, "https://sso.other.test/login"); code != http.StatusOK {
		t.Errorf("a host marked for signing in: %d %s", code, why)
	}
	// Taking the mark away again must not cost a login attempt, and the keeper has to say why it stopped.
	switchHost(t, ctx, target, "sso.other.test", false, false)
	if d := desiredFor(t, ctx, k.ID); d.AutoLogin != nil || !strings.Contains(d.AutoLoginBlocked, "sso.other.test") {
		t.Errorf("a login page that is off: armed %v, says %q", d.AutoLogin != nil, d.AutoLoginBlocked)
	}
}

// Allow rules take the place of what the target covers, and a login is still saved for its own domain.
func TestAKeeperLogsInNextToAllowRules(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	saveRules(t, ctx, target, "=app.example.com")
	k := loginKeeper(t, ctx, target)
	if code, why := saveLogin(t, k, "https://login.example.com/"); code != http.StatusOK {
		t.Fatalf("%d %s", code, why)
	}
	d := desiredFor(t, ctx, k.ID)
	if d.AutoLogin == nil || !hostAllowed("login.example.com", d.Allowlist) || hostAllowed("api.example.com", d.Allowlist) {
		t.Errorf("armed %v, may open %v", d.AutoLogin != nil, d.Allowlist)
	}
	if d.PageHosts == nil || len(d.PageHosts) != 0 || hostAllowed("login.example.com", d.InScopeHosts) {
		t.Errorf("page hosts %#v, in scope %v", d.PageHosts, d.InScopeHosts)
	}
}

// A saved login alone does not take the program header off a host that is in scope, or make a page that ends
// there look like a lost session. The mark for signing in does.
func TestOnlyAMarkedHostIsALoginHostToTheKeeper(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	testExec(t, ctx, `UPDATE scope_targets SET whole_domain = TRUE WHERE id = $1`, target)
	refreshProofFlow(t, ctx, target, "https://app.example.com", "login", []string{"POST /login HTTP/1.1\r\nHost: login.example.com\r\n\r\n"})
	switchHost(t, ctx, target, "sso.example.com", false, true)
	saveRules(t, ctx, target, "@=id.example.com")
	d := desiredFor(t, ctx, keeperFor(t, ctx, target, "default").ID)
	if !slices.Equal(d.AuthHosts, []string{"id.example.com", "sso.example.com"}) || !hostAllowed("login.example.com", d.InScopeHosts) {
		t.Errorf("login hosts %v, in scope %v", d.AuthHosts, d.InScopeHosts)
	}
	if !hostAllowed("api.example.com", d.PageHosts) || !hostAllowed("sso.example.com", d.Allowlist) {
		t.Errorf("page hosts %v, may open %v", d.PageHosts, d.Allowlist)
	}
}

// A file of an older server lists its hosts differently, so the first pass comes at once.
func TestTheKeeperFilesAreWrittenAtTheStart(t *testing.T) {
	ctx, cancel := context.WithCancel(triageTestDB(t))
	defer cancel()
	t.Setenv("ARS0N_KEEPER_IPC_ROOT", t.TempDir())
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	k := keeperFor(t, ctx, target, "default")
	enabled := true
	if _, err := UpdateSessionKeeper(ctx, k.ID, &enabled, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := ensureKeeperDirs(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(keeperSubdir("desired"), k.ID+".json")
	if err := os.WriteFile(file, []byte(`{"keeper_id":"`+k.ID+`","allowlist":["example.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	StartSessionKeeperLoopWithContext(ctx, time.Hour)
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		raw, _ := os.ReadFile(file)
		var d keeperDesired
		if json.Unmarshal(raw, &d) == nil && d.PageHosts != nil {
			if !slices.Equal(d.Allowlist, []string{"*.example.com", "app.example.com", "example.com"}) {
				t.Errorf("may open %v", d.Allowlist)
			}
			return
		}
		if time.Now().After(end) {
			t.Fatalf("the old file is still there: %s", raw)
		}
	}
}

// A login that failed because a page on its way is not allowed must not be put down to the password alone.
func TestAFailedKeeperLoginNamesTheBlockedPage(t *testing.T) {
	ctx := triageTestDB(t)
	t.Setenv("ARS0N_KEEPER_IPC_ROOT", t.TempDir())
	k := keeperFor(t, ctx, urlFlowTarget(t, ctx, "https://app.example.com"), "default")
	if err := ensureKeeperDirs(); err != nil {
		t.Fatal(err)
	}
	for i := range keeperMaxLoginAttempts {
		if err := writeJSONFileAtomic(filepath.Join(keeperSubdir("status"), k.ID+".json"), keeperStatusFile{
			KeeperID: k.ID, Status: "error", Detail: "Auto-login failed.", BlockedNote: "The keeper did not open sso.other.test.",
			LoginPhase: "login_failed", LastLoginAttemptAt: time.Now().Add(time.Duration(i) * time.Second).UTC().Format(time.RFC3339),
		}); err != nil {
			t.Fatal(err)
		}
		pollKeeperStatus()
	}
	if got, err := GetSessionKeeper(ctx, k.ID); err != nil || got.Status != "error" || !strings.Contains(got.LastError, "did not open sso.other.test") {
		t.Errorf("%v: %s %q", err, got.Status, got.LastError)
	}
}

// A step that was just added counts as a saved login, so its host is not refused on the target's own domain.
func TestAddingALoginStep(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test")
	switchHost(t, ctx, target, "off.example.test", false, false)
	flow := refreshProofFlow(t, ctx, target, "https://app.example.test", "login", nil)
	for host, sent := range map[string]bool{"login.example.test": true, "sso.other.test": false, "off.example.test": false} {
		code, step := callSession(t, AddAuthFlowStep, map[string]string{"flow_id": flow},
			map[string]string{"raw_request": "GET /login HTTP/1.1\r\nHost: " + host + "\r\n\r\n"})
		why, _ := step["error"].(string)
		if code != http.StatusCreated || strings.HasPrefix(why, replayRefused) == sent {
			t.Errorf("%s: %d %q, want sent=%v", host, code, why, sent)
		}
		if !sent && !strings.Contains(why, "mark it for signing in") {
			t.Errorf("%s: the answer does not say what to do: %q", host, why)
		}
	}
}

func TestARefusedStepSaysWhatToDo(t *testing.T) {
	const request = "POST /login HTTP/1.1\r\nHost: sso.other.test\r\n\r\n"
	const mark, allow, rules, rule = "mark it for signing in", "allow the host", "Change the scope rules", "add a sign-in rule"
	// Only a URL target has a list of hosts to mark one in.
	urlTarget := func(lines ...string) *ScanScope {
		s := newScanScope("app.example.com", nil, scopeRulesFor(t, lines...))
		s.authHosts = map[string]bool{}
		return s
	}
	for name, c := range map[string]struct {
		scope *ScanScope
		want  []string
	}{
		"nobody decided": {urlTarget(), []string{mark, allow}},
		"allow rules":    {urlTarget("=app.example.com"), []string{mark, rules}},
		"a deny rule":    {urlTarget("!sso.other.test"), []string{rules}},
		"a wildcard":     {scopeOfTarget("Wildcard", "*.example.com", nil), []string{rule}},
	} {
		why := replayRefusal(c.scope, request, "")
		for _, text := range []string{mark, allow, rules, rule} {
			if strings.Contains(why, text) != slices.Contains(c.want, text) {
				t.Errorf("%s: %q, want %v", name, why, c.want)
				break
			}
		}
	}
}

func TestTheTestPageIsInScope(t *testing.T) {
	steps := []AuthFlowStep{
		{RawRequest: "GET /me HTTP/1.1\r\nHost: app.example.com\r\n\r\n"},
		{RawRequest: "GET /profile HTTP/1.1\r\nHost: my.example.com\r\n\r\n"},
		{RawRequest: "GET /callback HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
			ResponseHeaders: map[string][]string{"Location": {"https://portal.other.test/home"}}},
	}
	// The host of the last page is there for signing in, which is not enough for a check.
	scope := newScanScope("app.example.com", nil, scopeRulesFor(t, "@portal.other.test", "!app.example.com/callback"))
	if got := probeURLFromSteps(steps, "", scope); got != "https://app.example.com/me" {
		t.Errorf("got %q, want the last page in scope", got)
	}
	if got := probeURLFromSteps(steps[1:], "", scope); got != "" {
		t.Errorf("got %q, want none", got)
	}
}

// A session is never called expired because scope kept its check from asking.
func TestARefusedCheckDoesNotEndASession(t *testing.T) {
	ctx := triageTestDB(t)
	app := newVisitorCookieApp(t)
	token, err := loadSessionToken(app.token(t, ctx, "right", "/me"))
	if err != nil {
		t.Fatal(err)
	}
	target, host := token.ScopeTargetID, strings.TrimPrefix(app.server.URL, "http://")
	testExec(t, ctx, `INSERT INTO auth_flow_steps (auth_flow_id, step_order, raw_request, response_status) VALUES ($1, 9, $2, 200)`,
		token.AuthFlowID, "GET /home HTTP/1.1\r\nHost: portal.other.test\r\n\r\n")
	for _, value := range []string{"live-session", "dead"} {
		token = setTokenValue(t, ctx, token.ID, value)
		status, detail, evidence := runSessionTokenValidation(token)
		if evidence["probe_url"] != app.server.URL+"/me" || value == "live-session" && status != tokenStatusActive {
			t.Errorf("%s is %s after asking %v: %s", value, status, evidence["probe_url"], detail)
		}
	}

	// The page behind the login is denied, so an earlier finding of the validation run is next.
	saveRules(t, ctx, target, "!/me", "!/a")
	for _, path := range []string{"/a", "/b"} {
		testExec(t, ctx, `INSERT INTO endpoint_validation_results
			(scan_id, scope_target_id, endpoint_key, url, method, status, reason_code, http_status)
			VALUES (gen_random_uuid(), $1, $2, $3, 'GET', 'valid', 'valid.auth_required', 200)`, target, path, app.server.URL+path)
	}
	if got := authRequiredProbeURL(target, host); got != app.server.URL+"/b" {
		t.Errorf("the test page is %q, want the one no rule denies", got)
	}

	saveRules(t, ctx, target, "!=127.0.0.1")
	status, detail, _ := runSessionTokenValidation(token)
	if status != tokenStatusError || !strings.Contains(detail, "was not checked") || !strings.Contains(detail, "Change the scope rules") {
		t.Errorf("nothing may be asked: %s %q", status, detail)
	}
	if alive, why := SessionStillHonoured(ctx, target); !alive {
		t.Errorf("a scan would stop: %s", why)
	}
}

func TestASisterHostMayRenewASession(t *testing.T) {
	ctx := triageTestDB(t)
	if err := EnsureSessionTokenProfileSchema(ctx); err != nil {
		t.Fatal(err)
	}
	const app = "https://app.example.com"
	login := func(host string) []string {
		return []string{"POST /login HTTP/1.1\r\nHost: " + host + "\r\n\r\nusername=a&password=b", "GET /me HTTP/1.1\r\nHost: app.example.com\r\n\r\n"}
	}
	target := refreshProofTarget(t, ctx, app)
	refresh := func(flow string) (SessionToken, RefreshCapability) {
		t.Helper()
		token, err := loadSessionToken(refreshProofToken(t, ctx, target, flow, "value-of-"+flow))
		if err != nil {
			t.Fatal(err)
		}
		return token, ProfileSessionToken(ctx, token).Refresh
	}
	if _, r := refresh(refreshProofFlow(t, ctx, target, app, "sister", login("login.example.com"))); r.Status != RefreshAvailable || !r.MintInScope {
		t.Errorf("a login on the target's own domain: %+v", r)
	}
	token, r := refresh(refreshProofFlow(t, ctx, target, app, "foreign", login("sso.other.test")))
	if text := strings.Join(r.Evidence, " "); r.Status != RefreshMintOutOfScope || r.MintInScope || r.MintHost != "sso.other.test" || !strings.Contains(text, "mark it for signing in") {
		t.Errorf("a login on another domain: %+v", r)
	}

	stored := func() RefreshStatus {
		tokens := []SessionToken{token}
		AttachSessionTokenProfiles(ctx, tokens)
		return tokens[0].Profile.Refresh.Status
	}
	if got := stored(); got != RefreshMintOutOfScope {
		t.Errorf("stored as %s", got)
	}
	switchHost(t, ctx, target, "sso.other.test", false, true)
	if got := stored(); got != RefreshAvailable {
		t.Errorf("the host is marked for signing in and the token still says %s", got)
	}

	// The flow that renews counts, not the one that signed in.
	testExec(t, ctx, `UPDATE session_tokens SET refresh_flow_id = $2 WHERE id = $1`, token.ID,
		refreshProofFlow(t, ctx, target, app, "renewal", []string{"POST /token HTTP/1.1\r\nHost: api.third.test\r\n\r\ngrant_type=refresh_token"}))
	if token, _ = loadSessionToken(token.ID); DetectRefreshCapability(ctx, token, SessionTokenProfile{}).MintHost != "api.third.test" {
		t.Error("the refresh flow was not looked at")
	}
}

func TestARefreshWhoseLoginIsRefused(t *testing.T) {
	ctx := triageTestDB(t)
	app := newVisitorCookieApp(t)
	tokenID := app.token(t, ctx, "right", "/me")
	token, err := loadSessionToken(tokenID)
	if err != nil {
		t.Fatal(err)
	}
	// Some other host among the steps does not stop a refresh.
	testExec(t, ctx, `INSERT INTO auth_flow_steps (auth_flow_id, step_order, raw_request) VALUES ($1, 0, $2)`,
		token.AuthFlowID, "GET /pixel HTTP/1.1\r\nHost: stats.other.test\r\n\r\n")
	if got := refreshOnce(t, tokenID); got["status"] != "refreshed" {
		t.Fatalf("a refused helper step stopped the refresh: %v", got)
	}
	value, issued := refreshProofStoredValue(t, ctx, tokenID), app.issued

	testExec(t, ctx, `UPDATE auth_flow_steps SET raw_request = $2 WHERE auth_flow_id = $1 AND raw_request LIKE 'POST %'`,
		token.AuthFlowID, "POST /login HTTP/1.1\r\nHost: sso.other.test\r\n\r\nusername=a&password=right")
	for range autoRefreshMaxFailures {
		got := refreshOnce(t, tokenID)
		detail, _ := got["detail"].(string)
		if got["status"] != "replay_failed" || !strings.Contains(detail, "sso.other.test") || !strings.Contains(detail, "mark it for signing in") {
			t.Errorf("got %v", got)
		}
	}
	if app.issued != issued || refreshProofStoredValue(t, ctx, tokenID) != value {
		t.Errorf("%d requests reached the app, and the stored value may have changed", app.issued-issued)
	}
	if failures, _ := failedLoginsInARow(ctx, tokenID); failures != 0 {
		t.Errorf("%d logins count as refused by the app, and none was sent", failures)
	}
}

// Which credentials a request carries follows the domain they belong to. What the target scans is another
// question, and a host that is allowed later gets them without a new login.
func TestCredentialsFollowTheDomainAndNotTheScope(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.com")
	// Without a host of its own a token belongs to the whole domain of the target.
	testExec(t, ctx, `INSERT INTO session_tokens (scope_target_id, name, token_type, header_name, value_prefix, token_value, is_active)
		VALUES ($1, 'mine', 'bearer', 'Authorization', 'Bearer ', 'saved-value', TRUE)`, target)
	k := keeperFor(t, ctx, target, "default")
	if _, err := storeKeeperHarvest(ctx, k, keeperHarvest{KeeperID: k.ID, Kind: "bearer_header", Host: "api.example.com", Value: "harvested-value"}); err != nil {
		t.Fatal(err)
	}
	scope, auth := LoadScanScope(target), LoadScopedAuthContext(target)
	for host, want := range map[string]string{
		"app.example.com": "Bearer saved-value", "api.example.com": "Bearer harvested-value",
		"shop.example.com": "Bearer saved-value", "api.example.org": "",
	} {
		got := ""
		if m, _ := auth.For(host); m != nil {
			got = m.Headers["Authorization"]
		}
		if got != want {
			t.Errorf("%s gets %q, want %q", host, got, want)
		}
		if scope.Allows(host) != (host == "app.example.com") {
			t.Errorf("%s: a stored credential changed what is scanned", host)
		}
	}
}
