package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

// callSession calls one of the token handlers and returns its status and decoded answer.
func callSession(t *testing.T, handler http.HandlerFunc, vars map[string]string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(raw)))
	rec := httptest.NewRecorder()
	handler(rec, mux.SetURLVars(req, vars))
	out := map[string]interface{}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		out["text"] = rec.Body.String()
	}
	return rec.Code, out
}

func pasteSession(t *testing.T, target, name, raw string) map[string]interface{} {
	t.Helper()
	code, out := callSession(t, ParseSessionTokens, map[string]string{"scope_target_id": target},
		map[string]string{"raw": raw, "name": name})
	if code != http.StatusOK {
		t.Fatalf("paste %q: status %d, %v", name, code, out)
	}
	return out
}

func sentCookies(t *testing.T, target string) string {
	t.Helper()
	m, _ := LoadScopedAuthContext(target).For(scopeTargetHost(target))
	if m == nil {
		return ""
	}
	return m.Cookies
}

// Pasting Bob's cookie must not overwrite Alice's. Both stay, scans use the one switched on last, and
// the answer says that Alice was switched off.
func TestASecondAccountDoesNotOverwriteTheFirst(t *testing.T) {
	ctx := triageTestDB(t)
	target, _ := scanCredTarget(t, ctx)

	pasteSession(t, target, "Alice (admin)", "Cookie: PHPSESSID=AAA_alice")
	out := pasteSession(t, target, "Bob (member)", "Cookie: PHPSESSID=BBB_bob")
	detail, _ := out["detail"].(string)
	if !strings.Contains(detail, `Scans now use "Bob (member)"`) || !strings.Contains(detail, `"Alice (admin)" is off`) {
		t.Errorf("the answer does not say which account scans use: %q", detail)
	}
	if got := sentCookies(t, target); got != "PHPSESSID=BBB_bob" {
		t.Errorf("scans send %q, want Bob's cookie once", got)
	}

	tokens, err := loadSessionTokensForTarget(ctx, target)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("%d tokens stored (%v), want 2", len(tokens), err)
	}
	ids := map[string]string{}
	for _, token := range tokens {
		ids[token.Name] = token.ID
	}

	// Alice's session is renewed under her own name: her row, not a third one, and she is on again.
	out = pasteSession(t, target, "Alice (admin)", "Cookie: PHPSESSID=AAA_new")
	if detail, _ = out["detail"].(string); !strings.Contains(detail, `Replaced the stored value of "Alice (admin)"`) {
		t.Errorf("the answer does not say a value was replaced: %q", detail)
	}
	if token, _ := loadSessionToken(ids["Alice (admin)"]); token.TokenValue != "AAA_new" || !token.IsActive {
		t.Errorf("Alice's row = %+v", token)
	}
	if token, _ := loadSessionToken(ids["Bob (member)"]); token.TokenValue != "BBB_bob" || token.IsActive {
		t.Errorf("Bob's row = %+v, want his value kept and switched off for scans", token)
	}

	code, out := callSession(t, ActivateSessionToken, map[string]string{"id": ids["Bob (member)"]}, map[string]bool{"active": true})
	if off, _ := out["switched_off"].([]interface{}); code != http.StatusOK || len(off) != 1 || off[0] != "Alice (admin)" {
		t.Errorf("activate answered %d %v", code, out)
	}
	if got := sentCookies(t, target); got != "PHPSESSID=BBB_bob" {
		t.Errorf("after activating Bob, scans send %q", got)
	}
}

// Validating a token writes to its row. That must not make it the one scans use.
func TestTheTokenSwitchedOnLastIsUsed(t *testing.T) {
	ctx := triageTestDB(t)
	target, _ := scanCredTarget(t, ctx)
	host := scopeTargetHost(target)
	for _, row := range []struct{ name, value, when string }{{"Alice", "alice", "2 hours"}, {"Bob", "bob", "1 hour"}} {
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO session_tokens (scope_target_id, name, token_type, header_name, value_prefix, token_value,
			  scope_domains, is_active, activated_at)
			VALUES ($1,$2,'bearer','Authorization','Bearer ',$3,$4,TRUE,NOW() - $5::interval)`,
			target, row.name, row.value, []string{host}, row.when); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := dbPool.Exec(ctx, `UPDATE session_tokens SET updated_at = NOW(), last_validated_at = NOW()
		WHERE scope_target_id = $1 AND name = 'Alice'`, target); err != nil {
		t.Fatal(err)
	}
	m, _ := LoadScopedAuthContext(target).For(host)
	if m == nil || m.Headers["Authorization"] != "Bearer bob" {
		t.Fatalf("material = %+v, want Bob's bearer", m)
	}
	if got := authMaterialSource(m); got != "session_manager: Bob" {
		t.Errorf("source = %q, want the account name in it", got)
	}
}

// A cookie of the same name on another host is another session, and a token that signs in a second
// host as well stays on.
func TestOnlyTheSameHostIsReplaced(t *testing.T) {
	ctx := triageTestDB(t)
	target, _ := scanCredTarget(t, ctx)

	pasteSession(t, target, "", "Set-Cookie: sid=one; Domain=one.fabrikam.example\nSet-Cookie: sid=two; Domain=two.fabrikam.example")
	tokens, _ := loadSessionTokensForTarget(ctx, target)
	if len(tokens) != 2 || !tokens[0].IsActive || !tokens[1].IsActive {
		t.Fatalf("tokens = %+v, want two active rows", tokens)
	}

	var both string
	if err := dbPool.QueryRow(ctx, `
		INSERT INTO session_tokens (scope_target_id, name, token_type, cookie_name, token_value, scope_domains, is_active)
		VALUES ($1,'wide','cookie','role','x','{one.fabrikam.example,two.fabrikam.example}',TRUE) RETURNING id::text`, target).Scan(&both); err != nil {
		t.Fatal(err)
	}
	if code, _ := callSession(t, CreateSessionToken, map[string]string{"scope_target_id": target}, map[string]interface{}{
		"name": "narrow", "token_type": "cookie", "cookie_name": "role", "token_value": "y",
		"scope_domains": []string{"one.fabrikam.example"}, "is_active": true}); code != http.StatusCreated {
		t.Fatalf("create answered %d", code)
	}
	if token, _ := loadSessionToken(both); !token.IsActive {
		t.Error("a token that also covers another host was switched off")
	}
}

// Renewing a session by pasting its Cookie header keeps what was known about where it belongs.
func TestRepastingACookieHeaderKeepsItsScope(t *testing.T) {
	ctx := triageTestDB(t)
	target, _ := scanCredTarget(t, ctx)
	pasteSession(t, target, "", "Set-Cookie: sid=one; Domain=fabrikam.example; Secure; HttpOnly")
	pasteSession(t, target, "", "Cookie: sid=two")
	tokens, _ := loadSessionTokensForTarget(ctx, target)
	if len(tokens) != 1 {
		t.Fatalf("%d rows, want the one row renewed", len(tokens))
	}
	if got := tokens[0]; got.TokenValue != "two" || got.CookieDomain != "fabrikam.example" || !got.CookieSecure {
		t.Errorf("row = %+v", got)
	}
}

func TestPastingACurlCommand(t *testing.T) {
	ctx := triageTestDB(t)
	target, _ := scanCredTarget(t, ctx)
	pasteSession(t, target, "", "curl 'http://shop.fabrikam.example/x' \\\n  -H 'Cookie: cu1=v1; cu2=v2' \\\n  -H 'Authorization: Bearer curltok' --compressed")
	tokens, _ := loadSessionTokensForTarget(ctx, target)
	got := map[string]string{}
	for _, token := range tokens {
		got[token.CookieName+token.HeaderName] = token.TokenValue + " " + strings.Join(token.ScopeDomains, ",")
	}
	for name, want := range map[string]string{
		"cu1": "v1 shop.fabrikam.example", "cu2": "v2 shop.fabrikam.example", "Authorization": "curltok shop.fabrikam.example",
	} {
		if got[name] != want {
			t.Errorf("%s = %q, want %q", name, got[name], want)
		}
	}

	code, out := callSession(t, ParseSessionTokens, map[string]string{"scope_target_id": target},
		map[string]string{"raw": "curl https://shop.fabrikam.example/ -b cookies.txt"})
	if text, _ := out["text"].(string); code != http.StatusBadRequest || !strings.Contains(text, "Paste the Cookie header instead") {
		t.Errorf("a cookie file answered %d %v", code, out)
	}
}

// "*.app.example.com" covers the domain and the hosts under it, as it does in the scan scope.
func TestAWildcardScopeReachesTheHostsUnderIt(t *testing.T) {
	ctx := triageTestDB(t)
	target := refreshProofTarget(t, ctx, "https://app.fabrikam.example")
	for _, token := range []map[string]interface{}{
		{"name": "cookie", "token_type": "cookie", "cookie_name": "sid", "token_value": "alice"},
		{"name": "header", "token_type": "header", "header_name": "X-Team", "token_value": "red"},
		{"name": "query", "token_type": "query", "param_name": "key", "token_value": "k1"},
	} {
		token["scope_domains"], token["is_active"] = []string{"*.app.fabrikam.example"}, true
		if code, got := callSession(t, CreateSessionToken, map[string]string{"scope_target_id": target}, token); code != 200 && code != 201 {
			t.Fatalf("create %v: %d %v", token["name"], code, got)
		}
	}
	scan := LoadScopedAuthContext(target)
	for host, want := range map[string]bool{
		"app.fabrikam.example": true, "api.app.fabrikam.example": true,
		"other.fabrikam.example": false, "xapp.fabrikam.example": false, "fabrikam.example": false,
	} {
		m, _ := scan.For(host)
		got := m != nil && m.Cookies == "sid=alice" && m.Headers["X-Team"] == "red" && m.QueryParams["key"] == "k1"
		if got != want || (!want && m != nil) {
			t.Errorf("%s: sent %+v, want a session: %v", host, m, want)
		}
		if triageTokenScopeCovers(normaliseTokenScopes([]string{"*.app.fabrikam.example"}, "", ""), host) != want {
			t.Errorf("%s: the renewal check disagrees with the scan", host)
		}
	}
	if !sameTokenScope("*.fabrikam.example", "fabrikam.example") || sameTokenScope("*.app.fabrikam.example", "app.fabrikam.example") {
		t.Error("a wildcard is the same place as a registrable domain, and not the same as one host")
	}
}
