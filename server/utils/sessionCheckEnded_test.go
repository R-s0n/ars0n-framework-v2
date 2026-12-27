package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setTokenValue(t *testing.T, ctx context.Context, tokenID, value string) SessionToken {
	t.Helper()
	if _, err := dbPool.Exec(ctx, `UPDATE session_tokens SET token_value = $1 WHERE id = $2`, value, tokenID); err != nil {
		t.Fatal(err)
	}
	token, err := loadSessionToken(tokenID)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// A dead cookie gets the same answer as no cookie. On an address that let the session in before, that has
// to stop the scan instead of being called inconclusive.
func TestAnEndedSessionIsExpiredOnAnAddressThatWorkedBefore(t *testing.T) {
	ctx := triageTestDB(t)
	for _, page := range []string{"/me", "/home"} {
		app := newVisitorCookieApp(t)
		tokenID := app.token(t, ctx, "right", page)
		token, _ := loadSessionToken(tokenID)

		token.TokenValue = "dead"
		if status, detail, _ := runSessionTokenValidation(token); status != tokenStatusError {
			t.Errorf("%s: a page never seen to let the session in said %s: %s", page, status, detail)
		}
		token.TokenValue = "live-session"
		if status, detail, _ := runSessionTokenValidation(token); status != tokenStatusActive {
			t.Fatalf("%s: the live session is %s: %s", page, status, detail)
		}
		token = setTokenValue(t, ctx, tokenID, "dead")
		if status, detail, _ := runSessionTokenValidation(token); status != tokenStatusExpired {
			t.Errorf("%s: the ended session is %s: %s", page, status, detail)
		}
		if alive, why := SessionStillHonoured(ctx, token.ScopeTargetID); alive || !strings.Contains(why, "ended") {
			t.Errorf("%s: a scan would go on logged out: %v %q", page, alive, why)
		}

		app.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
		if status, detail, _ := runSessionTokenValidation(token); status != tokenStatusError {
			t.Errorf("%s: a target that is down made the session %s: %s", page, status, detail)
		}
	}
}

// Without an earlier check, the flow's own step says the same.
func TestTheFlowsLastAnswerProvesTheTestPage(t *testing.T) {
	ctx := triageTestDB(t)
	app := newVisitorCookieApp(t)
	tokenID := app.token(t, ctx, "right", "/me")
	token, _ := loadSessionToken(tokenID)
	if _, err := dbPool.Exec(ctx, `UPDATE auth_flow_steps SET response_status = 200
		WHERE auth_flow_id = $1 AND raw_request LIKE 'GET /me %'`, token.AuthFlowID); err != nil {
		t.Fatal(err)
	}
	token = setTokenValue(t, ctx, tokenID, "dead")
	if status, detail, _ := runSessionTokenValidation(token); status != tokenStatusExpired {
		t.Errorf("the ended session is %s: %s", status, detail)
	}
}

// A session made of two cookies: neither works alone, so neither may be called dead while both together
// still work, and a refresh of one must not be thrown away.
func TestHalfOfAWorkingSessionIsNotExpired(t *testing.T) {
	ctx := triageTestDB(t)
	live := "2"
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid, _ := r.Cookie("sid")
		sig, _ := r.Cookie("sig")
		if sid == nil || sig == nil || sid.Value != "a"+live || sig.Value != "b"+live {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte("account page"))
	}))
	t.Cleanup(app.Close)
	target := refreshProofTarget(t, ctx, app.URL)
	host := strings.TrimPrefix(app.URL, "http://")
	flowID := refreshProofFlow(t, ctx, target, app.URL, "login", []string{"GET /me HTTP/1.1\r\nHost: " + host + "\r\n\r\n"})
	if _, err := dbPool.Exec(ctx, `UPDATE auth_flow_steps SET response_status = 200 WHERE auth_flow_id = $1`, flowID); err != nil {
		t.Fatal(err)
	}
	pasteSession(t, target, "Alice", "Cookie: sid=a2; sig=b2")
	if _, err := dbPool.Exec(ctx, `UPDATE session_tokens SET auth_flow_id = $1 WHERE scope_target_id = $2`, flowID, target); err != nil {
		t.Fatal(err)
	}

	tokens, err := loadSessionTokensForTarget(ctx, target)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("%d tokens, %v", len(tokens), err)
	}
	for _, token := range tokens {
		if status, detail, _ := runSessionTokenValidation(token); status != tokenStatusError {
			t.Errorf("%s of a working pair is %s: %s", token.CookieName, status, detail)
		}
	}
	if alive, why := SessionStillHonoured(ctx, target); !alive {
		t.Errorf("the scan was stopped although the pair works: %s", why)
	}

	live = "3" // the login renewed both, and this value is checked before the other one is stored
	if reason, _ := refusesRefreshedValue(tokens[0], "new", nil, ""); reason != "" {
		t.Errorf("the renewed value was refused: %s", reason)
	}
	if alive, _ := SessionStillHonoured(ctx, target); alive {
		t.Error("the pair is dead, and the scan would go on")
	}
}

// Two wrong logins in a row switch auto-refresh off, with the reason, until somebody switches it on again.
func TestAutoRefreshStopsBeforeTheAccountIsLocked(t *testing.T) {
	ctx := triageTestDB(t)
	app := newVisitorCookieApp(t)
	tokenID := app.token(t, ctx, "wrong", "/me")
	logins := func() (n int) {
		if err := dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM session_token_events
			WHERE session_token_id = $1 AND kind = 'refresh' AND status = 'login_failed'`, tokenID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	sweep := func(times int) {
		for i := 0; i < times; i++ {
			autoRefreshAttemptMu.Lock()
			delete(autoRefreshAttempts, tokenID)
			autoRefreshAttemptMu.Unlock()
			runDueAutoRefreshes()
		}
	}
	if _, err := dbPool.Exec(ctx, `UPDATE session_tokens SET auto_refresh = TRUE, is_active = TRUE,
		last_refreshed_at = NOW(), expires_at = NOW() WHERE id = $1`, tokenID); err != nil {
		t.Fatal(err)
	}

	sweep(5)
	token, _ := loadSessionToken(tokenID)
	if logins() != 2 || token.AutoRefresh || !strings.Contains(token.AutoRefreshStopped, "2 failed refreshes") ||
		!strings.Contains(token.AutoRefreshStopped, "401") {
		t.Errorf("%d logins, on=%v, reason %q", logins(), token.AutoRefresh, token.AutoRefreshStopped)
	}

	// Switched on again by hand: the reason goes, and it gets as many tries as before.
	vars := map[string]string{"id": tokenID}
	if code, got := callSession(t, UpdateSessionToken, vars, map[string]interface{}{"auto_refresh": true}); code != 200 {
		t.Fatalf("%d %v", code, got)
	}
	if token, _ = loadSessionToken(tokenID); !token.AutoRefresh || token.AutoRefreshStopped != "" {
		t.Errorf("after switching it on: on=%v, reason %q", token.AutoRefresh, token.AutoRefreshStopped)
	}
	sweep(1)
	if token, _ = loadSessionToken(tokenID); logins() != 3 || !token.AutoRefresh {
		t.Errorf("one failure after switching it on: %d logins, on=%v", logins(), token.AutoRefresh)
	}

	// A login that works starts the count again, and a target that is down does not count.
	recordSessionTokenEvent(tokenID, "refresh", "refreshed", "", nil)
	recordSessionTokenEvent(tokenID, "refresh", "login_failed", "wrong password", nil)
	recordSessionTokenEvent(tokenID, "refresh", "replay_failed", "no answer", nil)
	if n, why := failedLoginsInARow(ctx, tokenID); n != 1 || why != "wrong password" {
		t.Errorf("counted %d in a row, %q", n, why)
	}
}
