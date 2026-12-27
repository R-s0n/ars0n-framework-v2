package utils

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func keeperFor(t *testing.T, ctx context.Context, target, name string) SessionKeeper {
	t.Helper()
	k, err := CreateSessionKeeper(ctx, target, name, "", 600)
	if err != nil {
		t.Fatalf("create keeper: %v", err)
	}
	return k
}

func harvestCookies(t *testing.T, ctx context.Context, k SessionKeeper, host, lines string) {
	t.Helper()
	if _, err := storeKeeperHarvest(ctx, k, keeperHarvest{KeeperID: k.ID, Kind: "cookie", Host: host, Value: lines}); err != nil {
		t.Fatalf("store harvest: %v", err)
	}
}

// keeperSeed is what the keeper's browser would be given, as name=value by domain.
func keeperSeed(t *testing.T, ctx context.Context, k SessionKeeper) map[string]keeperCookie {
	t.Helper()
	cookies, err := keeperCookieSeed(ctx, k.ScopeTargetID, k.Name)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]keeperCookie{}
	for _, c := range cookies {
		out[c.Name+"@"+c.Domain] = c
	}
	return out
}

func TestAKeeperStartsOnTheTargetsOwnSchemeAndPort(t *testing.T) {
	ctx := triageTestDB(t)
	target := refreshProofTarget(t, ctx, "http://app.example.test:8080/")
	if k := keeperFor(t, ctx, target, "default"); k.TargetURL != "http://app.example.test:8080" {
		t.Fatalf("target_url = %q", k.TargetURL)
	}
}

// Servers write Domain=example.com without a dot and mean every subdomain.
func TestASeededCookieKeepsItsReach(t *testing.T) {
	for _, c := range []struct {
		name, cookieDomain string
		scopes             []string
		keeper, want       string
	}{
		{"domain without a dot", "example.test", []string{"example.test"}, "", ".example.test"},
		{"domain with a dot", ".app.example.test", []string{"app.example.test"}, "", ".app.example.test"},
		{"captured on another host", "", []string{"idp.example.test"}, "", "idp.example.test"},
		{"scoped to the whole domain by hand", "", []string{"example.test"}, "", "app.example.test"},
		{"the keeper read it on the bare domain", "", []string{"example.test"}, "A", "example.test"},
		{"nothing known", "", nil, "", "app.example.test"},
	} {
		if got := keeperSeedDomain(c.cookieDomain, c.scopes, c.keeper, "app.example.test"); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAKeepersLoginIsStoredPerHostWithItsScope(t *testing.T) {
	ctx := triageTestDB(t)
	target := refreshProofTarget(t, ctx, "https://app.example.test")
	k := keeperFor(t, ctx, target, "A")

	// A login that spans two hosts, both of which call their cookie "session".
	harvestCookies(t, ctx, k, "app.example.test", "Set-Cookie: session=app-1; Path=/; Secure; HttpOnly")
	harvestCookies(t, ctx, k, "idp.example.test", "Set-Cookie: session=idp-1; Path=/\nSet-Cookie: device=d1; Path=/")
	harvestCookies(t, ctx, k, "example.test", "Set-Cookie: sso=s1; Path=/; Domain=example.test")

	seed := keeperSeed(t, ctx, k)
	for key, value := range map[string]string{
		"session@app.example.test": "app-1", "session@idp.example.test": "idp-1",
		"device@idp.example.test": "d1", "sso@.example.test": "s1",
	} {
		if seed[key].Value != value || !seed[key].Harvested {
			t.Errorf("%s = %+v, want a harvested %s", key, seed[key], value)
		}
	}
	if c := seed["session@app.example.test"]; !c.Secure || !c.HttpOnly {
		t.Errorf("the cookie lost its flags: %+v", c)
	}

	// The next login refreshes the same rows.
	harvestCookies(t, ctx, k, "app.example.test", "Set-Cookie: session=app-2; Path=/; Secure")
	if seed = keeperSeed(t, ctx, k); len(seed) != 4 || seed["session@app.example.test"].Value != "app-2" {
		t.Errorf("after the second login: %+v", seed)
	}
}

// Two keepers for two accounts. Their harvests must not decide which account scans use.
func TestAHarvestDoesNotSwitchTheAccountScansUse(t *testing.T) {
	ctx := triageTestDB(t)
	target := refreshProofTarget(t, ctx, "https://app.example.test")
	alice, bob := keeperFor(t, ctx, target, "Alice"), keeperFor(t, ctx, target, "Bob")
	active := func() map[string]bool {
		t.Helper()
		tokens, err := loadSessionTokensForTarget(ctx, target)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, token := range tokens {
			out[token.KeeperName] = token.IsActive
		}
		return out
	}

	harvestCookies(t, ctx, alice, "app.example.test", "Set-Cookie: sid=a1; Path=/")
	harvestCookies(t, ctx, bob, "app.example.test", "Set-Cookie: sid=b1; Path=/")
	harvestCookies(t, ctx, bob, "app.example.test", "Set-Cookie: sid=b2; Path=/")
	if got := active(); !got["Alice"] || got["Bob"] {
		t.Fatalf("Bob's harvest changed the account in use: %v", got)
	}
	// Bob is not used for scans, but his keeper still needs his session.
	if c := keeperSeed(t, ctx, bob)["sid@app.example.test"]; c.Value != "b2" {
		t.Fatalf("Bob's keeper was given %+v", c)
	}
}

func TestAKeepersFirstCookieReplacesThePastedOneForScans(t *testing.T) {
	ctx := triageTestDB(t)
	target := refreshProofTarget(t, ctx, "https://app.example.test")
	pasteSession(t, target, "", "Set-Cookie: sid=pasted; Path=/")
	k := keeperFor(t, ctx, target, "default")
	if c := keeperSeed(t, ctx, k)["sid@app.example.test"]; c.Value != "pasted" || c.Harvested {
		t.Fatalf("the keeper was given %+v", c)
	}
	harvestCookies(t, ctx, k, "app.example.test", "Set-Cookie: sid=fresh; Path=/")
	if got := sentCookies(t, target); got != "sid=fresh" {
		t.Fatalf("scans send %q", got)
	}
}

func TestTheKeeperUsernameAndPasswordChangeSeparately(t *testing.T) {
	defer SetTestMasterKEK(bytes.Repeat([]byte{1}, 32), false)()
	ctx := triageTestDB(t)
	target := refreshProofTarget(t, ctx, "https://app.example.test")
	k := keeperFor(t, ctx, target, "default")
	alice, bob := "alice", " bob "
	if err := SetKeeperCredentials(ctx, k.ID, &alice, ""); !errors.Is(err, errKeeperPasswordRequired) {
		t.Fatalf("without a stored password: %v", err)
	}
	if _, err := dbPool.Exec(ctx, `UPDATE session_keepers SET login_username = 'alice', login_password_enc = 'sealed' WHERE id = $1`, k.ID); err != nil {
		t.Fatal(err)
	}
	if err := SetKeeperCredentials(ctx, k.ID, &bob, ""); err != nil {
		t.Fatal(err)
	}
	var username, sealed string
	if err := dbPool.QueryRow(ctx, `SELECT login_username, encode(login_password_enc, 'escape') FROM session_keepers WHERE id = $1`, k.ID).Scan(&username, &sealed); err != nil {
		t.Fatal(err)
	}
	if username != "bob" || sealed != "sealed" {
		t.Fatalf("username %q, password %q", username, sealed)
	}
	if err := SetKeeperCredentials(ctx, k.ID, nil, "new password"); err != nil {
		t.Fatal(err)
	}
	var blob []byte
	if err := dbPool.QueryRow(ctx, `SELECT login_username, login_password_enc FROM session_keepers WHERE id = $1`, k.ID).Scan(&username, &blob); err != nil {
		t.Fatal(err)
	}
	if password, err := decryptCredential(ctx, blob); err != nil || username != "bob" || password != "new password" {
		t.Fatalf("after a new password: username %q, password %q (%v)", username, password, err)
	}
}

// A browser jar holds more than the session. One cookie that the target refuses must not end a scan
// while another credential still works.
func TestOneWorkingCredentialKeepsAScanAlive(t *testing.T) {
	ctx := triageTestDB(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err == nil && c.Value == "live" {
			io.WriteString(w, "account page")
			return
		}
		if _, err := r.Cookie("trial"); err == nil {
			w.WriteHeader(403)
			return
		}
		io.WriteString(w, "welcome, visitor")
	}))
	t.Cleanup(server.Close)
	target := refreshProofTarget(t, ctx, server.URL)
	add := func(name, value string) string {
		t.Helper()
		var id string
		if err := dbPool.QueryRow(ctx, `
			INSERT INTO session_tokens (scope_target_id, name, token_type, cookie_name, token_value, is_active)
			VALUES ($1,$2,'cookie',$2,$3,TRUE) RETURNING id::text`, target, name, value).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	add("trial", "x")
	if alive, _ := SessionStillHonoured(ctx, target); alive {
		t.Fatal("the only credential is refused, so the session is not alive")
	}
	add("sid", "live")
	if alive, reason := SessionStillHonoured(ctx, target); !alive {
		t.Fatalf("a live session was called dead: %s", reason)
	}
}
