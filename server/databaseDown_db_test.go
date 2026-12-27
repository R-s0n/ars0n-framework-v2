package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/jackc/pgx/v5/pgxpool"
)

const databaseDownText = "The database is not answering. Try again in a moment."

// stopDatabase points the app at a port where nothing listens. The function it returns brings the
// database back.
func stopDatabase(t *testing.T) (start func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dead, err := pgxpool.New(context.Background(), "postgres://nobody:none@"+addr+"/none?sslmode=disable&connect_timeout=3")
	if err != nil {
		t.Fatal(err)
	}
	waitForScanRows(t)
	live := dbPool
	dbPool = dead
	utils.InitDB(dead)
	stopped := true
	start = func() {
		if stopped {
			stopped = false
			dbPool = live
			utils.InitDB(live)
			dead.Close()
		}
	}
	t.Cleanup(start)
	return start
}

func wantDatabaseDown(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	var body struct{ Error, Message string }
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusServiceUnavailable || body.Error != "database_unavailable" || body.Message != databaseDownText {
		t.Errorf("%s: HTTP %d %s", what, rec.Code, rec.Body.String())
	}
}

func TestAnOutageSignsNobodyOut(t *testing.T) {
	ctx := openToolScanTestDB(t)
	defer utils.SetTestMasterKEK(bytes.Repeat([]byte{7}, 32), true)()
	r := buildRouter()
	user, secret, _ := addAccount(t, ctx, "member")
	ip := "192.0.2.91"

	in := signIn(r, ip, user.Email, oldTestPassword, codeNow(t, secret))
	if in.Code != http.StatusOK {
		t.Fatalf("sign in: HTTP %d %s", in.Code, in.Body.String())
	}
	token := "ars0n_api_outage-" + user.ID
	if _, err := dbPool.Exec(ctx, `INSERT INTO api_tokens (user_id, name, client_type, token_prefix, token_hash, scopes) VALUES ($1, 'ci', 'api', 'a', $2, '{api:read}')`,
		user.ID, utils.HashSecretToken(token)); err != nil {
		t.Fatal(err)
	}
	get := func(path, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		} else {
			for _, c := range in.Result().Cookies() {
				req.AddCookie(c)
			}
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	start := stopDatabase(t)
	wantDatabaseDown(t, "a page of a signed-in browser", get("/auth/sessions", ""))
	wantDatabaseDown(t, "a call with a token", get("/auth/sessions", token))
	wantDatabaseDown(t, "the sign-in status", get("/auth/status", ""))
	// More often than an account allows wrong passwords.
	for i := 0; i < 11; i++ {
		wantDatabaseDown(t, "signing in", signIn(r, ip, user.Email, oldTestPassword, codeNow(t, secret)))
	}
	for path, body := range map[string]string{
		"/auth/accept-invite":      `{"invite_token":"x","password":"a password that is long enough"}`,
		"/auth/extension/exchange": `{"pair_code":"x"}`,
	} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		wantDatabaseDown(t, path, rec)
	}
	start()

	if rec := get("/auth/sessions", ""); rec.Code != http.StatusOK {
		t.Errorf("the session is gone after the outage: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := signIn(r, ip, user.Email, oldTestPassword, codeNow(t, secret)); rec.Code != http.StatusOK {
		t.Errorf("signing in during the outage counted as wrong passwords: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := signIn(r, "192.0.2.92", user.Email, "not the password", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("a wrong password: HTTP %d %s", rec.Code, rec.Body.String())
	}
}

// The database can go away between the sign-in check and the access check.
func TestAnOutageIsNotCalledNoAccess(t *testing.T) {
	ctx := openToolScanTestDB(t)
	f := seedBodyAccess(t, ctx)
	r := newBodyAccessRouter("/subfinder/run", "/scopetarget/{id}/activate")
	start := stopDatabase(t)
	for path, body := range map[string]string{
		"/subfinder/run":                        `{"scope_target_id":"` + f.ownID + `"}`,
		"/scopetarget/" + f.ownID + "/activate": `{}`,
	} {
		wantDatabaseDown(t, path, postAs(r, f.outsider, path, body))
	}
	start()
	if rec := postAs(r, f.outsider, "/scopetarget/not-a-uuid/activate", `{}`); rec.Code != http.StatusForbidden {
		t.Errorf("an answer of the database that is an error is not an outage: HTTP %d %s", rec.Code, rec.Body.String())
	}
}
