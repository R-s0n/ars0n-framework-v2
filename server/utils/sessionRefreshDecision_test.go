package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

// visitorCookieApp gives every visitor a session cookie, as most web frameworks do, and signs that
// session in only when the password is right.
type visitorCookieApp struct {
	server   *httptest.Server
	signedIn map[string]bool
	issued   int
	refuse   func(http.ResponseWriter) // how the app answers a wrong password
}

func newVisitorCookieApp(t *testing.T) *visitorCookieApp {
	t.Helper()
	a := &visitorCookieApp{signedIn: map[string]bool{"live-session": true}}
	a.refuse = func(w http.ResponseWriter) { w.WriteHeader(401) }
	issue := func(w http.ResponseWriter, kind string) string {
		a.issued++
		value := fmt.Sprintf("%s-%d", kind, a.issued)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: value, Path: "/"})
		return value
	}
	a.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sid := ""
		if c, err := r.Cookie("sid"); err == nil {
			sid = c.Value
		}
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodGet {
				issue(w, "anonymous")
				io.WriteString(w, `<form>Log in <input type="password"></form>`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), "password=right") {
				a.refuse(w)
				return
			}
			a.signedIn[issue(w, "signed-in")] = true
			w.Header().Set("Location", "/me")
			w.WriteHeader(302)
		case "/me":
			if !a.signedIn[sid] {
				w.Header().Set("Location", "/login")
				w.WriteHeader(302)
				return
			}
			io.WriteString(w, "account page")
		case "/form":
			if !a.signedIn[sid] {
				io.WriteString(w, `<form>Log in <input type="password"></form>`)
				return
			}
			io.WriteString(w, "account page")
		case "/home":
			if a.signedIn[sid] {
				io.WriteString(w, "welcome back, here is a page that only signed in people see")
				return
			}
			io.WriteString(w, "hello")
		default:
			io.WriteString(w, "the same for everyone")
		}
	}))
	t.Cleanup(a.server.Close)
	return a
}

func (a *visitorCookieApp) token(t *testing.T, ctx context.Context, password string, lastPage string) string {
	t.Helper()
	host := "\r\nHost: " + strings.TrimPrefix(a.server.URL, "http://") + "\r\n"
	form := "username=a&password=" + password
	target := refreshProofTarget(t, ctx, a.server.URL)
	flowID := refreshProofFlow(t, ctx, target, a.server.URL, "login", []string{
		"GET /login HTTP/1.1" + host + "\r\n",
		"POST /login HTTP/1.1" + host + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + fmt.Sprint(len(form)) + "\r\n\r\n" + form,
		"GET " + lastPage + " HTTP/1.1" + host + "\r\n",
	})
	return refreshProofToken(t, ctx, target, flowID, "live-session")
}

func refreshOnce(t *testing.T, tokenID string) map[string]interface{} {
	t.Helper()
	token, err := loadSessionToken(tokenID)
	if err != nil {
		t.Fatalf("load token: %v", err)
	}
	run, err := startSessionRefreshRun(token)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	return refreshRunResponse(run)
}

func TestAFailedLoginKeepsTheStoredSession(t *testing.T) {
	ctx := triageTestDB(t)
	for name, refuse := range map[string]func(http.ResponseWriter){
		"refused with 401":     func(w http.ResponseWriter) { w.WriteHeader(401) },
		"the login form again": func(w http.ResponseWriter) { io.WriteString(w, `Log in <input type="password">`) },
		"back to the login":    func(w http.ResponseWriter) { w.Header().Set("Location", "/login?error=1"); w.WriteHeader(302) },
	} {
		t.Run(name, func(t *testing.T) {
			app := newVisitorCookieApp(t)
			app.refuse = refuse
			tokenID := app.token(t, ctx, "wrong", "/me")

			got := refreshOnce(t, tokenID)
			if got["status"] != "login_failed" || got["new_value_set"] != false {
				t.Errorf("a failed login was reported as %v: %v", got["status"], got["detail"])
			}
			if v := refreshProofStoredValue(t, ctx, tokenID); v != "live-session" {
				t.Errorf("the working session was replaced with %q", v)
			}

			// The failed replay left a redirect to the login page behind. The session still works, and the
			// check has to say so.
			token, _ := loadSessionToken(tokenID)
			if status, detail, _ := runSessionTokenValidation(token); status != tokenStatusActive {
				t.Errorf("a live session was judged %s after a failed replay: %s", status, detail)
			}
		})
	}
}

func TestAWorkingLoginReplacesTheStoredSession(t *testing.T) {
	ctx := triageTestDB(t)
	app := newVisitorCookieApp(t)
	tokenID := app.token(t, ctx, "right", "/me")
	if got := refreshOnce(t, tokenID); got["status"] != "refreshed" || got["new_value_set"] != true {
		t.Fatalf("a good login was reported as %v: %v", got["status"], got["detail"])
	}
	if v := refreshProofStoredValue(t, ctx, tokenID); !strings.HasPrefix(v, "signed-in-") {
		t.Fatalf("stored %q", v)
	}
}

// The login step looks fine and nothing redirects to a login page, but the new cookie is a visitor's.
func TestAnUnprovenValueDoesNotReplaceOneThatStillWorks(t *testing.T) {
	ctx := triageTestDB(t)
	app := newVisitorCookieApp(t)
	app.refuse = func(w http.ResponseWriter) { io.WriteString(w, "ok") }
	tokenID := app.token(t, ctx, "wrong", "/home")

	got := refreshOnce(t, tokenID)
	if got["status"] != "login_failed" {
		t.Errorf("status = %v: %v", got["status"], got["detail"])
	}
	if v := refreshProofStoredValue(t, ctx, tokenID); v != "live-session" {
		t.Errorf("the working session was replaced with %q", v)
	}
}

// A page that looks the same for everyone cannot tell a live session from a dead one. A page that
// shows everyone the login form can.
func TestOnlyALoginFormOnBothSidesMeansTheSessionIsDead(t *testing.T) {
	ctx := triageTestDB(t)
	app := newVisitorCookieApp(t)
	for page, want := range map[string]string{"/form": tokenStatusNotHonoured, "/news": tokenStatusError} {
		tokenID := app.token(t, ctx, "wrong", page)
		if _, err := dbPool.Exec(ctx, `UPDATE session_tokens SET token_value = 'dead-session' WHERE id = $1`, tokenID); err != nil {
			t.Fatal(err)
		}
		token, _ := loadSessionToken(tokenID)
		if status, detail, _ := runSessionTokenValidation(token); status != want {
			t.Errorf("%s: got %s, want %s: %s", page, status, want, detail)
		}
	}
}

func TestLoginFailureLooksOnlyAtTheLoginAndTheLastStep(t *testing.T) {
	status := func(n int) *int { return &n }
	login := AuthFlowStep{StepOrder: 1, RawRequest: "POST /login HTTP/1.1\r\nHost: a.test\r\n\r\nusername=a&password=b", ResponseStatus: status(302)}
	missing := AuthFlowStep{StepOrder: 2, RawRequest: "GET /favicon.ico HTTP/1.1\r\nHost: a.test\r\n\r\n", ResponseStatus: status(404)}
	telemetry := AuthFlowStep{StepOrder: 3, RawRequest: "POST /events HTTP/1.1\r\nHost: a.test\r\n\r\nn=1", ResponseStatus: status(400)}
	if _, got := loginFailureIn([]AuthFlowStep{login, missing, telemetry}); got != "" {
		t.Errorf("a harmless failure after the login was taken for a failed login: %s", got)
	}

	// A second factor is the login step that counts.
	code := AuthFlowStep{StepOrder: 2, RawRequest: "POST /login/code HTTP/1.1\r\nHost: a.test\r\n\r\n{\"otp\":\"123456\"}", ResponseStatus: status(403)}
	if _, got := loginFailureIn([]AuthFlowStep{login, code, missing}); !strings.Contains(got, "Step 2 (POST /login/code) answered 403") {
		t.Errorf("got %q", got)
	}

	unsent := login
	unsent.ResponseStatus, unsent.Error = nil, "no value for {{af:csrf}}"
	if _, got := loginFailureIn([]AuthFlowStep{unsent}); !strings.Contains(got, "could not be sent") {
		t.Errorf("got %q", got)
	}
}

// A credential with only a refresh flow can be proven too, and the proof keeps the refresh token an
// issuer hands out in exchange for the old one.
func TestAProofUsesTheRefreshFlowAndKeepsTheRotatedRefreshToken(t *testing.T) {
	ctx := triageTestDB(t)
	if err := EnsureSessionTokenProfileSchema(ctx); err != nil {
		t.Fatalf("schema: %v", err)
	}
	access, refresh := "access-0", "refresh-0"
	n := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/token" {
			body, _ := io.ReadAll(r.Body)
			if parseFormBodyForTest(string(body))["refresh_token"] != refresh {
				w.WriteHeader(400)
				return
			}
			n++
			access, refresh = fmt.Sprintf("access-%d", n), fmt.Sprintf("refresh-%d", n)
			fmt.Fprintf(w, `{"access_token":%q,"refresh_token":%q,"expires_in":900,"token_type":"Bearer"}`, access, refresh)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+access {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, "account")
	}))
	t.Cleanup(server.Close)

	target := refreshProofTarget(t, ctx, server.URL)
	flowID := refreshProofFlow(t, ctx, target, server.URL, "refresh", []string{
		"POST /oauth2/token HTTP/1.1\r\nHost: " + strings.TrimPrefix(server.URL, "http://") + "\r\n" +
			"Content-Type: application/x-www-form-urlencoded\r\n\r\n" +
			"grant_type=refresh_token&refresh_token={{token:refresh_token}}"})
	var refreshID, accessID string
	if err := dbPool.QueryRow(ctx, `
		INSERT INTO session_tokens (scope_target_id, name, token_type, token_role, token_value, is_active)
		VALUES ($1,'refresh','bearer','refresh','refresh-0',TRUE) RETURNING id::text`, target).Scan(&refreshID); err != nil {
		t.Fatal(err)
	}
	if err := dbPool.QueryRow(ctx, `
		INSERT INTO session_tokens (scope_target_id, name, token_type, header_name, value_prefix, token_value,
		  is_active, refresh_flow_id, refresh_token_id)
		VALUES ($1,'access','bearer','Authorization','Bearer ','access-0',TRUE,$2,$3) RETURNING id::text`,
		target, flowID, refreshID).Scan(&accessID); err != nil {
		t.Fatal(err)
	}

	for round := 1; round <= 2; round++ {
		got := ProveSessionRefresh(ctx, accessID)
		if !got.Proven {
			t.Fatalf("round %d: %s: %s", round, got.Code, got.Detail)
		}
		if v := refreshProofStoredValue(t, ctx, accessID); v != access {
			t.Fatalf("round %d: stored access token %q, issued %q", round, v, access)
		}
		if v := refreshProofStoredValue(t, ctx, refreshID); v != refresh {
			t.Fatalf("round %d: stored refresh token %q, issued %q", round, v, refresh)
		}
	}
}

// A login recorded with Record Auth Flows is as good a source as a manual crawl. The login request
// still carries the old cookie, so the one its answer set is the one to keep.
func TestRecaptureReadsARecordedLogin(t *testing.T) {
	ctx := triageTestDB(t)
	target := refreshProofTarget(t, ctx, "https://app.example.test")
	var recording string
	if err := dbPool.QueryRow(ctx, `
		INSERT INTO auth_recordings (scope_target_id, category, name) VALUES ($1,'login','login') RETURNING id::text`,
		target).Scan(&recording); err != nil {
		t.Fatal(err)
	}
	record := func(seq int, url, headers, setCookies string) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO auth_recorded_requests (recording_id, seq, method, url, raw_request, request_headers, set_cookies, occurred_at)
			VALUES ($1,$2,'GET',$3,'',$4,$5, NOW())`, recording, seq, url, headers, setCookies); err != nil {
			t.Fatal(err)
		}
	}
	record(1, "https://app.example.test/login", `{"Cookie":"sid=old; lang=en; flash=1"}`,
		`["sid=new; Path=/; HttpOnly","flash=; Max-Age=0"]`)
	record(2, "https://elsewhere.test/", `{"Cookie":"sid=foreign"}`, `[]`)

	got, err := freshestCapturedCookieHeader(target, "app.example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	if got != "lang=en; sid=new" {
		t.Fatalf("got %q", got)
	}
	record(3, "https://app.example.test/me", `{"cookie":"sid=newer"}`, `[]`)
	if got, _ := freshestCapturedCookieHeader(target, "app.example.test", ""); got != "sid=newer" {
		t.Fatalf("the newest request should win, got %q", got)
	}
}

// A session that lives four minutes used to die, because the next refresh waited 15 minutes after a good one.
func TestAutoRefreshFollowsAShortLifetime(t *testing.T) {
	ctx := triageTestDB(t)
	logins, status := 0, 200
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		switch {
		case r.URL.Path == "/login" && status == 200:
			logins++
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: fmt.Sprintf("signed-in-%d", logins), Path: "/", MaxAge: 240})
		case r.URL.Path == "/login":
			logins++
			w.WriteHeader(status)
		case err != nil || !strings.HasPrefix(c.Value, "signed-in-"):
			w.WriteHeader(401)
		default:
			io.WriteString(w, "account page")
		}
	}))
	defer app.Close()
	host := "\r\nHost: " + strings.TrimPrefix(app.URL, "http://") + "\r\n"
	target := refreshProofTarget(t, ctx, app.URL)
	flowID := refreshProofFlow(t, ctx, target, app.URL, "login", []string{
		"POST /login HTTP/1.1" + host + "Content-Length: 14\r\n\r\npassword=right", "GET /me HTTP/1.1" + host + "\r\n"})
	tokenID := refreshProofToken(t, ctx, target, flowID, "signed-in-0")
	// Three of the four minutes are over.
	threeMinutesLater := func() {
		t.Helper()
		if _, err := dbPool.Exec(ctx, `UPDATE session_tokens SET auto_refresh = TRUE,
			last_refreshed_at = NOW() - interval '3 minutes', expires_at = NOW() + interval '1 minute' WHERE id = $1`, tokenID); err != nil {
			t.Fatal(err)
		}
	}
	for round := 1; round <= 2; round++ {
		threeMinutesLater()
		runDueAutoRefreshes()
		if want, got := fmt.Sprintf("signed-in-%d", round), refreshProofStoredValue(t, ctx, tokenID); got != want {
			t.Fatalf("round %d stored %q, want %q", round, got, want)
		}
		runDueAutoRefreshes()
		if logins != round {
			t.Fatalf("a session that was just renewed was renewed again: %d logins", logins)
		}
	}
	// A failure still waits.
	status = 500
	for i := 0; i < 2; i++ {
		threeMinutesLater()
		runDueAutoRefreshes()
	}
	if logins != 3 {
		t.Errorf("%d logins, want one failed one after the two good ones", logins)
	}
}

// The person has to see which step did what, and which session the login gave out.
func TestAReplayNamesTheSessionItProduced(t *testing.T) {
	ctx := triageTestDB(t)
	replay := func(password string) []AuthFlowStep {
		t.Helper()
		app := newVisitorCookieApp(t)
		token, err := loadSessionToken(app.token(t, ctx, password, "/me"))
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		ReplayAuthFlow(w, mux.SetURLVars(httptest.NewRequest("POST", "/", nil), map[string]string{"flow_id": token.AuthFlowID}))
		var steps []AuthFlowStep
		if err := json.Unmarshal(w.Body.Bytes(), &steps); err != nil || len(steps) != 3 {
			t.Fatalf("%d %v %s", w.Code, err, w.Body.String())
		}
		return steps
	}

	steps := replay("right")
	if got := steps[1].Issued; len(got) != 1 || got[0].Name != "sid" || got[0].Value != "signed-in-2" ||
		got[0].Role != tokenRoleCredential || got[0].Host != "127.0.0.1" || got[0].Header != "Set-Cookie: sid=signed-in-2; Path=/" {
		t.Errorf("the login step handed out %+v", got)
	}
	for i, s := range steps {
		if s.LoginProblem != "" {
			t.Errorf("step %d of a good login says %q", i+1, s.LoginProblem)
		}
	}
	steps = replay("wrong")
	if steps[1].LoginProblem == "" || len(steps[1].Issued) != 0 {
		t.Errorf("a refused login says %q and handed out %+v", steps[1].LoginProblem, steps[1].Issued)
	}

	bearer := issuedCredentials(AuthFlowStep{RawRequest: "POST /token HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
		ResponseHeaders: map[string][]string{"Set-Cookie": {"csrftoken=c1; Path=/", "old=; Max-Age=0"}},
		ResponseBody:    `{"access_token":"abc123","token_type":"Bearer","expires_in":600}`}, "")
	if len(bearer) != 2 || bearer[0].Role != tokenRoleCompanion || bearer[1].Value != "abc123" ||
		bearer[1].Header != "Authorization: Bearer abc123" || bearer[1].ExpiresAt == nil || bearer[0].Host != "api.example.com" || bearer[1].Host != "" {
		t.Errorf("a token answer handed out %+v", bearer)
	}
}
