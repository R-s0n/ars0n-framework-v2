package utils

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

// A pasted request with no Content-Length used to be stored, sent with an empty body, and answered
// 400 by the target. Nothing said the body had been dropped, so the target got the blame.
func TestNormalizeRawRequestAddsTheMissingContentLength(t *testing.T) {
	raw := "POST /cookieless/start HTTP/1.1\n" +
		"Host: auth.example.com\n" +
		"Content-Type: application/json\n" +
		"\n" +
		`{"phone_number":"+15550001111"}`

	got := normalizeRawRequest(raw)

	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(got)))
	if err != nil {
		t.Fatalf("normalized request does not parse: %v", err)
	}
	body, _ := io.ReadAll(req.Body)
	if string(body) != `{"phone_number":"+15550001111"}` {
		t.Errorf("body came back as %q, want the JSON that was pasted", string(body))
	}
	if req.ContentLength != 31 {
		t.Errorf("Content-Length = %d, want 31", req.ContentLength)
	}
}

// A stale Content-Length is worse than a missing one: it truncates the body silently.
func TestNormalizeRawRequestCorrectsAStaleContentLength(t *testing.T) {
	raw := "POST /verify HTTP/1.1\nHost: auth.example.com\nContent-Length: 4\n\n" +
		`{"otp":"694768","platform":"WEB"}`

	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(normalizeRawRequest(raw))))
	if err != nil {
		t.Fatalf("does not parse: %v", err)
	}
	body, _ := io.ReadAll(req.Body)
	if string(body) != `{"otp":"694768","platform":"WEB"}` {
		t.Errorf("body truncated to %q", string(body))
	}
}

// Headers with no blank line terminator were a silent failure on GET-only requests.
func TestNormalizeRawRequestTerminatesHeaders(t *testing.T) {
	raw := "GET /profile/user HTTP/1.1\nHost: api.example.com\nAccept: application/json"
	got := normalizeRawRequest(raw)
	if !strings.HasSuffix(got, "\r\n\r\n") {
		t.Errorf("header block not terminated: %q", got[len(got)-8:])
	}
	if _, err := http.ReadRequest(bufio.NewReader(strings.NewReader(got))); err != nil {
		t.Errorf("does not parse: %v", err)
	}
}

// A bodyless request must not gain a Content-Length, and a chunked one must keep its own framing.
func TestNormalizeRawRequestLeavesFramingAlone(t *testing.T) {
	got := normalizeRawRequest("GET / HTTP/1.1\nHost: example.com\n\n")
	if strings.Contains(strings.ToLower(got), "content-length") {
		t.Errorf("a bodyless GET gained a Content-Length: %q", got)
	}

	chunked := normalizeRawRequest("POST /u HTTP/1.1\nHost: e.com\nTransfer-Encoding: chunked\n\nabc")
	if strings.Contains(strings.ToLower(chunked), "content-length") {
		t.Errorf("a chunked request gained a Content-Length: %q", chunked)
	}
}

// Unsendable pastes are refused at save time with a reason, rather than at the target.
func TestRawRequestProblemExplainsWhatIsWrong(t *testing.T) {
	if p := rawRequestProblem(normalizeRawRequest("GET / HTTP/1.1\nAccept: */*\n\n")); p == "" {
		t.Error("a request with no Host was accepted")
	} else if !strings.Contains(p, "Host") {
		t.Errorf("unhelpful message: %q", p)
	}

	if p := rawRequestProblem("this is not an HTTP request at all"); p == "" {
		t.Error("garbage was accepted")
	}

	if p := rawRequestProblem(normalizeRawRequest("GET / HTTP/1.1\nHost: example.com\n\n")); p != "" {
		t.Errorf("a valid request was rejected: %q", p)
	}
}

// The step's own Host decides where it goes. base_url as an override sent every step of a
// cross-host flow to the scope target, which is never where step one belongs.
func TestResolveBaseURLPrefersTheStepsOwnHost(t *testing.T) {
	step := "POST /cookieless/start HTTP/1.1\r\nHost: dev-partner-auth.contoso.example\r\n\r\n"

	got := resolveBaseURL(step, "https://global.cdn.mercury-dev.fabrikam.example")
	if got != "https://dev-partner-auth.contoso.example" {
		t.Errorf("resolveBaseURL = %q, want the step's own host", got)
	}
}

// base_url still supplies scheme and port when it names the same host, so a flow pinned to a local
// or non-standard origin is not silently upgraded to https on 443.
func TestResolveBaseURLKeepsSchemeAndPortForTheSameHost(t *testing.T) {
	step := "GET /login HTTP/1.1\r\nHost: localhost\r\n\r\n"
	if got := resolveBaseURL(step, "http://localhost:8080"); got != "http://localhost:8080" {
		t.Errorf("resolveBaseURL = %q, want http://localhost:8080", got)
	}
}

// The port in the Host header is where the request goes. The base only says http or https.
func TestResolveBaseURLKeepsTheRequestsOwnPort(t *testing.T) {
	cases := []struct{ host, base, want string }{
		{"app.fabrikam.test:4000", "http://app.fabrikam.test:8080", "http://app.fabrikam.test:4000"},
		{"app.fabrikam.test:8080", "http://app.fabrikam.test", "http://app.fabrikam.test:8080"},
		{"app.fabrikam.test:443", "http://app.fabrikam.test:8080", "https://app.fabrikam.test:443"},
		{"other.fabrikam.test", "http://app.fabrikam.test:8080", "http://other.fabrikam.test"},
		{"idp.fabrikam.test:8080", "http://app.fabrikam.test", "http://idp.fabrikam.test:8080"},
		{"127.0.0.1:4000", "http://localhost:3000", "http://127.0.0.1:4000"},
		{"other.fabrikam.test", "https://app.fabrikam.test", "https://other.fabrikam.test"},
		// A login at another site must not fall back to clear text because the app is on http.
		{"login.adatum.example", "http://localhost:3000", "https://login.adatum.example"},
		{"app.fabrikam.test:4000", "", "https://app.fabrikam.test:4000"},
	}
	for _, tc := range cases {
		if got := resolveBaseURL("GET / HTTP/1.1\r\nHost: "+tc.host+"\r\n\r\n", tc.base); got != tc.want {
			t.Errorf("Host %s with base %s goes to %s, want %s", tc.host, tc.base, got, tc.want)
		}
	}
}

// A recorded step goes back to where the browser sent it, until somebody edits its Host header.
func TestARecordedStepKeepsItsOrigin(t *testing.T) {
	step := "GET / HTTP/1.1\r\nHost: idp.adatum.example\r\n\r\n"
	if got := resolveStepBaseURL(step, "http://idp.adatum.example", "https://app.fabrikam.test"); got != "http://idp.adatum.example" {
		t.Errorf("recorded over http, resolved to %s", got)
	}
	if got := resolveStepBaseURL(step, "http://old.adatum.example", "https://app.fabrikam.test"); got != "https://idp.adatum.example" {
		t.Errorf("the edited Host was ignored: %s", got)
	}
}

// A recorded login carries the cookie from before the login. The one the replay has just been given
// must replace it, not follow it: most servers read the first cookie of a name.
func TestAReplaySendsEachCookieOnce(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Cookie"))
		if r.URL.Path == "/login" {
			w.Header().Set("Set-Cookie", "sid=fresh; Path=/")
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	login := "GET /login HTTP/1.1\r\nHost: " + host + "\r\nCookie: sid=recorded; theme=dark\r\n\r\n"
	me := "GET /me HTTP/1.1\r\nHost: " + host + "\r\nCookie: sid=recorded; theme=dark\r\n\r\n"

	for name, send := range replaySenders(srv.URL) {
		got = nil
		jar, _ := cookiejar.New(nil)
		for _, raw := range []string{login, me} {
			if err := send(raw, jar); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if got[0] != "sid=recorded; theme=dark" {
			t.Errorf("%s: the first step was changed: %q", name, got[0])
		}
		if got[1] != "theme=dark; sid=fresh" {
			t.Errorf("%s: cookies after the login = %q, want theme=dark; sid=fresh", name, got[1])
		}
	}
}

// And it is still the fallback for a request with no Host.
func TestResolveBaseURLFallsBackToFlowBase(t *testing.T) {
	if got := resolveBaseURL("nonsense", "https://app.example.com"); got != "https://app.example.com" {
		t.Errorf("resolveBaseURL = %q", got)
	}
	if got := resolveBaseURL("nonsense", "http://app.example.com"+baseFromTarget); got != "" {
		t.Errorf("a step without a host was sent to the scope target: %q", got)
	}
	if got := resolveBaseURL("GET / HTTP/1.1\r\nHost: app.example.com:8080\r\n\r\n", "http://app.example.com"+baseFromTarget); got != "http://app.example.com:8080" {
		t.Errorf("the scope target's scheme was not used: %q", got)
	}
	if got := resolveBaseURL("nonsense", ""); got != "" {
		t.Errorf("resolveBaseURL = %q, want empty", got)
	}
}

// A target saved as a bare domain, and a step on another port, go where the app was seen.
func TestAFlowWithoutABaseURLUsesTheSchemeThatWasSeen(t *testing.T) {
	ctx, target := vectorStoreTarget(t, "shop.lab.test")
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_url_endpoints
		(scope_target_id, url, normalized_url, method, domain, path, scheme, port) VALUES
		($1,'http://shop.lab.test/','a','GET','shop.lab.test','/','http',NULL),
		($1,'https://shop.lab.test:8443/','b','GET','shop.lab.test','/','https',8443),
		($1,'http://api.lab.test:9000/','c','GET','api.lab.test','/','http',9000)`, target); err != nil {
		t.Fatal(err)
	}
	if host, base := targetBaseURL(ctx, target); host != "shop.lab.test" || base != "http://shop.lab.test" {
		t.Errorf("target base = %q %q", host, base)
	}
	base, err := getFlowBaseURL(refreshProofFlow(t, ctx, target, "", "login", nil))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"shop.lab.test": "http://shop.lab.test", "shop.lab.test:8443": "https://shop.lab.test:8443",
		"api.lab.test:9000": "http://api.lab.test:9000", "login.idp.test": "https://login.idp.test",
	} {
		if got := resolveBaseURL("GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n", base); got != want {
			t.Errorf("%s goes to %q, want %q", host, got, want)
		}
	}
	if got := resolveBaseURL("nonsense", base); got != "" {
		t.Errorf("a step without a host was sent to the scope target: %q", got)
	}
}

// "This step needs nothing" has to survive, or the app asks again on every visit.
func TestAnAnsweredStepIsNotAskedAboutAgain(t *testing.T) {
	ctx, target := vectorStoreTarget(t, "https://app.example.com")
	flowID := refreshProofFlow(t, ctx, target, "", "login", []string{
		"POST /mfa HTTP/1.1\r\nHost: app.example.com\r\n\r\notp=123456"})
	read := func() AuthFlowStep {
		t.Helper()
		w := httptest.NewRecorder()
		GetAuthFlowSteps(w, mux.SetURLVars(httptest.NewRequest("GET", "/", nil), map[string]string{"flow_id": flowID}))
		var steps []AuthFlowStep
		if err := json.Unmarshal(w.Body.Bytes(), &steps); err != nil || len(steps) != 1 {
			t.Fatalf("%v %s", err, w.Body.String())
		}
		return steps[0]
	}
	step := read()
	if step.Interaction != nil || step.SuggestedInteraction == nil {
		t.Fatalf("no question about a one-time code: %+v", step)
	}
	w := httptest.NewRecorder()
	UpdateAuthFlowStep(w, mux.SetURLVars(httptest.NewRequest("PUT", "/", strings.NewReader(`{"interaction":{"kind":"none"}}`)),
		map[string]string{"step_id": step.ID}))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if step = read(); step.SuggestedInteraction != nil || step.Interaction == nil || step.Interaction.needsInput() {
		t.Errorf("the answer was not kept: %+v %+v", step.Interaction, step.SuggestedInteraction)
	}
}

// A body Postgres cannot store used to abort the UPDATE, leaving the previous run's response in
// place while the endpoint answered 200.
func TestSanitizeForTextColumnMakesABodyStorable(t *testing.T) {
	if got := sanitizeForTextColumn("plain ascii"); got != "plain ascii" {
		t.Errorf("valid text was altered: %q", got)
	}
	if got := sanitizeForTextColumn("héllo wörld ✓"); got != "héllo wörld ✓" {
		t.Errorf("valid UTF-8 was altered: %q", got)
	}

	// A gzip magic number, which is what an undecoded response starts with.
	gzipish := string([]byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xfe})
	got := sanitizeForTextColumn(gzipish)
	for _, r := range got {
		if r == 0 || r == 0xFFFD {
			t.Errorf("unstorable rune survived: %q", got)
		}
	}

	withNUL := "before\x00after"
	if strings.ContainsRune(sanitizeForTextColumn(withNUL), 0) {
		t.Error("NUL byte survived, the UPDATE will still fail")
	}
}

// replaySenders are the ways a stored request goes out.
func replaySenders(base string) map[string]func(raw string, jar http.CookieJar) error {
	return map[string]func(raw string, jar http.CookieJar) error{
		"auth flow and repeater": func(raw string, jar http.CookieJar) error {
			_, _, _, _, _, err := sendRawRequestWithNote(raw, base, jar)
			return err
		},
		"flow builder": func(raw string, jar http.CookieJar) error {
			_, _, _, _, _, err := sendFlowStepRequest(raw, base, jar, time.Second*5)
			return err
		},
		"detected flow": func(raw string, jar http.CookieJar) error {
			_, err := sendDetectedFlowRequest(context.Background(), raw, base+"/", jar,
				ResolveEngagementFrom(nil, EngagementGlobals{}))
			return err
		},
	}
}

// Recorded and imported steps are sent as stored, and some have a body without a Content-Length. The
// parser reads none then, so the login went out empty.
func TestABodyWithoutALengthIsSentWhole(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
	}))
	defer srv.Close()
	for name, send := range replaySenders(srv.URL) {
		for raw, want := range map[string]string{
			"POST / HTTP/1.1\r\nHost: HOST\r\n\r\nuser=a\r\n\r\npassword=b":                           "user=a\r\n\r\npassword=b",
			"POST / HTTP/1.1\nHost: HOST\n\nuser=a":                                                   "user=a",
			"POST / HTTP/1.1\r\nHost: HOST\r\ncontent-length: 4\r\n\r\nuser=a":                        "user",
			"POST / HTTP/1.1\r\nHost: HOST\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n": "hi",
		} {
			got = ""
			if err := send(strings.Replace(raw, "HOST", strings.TrimPrefix(srv.URL, "http://"), 1), nil); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if got != want {
				t.Errorf("%s sent %q, want %q", name, got, want)
			}
		}
	}
}
