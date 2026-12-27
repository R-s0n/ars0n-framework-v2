package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

func replayPost(t *testing.T, h http.HandlerFunc, vars map[string]string, body map[string]any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(raw))), vars)
	rec := httptest.NewRecorder()
	h(rec, req)
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	out["http"] = rec.Code
	return out
}

// The guides say a replayed request is saved with its response. Only the request was, so opening the
// version again showed an empty response pane.
func TestReplayKeepsTheLastResponseWithTheVersion(t *testing.T) {
	ctx := triageTestDB(t)
	target, other := triageTestTarget(t, ctx), triageTestTarget(t, ctx)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/account", http.StatusFound)
			return
		}
		w.Header().Set("X-Order", "42")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("no\x00access"))
	}))
	defer srv.Close()

	raw := "GET /start HTTP/1.1\r\nHost: app.example.com\r\n\r\n"
	version := ""
	if err := dbPool.QueryRow(ctx, `INSERT INTO replay_request_versions (scope_target_id, label, raw_request, base_url)
		VALUES ($1, 'edit', $2, $3) RETURNING id::text`, target, raw, srv.URL).Scan(&version); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"id": version}
	saved := func() map[string]any { return replayPost(t, GetReplayRequestVersionResponse, vars, nil) }
	if got := saved(); got["http"] != 404 || got["error"] != "no_saved_response" {
		t.Fatalf("a version that was never sent has a response: %v", got)
	}

	send := func(scope string, extra map[string]any) map[string]any {
		body := map[string]any{"raw_request": raw, "base_url": srv.URL, "scope_target_id": scope, "version_id": version,
			"send_out_of_scope": true} // the test server is no host of the target
		for k, v := range extra {
			body[k] = v
		}
		return replayPost(t, SendReplayRequest, nil, body)
	}
	if got := send(other, nil); got["version_id"] != nil {
		t.Fatalf("a response was saved into another target's version: %v", got)
	}
	if got := saved(); got["http"] != 404 {
		t.Fatalf("a response was saved into another target's version: %v", got)
	}

	if got := send(target, map[string]any{"follow_redirects": true}); got["version_id"] != version {
		t.Fatalf("not saved: %v", got)
	}
	got := saved()
	rawResponse, _ := got["raw_response"].(string)
	note, _ := got["note"].(string)
	if got["status"] != 403.0 || got["body"] != "noaccess" || got["size_bytes"] != 9.0 ||
		!strings.Contains(rawResponse, "X-Order: 42") || !strings.Contains(note, "after 1 redirect") || got["received_at"] == nil {
		t.Fatalf("saved response: %v", got)
	}

	// Without redirects, and to another address than the version's own.
	alias := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	send(target, map[string]any{"base_url": alias})
	if got := saved(); got["status"] != 302.0 || got["note"] != "Sent to "+alias {
		t.Fatalf("second response: %v", got)
	}
	// No answer at all: the older response is still the evidence.
	if got := send(target, map[string]any{"base_url": "http://127.0.0.1:1"}); got["error"] == "" || got["version_id"] != nil {
		t.Fatalf("a refused connection was saved: %v", got)
	}
	if got := saved(); got["status"] != 302.0 {
		t.Fatalf("a refused connection replaced the response: %v", got)
	}

	if got := replayPost(t, SendReplayRequestVersion, vars, map[string]any{"send_out_of_scope": true}); got["status"] != 302.0 {
		t.Fatalf("version send: %v", got)
	}
	if got := saved(); got["note"] != nil {
		t.Fatalf("sending the version did not save its response: %v", got)
	}
	listed, err := loadReplayVersion(version)
	if err != nil || listed.ResponseStatus != 302 || listed.ResponseAt == nil {
		t.Fatalf("the version does not say it has a response: %+v %v", listed, err)
	}

	replayPost(t, UpdateReplayRequestVersion, vars, map[string]any{"label": "renamed"})
	if got := saved(); got["http"] != 200 {
		t.Fatalf("renaming dropped the response: %v", got)
	}
	replayPost(t, UpdateReplayRequestVersion, vars, map[string]any{"raw_request": strings.Replace(raw, "/start", "/end", 1)})
	if got := saved(); got["http"] != 404 {
		t.Fatalf("the response still stands next to other bytes: %v", got)
	}
}

// Browsers and proxies copy "HTTP/2" into the request line, and the parser refused it.
func TestReplayReadsHTTP2RequestLines(t *testing.T) {
	seen := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Method + " " + r.URL.Path + " " + r.Proto
	}))
	defer srv.Close()
	for _, line := range []string{"GET /a HTTP/2", "GET /a HTTP/2.0", "GET /a http/3 "} {
		for _, rawMode := range []bool{false, true} {
			seen = ""
			got := replayPost(t, SendReplayRequest, nil, map[string]any{
				"raw_request": line + "\r\nHost: app.example.com\r\n\r\n", "base_url": srv.URL, "raw_mode": rawMode})
			note, _ := got["note"].(string)
			if seen != "GET /a HTTP/1.1" || !strings.Contains(note, "sent as HTTP/1.1") {
				t.Errorf("%q raw=%v: server saw %q, answer %v", line, rawMode, seen, got)
			}
		}
		step := normalizeRawRequest(line + "\nHost: app.example.com\n\n")
		if problem := rawRequestProblem(step); problem != "" || !strings.HasPrefix(step, "GET /a HTTP/1.1\r\n") {
			t.Errorf("%q as a flow step: %q %s", line, step, problem)
		}
	}
	if got := executeReplaySend("", "GET /a HTTP/2\r\nHost: app.example.com\r\n\r\n", srv.URL, false); got.Status != 200 || got.Note == "" {
		t.Errorf("a saved version with HTTP/2: %+v", got)
	}
	for _, line := range []string{"GET /a HTTP/1.1", "GET /HTTP/2 HTTP/1.1", "GET /a?b=HTTP/2"} {
		if out, note := requestLineAsHTTP11(line + "\r\nX: HTTP/2\r\n\r\n"); note != "" || !strings.HasPrefix(out, line+"\r\n") {
			t.Errorf("%q was changed to %q (%s)", line, out, note)
		}
	}
}

// "GET {{af:next}} HTTP/1.1" was refused as malformed, although it is a good request once filled in.
func TestStepCheckAllowsPlaceholders(t *testing.T) {
	for raw, ok := range map[string]bool{
		"GET {{af:next}} HTTP/1.1\r\nHost: a.example.com\r\n\r\n":                              true,
		"GET {{af:next|raw}}/more?x={{token:sid|url}} HTTP/1.1\r\nHost: a.example.com\r\n\r\n": true,
		"GET /a/{{af:id}} HTTP/1.1\r\nHost: {{af:host}}:{{af:port}}\r\n\r\n":                   true,
		"GET https://{{af:host}}:{{af:port}}/a HTTP/1.1\r\n\r\n":                               true,
		"GET {{af:next}}\r\nHost: a.example.com\r\n\r\n":                                       false,
		"GET {{next}} HTTP/1.1\r\nHost: a.example.com\r\n\r\n":                                 false,
		"GET {{af:next}} HTTP/1.1\r\n\r\n":                                                     false,
	} {
		if problem := rawRequestProblem(raw); (problem == "") != ok {
			t.Errorf("%q: %q", raw, problem)
		}
	}
}

// Bodies over 2 MB were cut with nothing to say so.
func TestReplaySaysWhenAResponseIsCut(t *testing.T) {
	size := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			w.Header().Set("Content-Length", "50")
			_, _ = w.Write([]byte("half"))
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("a", size)))
	}))
	defer srv.Close()
	send := func(path string) replaySendResponse {
		return executeReplaySend("", "GET "+path+" HTTP/1.1\r\nHost: app.example.com\r\n\r\n", srv.URL, false)
	}
	size = rawResponseBodyCap
	if got := send("/"); got.SizeBytes != size || got.Note != "" {
		t.Errorf("a body of exactly the limit: %d %q", got.SizeBytes, got.Note)
	}
	size++
	if got := send("/"); got.SizeBytes != rawResponseBodyCap || !strings.Contains(got.Note, "longer than 2 MB") {
		t.Errorf("a longer body: %d %q", got.SizeBytes, got.Note)
	}
	if got := send("/broken"); got.Body != "half" || !strings.Contains(got.Note, "stopped early") {
		t.Errorf("a body that ends early: %+v", got)
	}
	got := replayPost(t, SendReplayRequest, nil, map[string]any{
		"raw_request": "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n", "base_url": srv.URL, "follow_redirects": true})
	if note, _ := got["note"].(string); !strings.Contains(note, "longer than 2 MB") {
		t.Errorf("with redirects on: %v", got["note"])
	}

	deps := (&condRunner{}).deps()
	deps.send = func(raw, _ string, jar http.CookieJar, timeout time.Duration) (int, map[string][]string, string, string, float64, error) {
		return sendFlowStepRequest(raw, srv.URL, jar, timeout)
	}
	engagement := ResolveEngagementFrom(nil, EngagementGlobals{})
	run := runRequestFlowConditional(RequestFlow{ID: "f", ScopeTargetID: "t", BaseURL: "https://app.example.com"},
		[]RequestFlowStep{condStep("s1", "one", "/", 1, true)}, condRails(), engagement, condCaps(), nil, deps)
	if len(run.Trace) != 1 || !strings.Contains(strings.Join(run.Trace[0].Notes, " "), "longer than 2 MB") {
		t.Errorf("the flow run does not say its response was cut: %+v", run.Trace)
	}
}
