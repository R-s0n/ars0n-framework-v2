package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"ars0n-framework-v2-server/utils/triage"
)

// recordedInput is one attack vector as a crawl would leave it: a request line, a cookie or a body, and
// the input that is tested.
type recordedInput struct {
	method, target, point, param string
	header, body                 string // header is "Name: value"
}

// investigateTarget is a target in the database whose site is a test server, for tests of a whole run.
type investigateTarget struct {
	t       *testing.T
	ctx     context.Context
	id      string
	srv     *httptest.Server
	vectors map[string]string // vector id to "METHOD /path"
}

func newInvestigateTarget(t *testing.T, handler http.HandlerFunc, inputs ...recordedInput) *investigateTarget {
	t.Helper()
	r := &investigateTarget{t: t, ctx: triageTestDB(t), id: uuid.New().String(), vectors: map[string]string{}}
	r.srv = httptest.NewServer(handler)
	t.Cleanup(r.srv.Close)
	if _, err := dbPool.Exec(r.ctx,
		`INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1, 'URL', 'Passive', $2, FALSE)`,
		r.id, r.srv.URL); err != nil {
		t.Fatalf("create scope target: %v", err)
	}
	t.Cleanup(func() {
		if _, err := dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, r.id); err != nil {
			t.Errorf("could not clean up scope target %s: %v", r.id, err)
		}
	})
	host, port, scheme := triageSplitBase(t, r.srv.URL)
	for _, in := range inputs {
		u, err := url.Parse(r.srv.URL + in.target)
		if err != nil {
			t.Fatal(err)
		}
		headers := in.header
		if in.body != "" {
			ctype := "application/x-www-form-urlencoded"
			if strings.HasPrefix(in.body, "{") {
				ctype = "application/json"
			}
			headers = strings.TrimSpace(headers + "\r\nContent-Type: " + ctype)
		}
		raw := in.method + " " + in.target + " HTTP/1.1\r\nHost: " + u.Host + "\r\n"
		if headers != "" {
			raw += headers + "\r\n"
		}
		id := uuid.New().String()
		if _, err := dbPool.Exec(r.ctx, `
			INSERT INTO attack_vectors (id, scope_target_id, vector_key, method, scheme, domain, port,
			                            path, insertion_point, parameters, evidence_url, raw_request)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			id, r.id, in.method+in.target+in.point+in.param, in.method, scheme, host, port, u.Path, in.point,
			[]string{in.param}, u.String(), raw+"\r\n"+in.body); err != nil {
			t.Fatalf("insert vector %s: %v", in.target, err)
		}
		r.vectors[id] = in.method + " " + u.Path
	}
	return r
}

// quickSettings are the defaults with the waiting taken out and only the given classes switched on.
func quickSettings(classes ...triage.ClassID) TriageInvestigateSettings {
	s := TriageSettingsDefaults()
	s.Pacing.RequestsPerSecond, s.Pacing.RespectTargetBudget = 500, false
	for key, cs := range s.Classes {
		cs.Enabled = len(classes) == 0
		for _, c := range classes {
			cs.Enabled = cs.Enabled || TriageClassKey(c) == key
		}
		s.Classes[key] = cs
	}
	return s
}

func (r *investigateTarget) start(s TriageInvestigateSettings) string {
	r.t.Helper()
	triageSaveSettings(r.t, r.ctx, r.id, s)
	run, err := StartTriageRun(r.ctx, r.id)
	if err != nil {
		r.t.Fatalf("start the run: %v", err)
	}
	return run
}

// finish waits for a run and returns what the user sees of it.
func (r *investigateTarget) finish(run string) (status, message string, rows []TriageVerdictRow) {
	r.t.Helper()
	status = triageWaitForRun(r.t, r.ctx, run, 4*time.Minute)
	if err := dbPool.QueryRow(r.ctx, `SELECT COALESCE(error, '') FROM triage_runs WHERE id = $1`, run).Scan(&message); err != nil {
		r.t.Fatal(err)
	}
	rows, err := LoadTriageVerdicts(r.ctx, run, TriageVerdictFilter{})
	if err != nil {
		r.t.Fatal(err)
	}
	return status, message, rows
}

// Investigate must not change data on the target unless the user allowed it.
func TestInvestigateSendsNoWriteUnlessItIsSwitchedOn(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	target := newInvestigateTarget(t, func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		name := req.Method + " " + req.URL.Path
		if strings.Contains(string(body), "mutation") {
			name += " mutation"
		}
		mu.Lock()
		seen[name]++
		mu.Unlock()
		fmt.Fprint(w, "<html><body><p>1 item</p></body></html>")
	},
		recordedInput{method: "GET", target: "/items?q=chair", point: "query", param: "q"},
		recordedInput{method: "POST", target: "/orders", point: "body", param: "item", body: "item=chair"},
		recordedInput{method: "PUT", target: "/orders/7?note=x", point: "query", param: "note"},
		recordedInput{method: "PATCH", target: "/orders/7", point: "body", param: "note", body: `{"note":"x"}`},
		recordedInput{method: "DELETE", target: "/orders/7", point: "path", param: "id"},
		recordedInput{method: "GET", target: "/deleteUser?id=7", point: "query", param: "id"},
		recordedInput{method: "POST", target: "/items/search", point: "body", param: "q", body: "q=chair"},
		recordedInput{method: "POST", target: "/graphql", point: "body", param: "query",
			body: `{"query":"query { item(id: 1) { name } }"}`},
		recordedInput{method: "POST", target: "/graphql2", point: "body", param: "query",
			body: `{"query":"mutation { drop(id: 1) { name } }"}`},
	)
	reads := map[string]bool{"GET /items": true, "POST /items/search": true, "POST /graphql": true}

	_, message, rows := target.finish(target.start(quickSettings()))
	for name, n := range seen {
		if !reads[name] {
			t.Errorf("%d requests went to %s at default settings", n, name)
		}
	}
	for name := range reads {
		if seen[name] == 0 {
			t.Errorf("%s only reads and was not tested", name)
		}
	}
	listed := map[string]bool{}
	for _, row := range rows {
		name := target.vectors[row.VectorID]
		if reads[name] {
			continue
		}
		want := `"Also test POST, PUT and PATCH"`
		if strings.HasPrefix(name, "DELETE") {
			want = `"Also test DELETE"`
		}
		if row.Verdict.State == triage.StateNotProbed && strings.Contains(row.Verdict.Reason, want) {
			listed[name] = true
		} else if row.Verdict.State != triage.StateNotApplicable {
			t.Errorf("%s %s is %s: %s", name, row.Verdict.Class, row.Verdict.State, row.Verdict.Reason)
		}
	}
	if len(listed) != 6 {
		t.Errorf("the inputs left out are listed for %v, want all 6 requests that may change data", listed)
	}
	if !strings.Contains(message, "5 recorded requests may change data") ||
		!strings.Contains(message, "1 recorded request may delete data") {
		t.Errorf("the run does not say what was left out: %s", message)
	}
	target.mustNotReflect(seen, &mu, reads)
	if writes, deletes, err := triageWriteInputs(target.ctx, target.id); err != nil || writes != 5 || deletes != 1 {
		t.Errorf("the settings window counts %d writes and %d deletes (%v), want 5 and 1", writes, deletes, err)
	}

	// Each switch opens its own kind, and the start call can say it for one run.
	sent := func(choice string) (writes, deletes int) {
		seen = map[string]int{}
		triageSaveSettings(t, target.ctx, target.id, quickSettings(triage.ClassSQL))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/triage/x/run", strings.NewReader(choice))
		StartTriageRunHandler(rec, mux.SetURLVars(req, map[string]string{"scope_target_id": target.id}))
		var started struct {
			RunID string `json:"run_id"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &started); started.RunID == "" {
			t.Fatalf("the run did not start: %s", rec.Body)
		}
		target.finish(started.RunID)
		for name, n := range seen {
			switch {
			case strings.HasPrefix(name, "DELETE"):
				deletes += n
			case !reads[name]:
				writes += n
			}
		}
		return writes, deletes
	}
	if writes, deletes := sent(`{"allow_writes":true}`); writes == 0 || deletes != 0 {
		t.Errorf("with writes on, %d writes and %d deletes were sent", writes, deletes)
	}
	if writes, deletes := sent(`{"allow_deletes":true}`); writes != 0 || deletes == 0 {
		t.Errorf("with deletes on, %d writes and %d deletes were sent", writes, deletes)
	}
	if writes, deletes := sent(""); writes != 0 || deletes != 0 {
		t.Errorf("the choice for one run was kept: %d writes and %d deletes were sent", writes, deletes)
	}
}

// mustNotReflect runs the reflection probe, which is the first half of Investigate.
func (r *investigateTarget) mustNotReflect(seen map[string]int, mu *sync.Mutex, reads map[string]bool) {
	r.t.Helper()
	run, err := StartReflectionProbe(r.ctx, r.id)
	if err != nil {
		r.t.Fatalf("start the reflection probe: %v", err)
	}
	if status, message := waitForReflectionRun(r.ctx, run); status != "completed" {
		r.t.Fatalf("the reflection probe ended as %q: %s", status, message)
	}
	mu.Lock()
	defer mu.Unlock()
	for name, n := range seen {
		if !reads[name] && !strings.HasPrefix(name, "GET /orders") && !strings.HasPrefix(name, "GET /zqj") &&
			!strings.HasPrefix(name, "GET /rs0n") {
			r.t.Errorf("the reflection probe sent %d requests to %s", n, name)
		}
	}
}

// hangUp closes the connection without an answer, as a target that went offline does.
func hangUp(w http.ResponseWriter) {
	if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
		conn.Close()
	}
}

// echoUnsafe is a page that prints its input without escaping it.
func echoUnsafe(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, "<html><body><p>%s</p></body></html>", req.URL.Query().Get("q"))
}

func noneClean(t *testing.T, target *investigateTarget, rows []TriageVerdictRow, where string) {
	t.Helper()
	for _, row := range rows {
		if target.vectors[row.VectorID] == where && row.Verdict.State.Kind() == triage.StateKindNegative {
			t.Errorf("%s %s is %s: %s", where, row.Verdict.Class, row.Verdict.State, row.Verdict.Reason)
		}
	}
}

func hasPositive(target *investigateTarget, rows []TriageVerdictRow, where string) bool {
	for _, row := range rows {
		if target.vectors[row.VectorID] == where && row.Verdict.State.Kind() == triage.StateKindPositive {
			return true
		}
	}
	return false
}

// A target that stops answering ends the run, and the run says so first.
func TestInvestigateSaysThatTheTargetStoppedAnswering(t *testing.T) {
	var sent atomic.Int32
	target := newInvestigateTarget(t, func(w http.ResponseWriter, req *http.Request) {
		if sent.Add(1) > 40 {
			hangUp(w)
			return
		}
		fmt.Fprint(w, "<html><body><p>1 item</p></body></html>")
	},
		recordedInput{method: "GET", target: "/a?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/b?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/c?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/d?q=chair", point: "query", param: "q"},
	)
	status, message, rows := target.finish(target.start(quickSettings(triage.ClassSQL, triage.ClassXSSReflected,
		triage.ClassTraversal, triage.ClassCMDI)))
	if status != TriageRunIncomplete || !strings.HasPrefix(message, "The run stopped early because the target stopped answering.") {
		t.Errorf("the run is %s: %s", status, message)
	}
	unasked := 0
	for _, row := range rows {
		if row.Verdict.State == triage.StateNotRun && strings.Contains(row.Verdict.Reason, "the target stopped answering") {
			unasked++
		}
	}
	if unasked < 8 {
		t.Errorf("%d inputs say that the target stopped answering, want at least the 8 of the last two pages", unasked)
	}
	if n := sent.Load(); n > 90 {
		t.Errorf("%d requests were sent to a target that was gone after 40", n)
	}
}

// One page that stops answering must not end the run for the others.
func TestInvestigateLeavesOutOnePageInTrouble(t *testing.T) {
	var sent atomic.Int32
	target := newInvestigateTarget(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/a-report" && sent.Add(1) > 8 {
			hangUp(w)
			return
		}
		echoUnsafe(w, req)
	},
		recordedInput{method: "GET", target: "/z-home?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/a-report?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/b-search?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/c-search?q=chair", point: "query", param: "q"},
	)
	status, message, rows := target.finish(target.start(quickSettings(triage.ClassSQL, triage.ClassXSSReflected,
		triage.ClassTraversal, triage.ClassCMDI)))
	if status != TriageRunIncomplete || !strings.Contains(message, "/a-report stopped answering, so it was left out and the other pages were tested.") {
		t.Errorf("the run is %s: %s", status, message)
	}
	for _, page := range []string{"GET /z-home", "GET /b-search", "GET /c-search"} {
		if !hasPositive(target, rows, page) {
			t.Errorf("the page %s prints its input as it is, and the run found nothing", page)
		}
	}
	noneClean(t, target, rows, "GET /a-report")
}

// An answer of 429 is about the number of requests, never about the payload.
func TestInvestigateNeverCallsARefusedRequestClean(t *testing.T) {
	var sent atomic.Int32
	target := newInvestigateTarget(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/limited" && sent.Add(1) > 6 {
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, "slow down")
			return
		}
		fmt.Fprint(w, "<html><body><p>1 item</p></body></html>")
	},
		recordedInput{method: "GET", target: "/limited?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/free?q=chair", point: "query", param: "q"},
	)
	_, message, rows := target.finish(target.start(quickSettings()))
	if !strings.Contains(message, "The target answered 429 or 503 to ") {
		t.Errorf("the run does not say that the target refused requests: %s", message)
	}
	noneClean(t, target, rows, "GET /limited")
	if hasPositive(target, rows, "GET /limited") {
		t.Error("a 429 was used as evidence for a finding")
	}
	clean := 0
	for _, row := range rows {
		if target.vectors[row.VectorID] == "GET /free" && row.Verdict.State == triage.StateClean {
			clean++
		}
	}
	if clean == 0 {
		t.Error("the page without a limit has no clean answer")
	}
}

// Cancel ends Investigate in the reflection phase and in the attack phase, within one request.
func TestCancelStopsInvestigateInEveryPhase(t *testing.T) {
	var sent atomic.Int32
	target := newInvestigateTarget(t, func(w http.ResponseWriter, req *http.Request) {
		sent.Add(1)
		echoUnsafe(w, req)
	},
		recordedInput{method: "GET", target: "/a?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/b?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/c?q=chair", point: "query", param: "q"},
	)
	call := func(h http.HandlerFunc) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h(w, mux.SetURLVars(httptest.NewRequest("POST", "/", nil), map[string]string{"scope_target_id": target.id}))
		return w
	}
	waitUntil := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting until %s", what)
			}
		}
	}
	latest := func(columns string) (a, b string) {
		_ = dbPool.QueryRow(target.ctx, `SELECT `+columns+` FROM triage_runs WHERE scope_target_id = $1 ORDER BY created_at DESC LIMIT 1`,
			target.id).Scan(&a, &b)
		return a, b
	}

	triageSaveSettings(t, target.ctx, target.id, quickSettings())
	if w := call(StartInvestigateHandler); w.Code != http.StatusOK {
		t.Fatalf("Investigate did not start: %s", w.Body)
	}
	if w := call(CancelReflectionProbeHandler); w.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", w.Code, w.Body)
	}
	waitUntil("the attack phase is recorded", func() bool { phase, _ := latest("phase, status"); return phase != "" })
	phase, reason := latest("phase, COALESCE(error, '')")
	if phase != TriagePhaseNotStarted || !strings.Contains(reason, "cancelled by the user") {
		t.Errorf("after a cancel in the first phase the attack phase is %q: %s", phase, reason)
	}
	before := sent.Load()
	time.Sleep(time.Second)
	if n := sent.Load(); n != before {
		t.Errorf("%d requests were sent after the cancel", n-before)
	}

	// The baseline of the first page, and later the middle of the attack requests.
	for _, after := range []int32{1, 40} {
		s := quickSettings()
		s.Pacing.RequestsPerSecond = 50
		sent.Store(0)
		run := target.start(s)
		waitUntil("the run sends", func() bool { return sent.Load() >= after })
		if w := call(CancelTriageRunHandler); w.Code != http.StatusOK {
			t.Fatalf("cancel: %d %s", w.Code, w.Body)
		}
		before := sent.Load()
		status, message, rows := target.finish(run)
		if status != TriageRunCancelled || !strings.Contains(message, "Cancelled after") {
			t.Errorf("the run is %s: %s", status, message)
		}
		if n := sent.Load() - before; n > 2 {
			t.Errorf("%d requests were sent after the cancel at request %d", n, after)
		}
		if after == 1 {
			for _, row := range rows {
				if k := row.Verdict.State.Kind(); k == triage.StateKindNegative || strings.Contains(row.Verdict.Reason, "baseline_unstable") {
					t.Errorf("%s was not tested and is %s: %s", row.Verdict.Class, row.Verdict.State, row.Verdict.Reason)
				}
			}
		}
	}
}

// triagePointers lists the pointers a user sees from Investigate as "METHOD /path CLASS".
func (r *investigateTarget) triagePointers() (list []string, note string) {
	r.t.Helper()
	body := pointersGET(r.t, r.id)
	for _, raw := range body["pointers"].([]any) {
		if p := raw.(map[string]any); p["source"] == PointerSourceTriage {
			list = append(list, fmt.Sprintf("%s %v", r.vectors[p["vector_id"].(string)], p["attack_class"]))
		}
	}
	sort.Strings(list)
	note, _ = pointersTriageCoverage(r.t, body)["note"].(string)
	return list, note
}

// What a run found stays until its input was answered again, and one bug is listed once.
func TestAFindingStaysUntilItsInputIsAnsweredAgain(t *testing.T) {
	var fixed atomic.Bool
	pages := plainBugServer(t).Config.Handler
	target := newInvestigateTarget(t, func(w http.ResponseWriter, req *http.Request) {
		if fixed.Load() {
			req.URL.Path = map[string]string{"/ping-cookie": "/ping-cookie-safe", "/quoted": "/bound"}[req.URL.Path]
		}
		pages.ServeHTTP(w, req)
	},
		recordedInput{method: "GET", target: "/ping-cookie", point: "cookie", param: "host", header: "Cookie: host=192.0.2.1"},
		recordedInput{method: "GET", target: "/quoted?q=hello", point: "query", param: "q"},
	)
	expect := func(when string, want ...string) string {
		t.Helper()
		got, note := target.triagePointers()
		if !slices.Equal(got, want) {
			t.Errorf("%s: the pointers are %q, want %q", when, got, want)
		}
		return note
	}
	settings := quickSettings(triage.ClassSQL, triage.ClassCMDI)
	both := []string{"GET /ping-cookie CMDI", "GET /quoted SQL"}

	target.finish(target.start(settings))
	expect("after the first run", both...)

	run := target.start(settings)
	if _, err := dbPool.Exec(target.ctx, `UPDATE triage_runs SET cancel_requested = TRUE WHERE id = $1`, run); err != nil {
		t.Fatal(err)
	}
	target.finish(run)
	if note := expect("after a cancelled run", both...); !strings.Contains(note, "2 of the pointers here come from earlier runs") {
		t.Errorf("the note does not say where the pointers come from: %s", note)
	}

	target.finish(target.start(quickSettings(triage.ClassTraversal)))
	expect("after a run with another class", both...)

	fixed.Store(true)
	target.finish(target.start(settings))
	expect("after the bugs were fixed")
}

// The header, User-Agent, rate and number of requests that were set for the target hold for every
// request of Investigate, controls and the search for reflected input included.
func TestInvestigateKeepsTheRulesOfTheTarget(t *testing.T) {
	var sent, unlabelled atomic.Int32
	target := newInvestigateTarget(t, func(w http.ResponseWriter, req *http.Request) {
		sent.Add(1)
		if req.Header.Get("X-Research") != "tester" || !strings.Contains(req.UserAgent(), "tester-agent") {
			unlabelled.Add(1)
		}
		fmt.Fprint(w, "<html><body><p>hello</p></body></html>")
	},
		recordedInput{method: "GET", target: "/a?q=1", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/b?q=1", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/c?q=1", point: "query", param: "q"},
	)
	if _, err := dbPool.Exec(target.ctx, `INSERT INTO scope_target_engagement_config
			(scope_target_id, custom_header_name, custom_header_value, custom_user_agent, user_agent_mode, max_rps, max_requests_per_run)
		VALUES ($1, 'X-Research', 'tester', 'tester-agent', 'append', 40, 2)`, target.id); err != nil {
		t.Fatal(err)
	}
	reflection, err := StartReflectionProbe(target.ctx, target.id)
	if err != nil {
		t.Fatal(err)
	}
	if status, message := waitForReflectionRun(target.ctx, reflection); status != "completed" ||
		!strings.HasPrefix(message, "Stopped after 1 of 3 inputs") || sent.Load() != 2 {
		t.Fatalf("the reflection probe sent %d requests and ended as %q: %s", sent.Load(), status, message)
	}
	before := sent.Load()
	if _, err := dbPool.Exec(target.ctx,
		`UPDATE scope_target_engagement_config SET max_requests_per_run = 30 WHERE scope_target_id = $1`, target.id); err != nil {
		t.Fatal(err)
	}

	status, message, _ := target.finish(target.start(quickSettings()))
	if n := sent.Load() - before; n != 30 {
		t.Errorf("Investigate sent %d requests, and the target allows 30", n)
	}
	if status != TriageRunIncomplete || !strings.HasPrefix(message, "The run stopped early: this target allows 30 requests") {
		t.Errorf("the run ended as %s: %s", status, message)
	}
	if n := unlabelled.Load(); n != 0 {
		t.Errorf("%d of %d requests went out without the header or User-Agent of the target", n, sent.Load())
	}
	router := mux.NewRouter()
	router.HandleFunc("/triage/{scope_target_id}/run/status", GetTriageRunStatus)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("GET", "/triage/"+target.id+"/run/status", nil))
	var body struct {
		Rate struct {
			PerSecond float64 `json:"requests_per_second"`
			From      string  `json:"from"`
		} `json:"rate"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Rate.PerSecond != 40 || body.Rate.From != "the rate set for this target" {
		t.Errorf("the run status names the rate %+v, want the 40 set for the target", body.Rate)
	}
}

// Only a rate that the WAF probe measured lowers the rate in the settings, and the switch for it is on
// until a person turns it off.
func TestTheRateOfARunIsTheLowestThatSomebodySetOrMeasured(t *testing.T) {
	target := newInvestigateTarget(t, func(http.ResponseWriter, *http.Request) {})
	rate := func(stored string) (float64, string) {
		t.Helper()
		var s TriageInvestigateSettings
		if err := json.Unmarshal([]byte(stored), &s); err != nil {
			t.Fatal(err)
		}
		s, _ = NormaliseTriageSettings(s)
		rps, _, from := (&triageRunner{scopeTargetID: target.id, settings: s}).effectiveRate()
		return rps, from
	}
	expect := func(stored string, want float64, wantFrom string) {
		t.Helper()
		if rps, from := rate(stored); rps != want || from != wantFrom {
			t.Errorf("settings %s: %v from %s, want %v from %s", stored, rps, from, want, wantFrom)
		}
	}
	expect(`{}`, 3.33, "the Investigate settings")
	expect(`{"pacing":{"requests_per_second":9}}`, 9, "the Investigate settings")

	if _, err := dbPool.Exec(target.ctx, `
		INSERT INTO waf_probe_scans (scan_id, url, status, scope_target_id, result)
		VALUES ($1, $2, 'success', $3, '{"results":{},"verdict":{"safe_rps":1,"safe_rps_confidence":"measured"}}')`,
		uuid.New().String(), target.srv.URL, target.id); err != nil {
		t.Fatal(err)
	}
	measured := EffectiveRPS(1, "measured")
	expect(`{}`, measured, "the WAF probe")
	expect(`{"pacing":{"requests_per_second":9}}`, measured, "the WAF probe")
	expect(`{"pacing":{"requests_per_second":0.2}}`, 0.2, "the Investigate settings")
	expect(`{"pacing":{"requests_per_second":9,"respect_target_budget":false}}`, 9, "the Investigate settings")
}
