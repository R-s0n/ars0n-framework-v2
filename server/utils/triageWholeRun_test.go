package utils

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"ars0n-framework-v2-server/utils/triage"
)

// recordedInput is one attack vector as a crawl would leave it: a request line, a cookie or a body, and
// the input that is tested.
type recordedInput struct {
	method, target, point, param string
	header, body                 string // header is "Name: value"
}

// runTarget is a target in the database whose site is a test server, for tests of a whole run.
type runTarget struct {
	t       *testing.T
	ctx     context.Context
	id      string
	srv     *httptest.Server
	vectors map[string]string // vector id to "METHOD /path"
}

func newRunTarget(t *testing.T, handler http.HandlerFunc, inputs ...recordedInput) *runTarget {
	t.Helper()
	r := &runTarget{t: t, ctx: triageTestDB(t), id: uuid.New().String(), vectors: map[string]string{}}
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

func (r *runTarget) start(s TriageInvestigateSettings) string {
	r.t.Helper()
	triageSaveSettings(r.t, r.ctx, r.id, s)
	run, err := StartTriageRun(r.ctx, r.id)
	if err != nil {
		r.t.Fatalf("start the run: %v", err)
	}
	return run
}

// finish waits for a run and returns what the user sees of it.
func (r *runTarget) finish(run string) (status, message string, rows []TriageVerdictRow) {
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
func TestInvestigateSendsNoWriteWithoutTheAllowance(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	target := newRunTarget(t, func(w http.ResponseWriter, req *http.Request) {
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
			t.Errorf("%d requests went to %s with a mutating allowance of 0", n, name)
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
		if row.Verdict.State == triage.StateNotProbed && strings.Contains(row.Verdict.Reason, `"Mutating allowance"`) {
			listed[name] = true
		} else if row.Verdict.State != triage.StateNotApplicable {
			t.Errorf("%s %s is %s: %s", name, row.Verdict.Class, row.Verdict.State, row.Verdict.Reason)
		}
	}
	if len(listed) != 6 {
		t.Errorf("the inputs left out are listed for %v, want all 6 requests that may change data", listed)
	}
	if !strings.Contains(message, "6 recorded requests may change data") {
		t.Errorf("the run does not say what was left out: %s", message)
	}
	target.mustNotReflect(seen, &mu, reads)

	// The allowance is a number of requests, and the run keeps to it.
	seen = map[string]int{}
	s := quickSettings(triage.ClassSQL, triage.ClassXSSReflected)
	s.Pacing.MutatingAllowance = 20
	_, message, _ = target.finish(target.start(s))
	writes := 0
	for name, n := range seen {
		if !reads[name] {
			writes += n
		}
	}
	if writes == 0 || writes > 20 {
		t.Errorf("%d writes were sent with an allowance of 20", writes)
	}
	if !strings.Contains(message, "allowance of 20 is used up") {
		t.Errorf("the run does not say the allowance ran out: %s", message)
	}
}

// mustNotReflect runs the reflection probe, which is the first half of Investigate.
func (r *runTarget) mustNotReflect(seen map[string]int, mu *sync.Mutex, reads map[string]bool) {
	r.t.Helper()
	run, err := StartReflectionProbe(r.ctx, r.id)
	if err != nil {
		r.t.Fatalf("start the reflection probe: %v", err)
	}
	if !waitForReflectionRun(r.ctx, run) {
		r.t.Fatal("the reflection probe did not finish")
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
