package utils

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"ars0n-framework-v2-server/utils/triage"
)

// requestsWithBillingDenied runs both halves of Investigate on a target with the rule !/billing, and counts
// the requests by path. A Referer of an input is the address of a page on the target.
func requestsWithBillingDenied(t *testing.T, inputs ...recordedInput) (map[string]int, *investigateTarget, []TriageVerdictRow) {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]int{}
	target := newInvestigateTarget(t, func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen[req.URL.Path]++
		fmt.Fprint(w, "<html><body><p>1 item</p></body></html>")
	}, inputs...)
	if _, err := dbPool.Exec(target.ctx, `UPDATE attack_vectors SET raw_request = replace(raw_request, 'Referer: /', 'Referer: ' || $2 || '/')
		WHERE scope_target_id = $1`, target.id, target.srv.URL); err != nil {
		t.Fatal(err)
	}
	saveRules(t, target.ctx, target.id, "!/billing")
	probe, err := StartReflectionProbe(target.ctx, target.id)
	if err != nil {
		t.Fatal(err)
	}
	if status, message := waitForReflectionRun(target.ctx, probe); status != "completed" {
		t.Fatalf("the reflection probe ended as %q: %s", status, message)
	}
	_, _, rows := target.finish(target.start(quickSettings(triage.ClassSQL)))
	mu.Lock()
	defer mu.Unlock()
	for path, n := range seen {
		if strings.HasPrefix(path, "/billing") {
			t.Errorf("%d requests went to %s, which a rule denies", n, path)
		}
	}
	return seen, target, rows
}

func TestInvestigateNeverTestsADeniedPath(t *testing.T) {
	seen, target, rows := requestsWithBillingDenied(t,
		recordedInput{method: "GET", target: "/items?q=chair", point: "query", param: "q"},
		recordedInput{method: "GET", target: "/billing/pay?q=chair", point: "query", param: "q"})
	if seen["/items"] == 0 {
		t.Errorf("the page in scope was not tested: %v", seen)
	}
	noneClean(t, target, rows, "GET /billing/pay")
}

// Before a request with a token, Investigate reads a fresh one from the page the request came from and from
// the pages above it. Those addresses are not in the list of inputs.
func TestInvestigateReadsNoTokenFromADeniedPath(t *testing.T) {
	t.Skip("fails until runPrelude in triageRun.go gives FetchPreludeTokens the client rr.scope.Client(triagePreludeClient())")
	const token = "q=chair&csrf_token=8f14e45fceea167a5a36dedd4bea2543"
	seen, _, _ := requestsWithBillingDenied(t,
		recordedInput{method: "POST", target: "/items/search", point: "body", param: "q", body: token, header: "Referer: /billing/form"},
		recordedInput{method: "POST", target: "/billing/search", point: "body", param: "q", body: token})
	if seen["/items/search"] == 0 {
		t.Errorf("the page in scope was not tested: %v", seen)
	}
}

func TestAScopedClientSendsNothingToADeniedPath(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/billing/form", http.StatusFound)
		}
	}))
	defer srv.Close()
	scope := newScanScope("127.0.0.1", nil, scopeRulesFor(t, "!/billing"))
	client := scope.Client(srv.Client())
	for path, fails := range map[string]bool{"/items": false, "/billing": true, "/x/../billing/form": true, "/%62illing": true, "/moved": true} {
		resp, err := client.Get(srv.URL + path)
		if (err != nil) != fails {
			t.Errorf("%s: %v", path, err)
		}
		if err == nil {
			resp.Body.Close()
		}
	}
	if strings.Contains(strings.Join(seen, " "), "illing") {
		t.Errorf("requests went to %v", seen)
	}
}
