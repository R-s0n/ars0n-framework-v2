package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils/triage"
)

// scopeFromRules is a boundary made of authored rules only.
func scopeFromRules(t *testing.T, typed ...string) *ScanScope {
	t.Helper()
	s := &ScanScope{extra: map[string]bool{}, domains: map[string]bool{}, refused: map[string]int{}}
	for _, text := range typed {
		rule, err := ParseScopeRule(text)
		if err != nil {
			t.Fatalf("rule %q: %v", text, err)
		}
		s.rules = append(s.rules, rule)
	}
	return s
}

// A rule can allow one port of a host, or deny one. Everything that sends a request has to ask with
// the port, because the bare host matches no port rule: an allow then blocks the request it was
// written for, and a deny lets through the one it was written against.
func TestAPortInAScopeRuleReachesEverySender(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	authority := strings.TrimPrefix(srv.URL, "http://")

	cases := []struct {
		name  string
		rules []string
		sent  bool
	}{
		{"only this port is allowed", []string{"=" + authority}, true},
		{"only another port is allowed", []string{"=127.0.0.1:1"}, false},
		{"this port is denied", []string{"=127.0.0.1", "!=" + authority}, false},
	}
	for _, c := range cases {
		scope := scopeFromRules(t, c.rules...)
		target := srv.URL + "/item"
		raw := "GET /item HTTP/1.1\r\nHost: " + authority + "\r\n\r\n"

		hits.Store(0)
		resp := NewScanClient(nil, 5*time.Second, "", nil).WithScope(scope).
			Do(context.Background(), ScanRequest{URL: target})
		if sent := hits.Load() == 1; sent != c.sent {
			t.Errorf("%s: the scan client sent it: %v, want %v (%v)", c.name, sent, c.sent, resp.Err)
		}

		hits.Store(0)
		rr := triageUnitRunner(t, triage.ClassCRLF)
		rr.scope = scope
		rr.plan.Units = []triageUnitPlan{*triageCredentialVector(srv.URL, "Bearer x")}
		obs := rr.dispatch(context.Background(), &rr.plan.Units[0], rr.plan.Units[0].Template,
			triage.ObsBaseline, triage.ClassNone, "", 1)
		if sent := hits.Load() == 1; sent != c.sent {
			t.Errorf("%s: Investigate sent it: %v, want %v (%s)", c.name, sent, c.sent, obs.TransportMsg)
		}

		_, refusal := requestFlowScopeRefusal(raw, srv.URL, flowSendRails{Scope: scope})
		if (refusal == "") != c.sent {
			t.Errorf("%s: a built flow step got %q", c.name, refusal)
		}
		if refusal := flowRedirectRefusal(nil, nil, scope, target); (refusal == "") != c.sent {
			t.Errorf("%s: a redirect got %q", c.name, refusal)
		}
		stepURL, stepHost := detectedFlowStepTarget(raw, target)
		reason, _, _ := detectedFlowStepRefusal(detectedFlowNode{Significant: true, Method: "GET", URL: target},
			DetectedFlowRunStep{URL: stepURL, Host: stepHost, RawRequest: raw},
			detectedFlowPlanInput{Scope: scope}, false)
		if (reason == "") != c.sent {
			t.Errorf("%s: a detected flow step got %q", c.name, reason)
		}
		if got := bypassScopeJudgeFor(scope, nil).InScope(target); got != c.sent {
			t.Errorf("%s: the bypass target list says %v, want %v", c.name, got, c.sent)
		}
	}
}
