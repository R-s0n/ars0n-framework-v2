package utils

import (
	"fmt"
	"strings"
	"testing"
)

// The degradation ladder decides whether a run continues. Getting it wrong in the permissive
// direction means hammering a target that is already struggling. Getting it wrong in the strict
// direction throws the whole run away and is silent about it, which is what happened in production.

func feed(b *HostBudget, host string, n int, ms int64) {
	for i := 0; i < n; i++ {
		b.Observe(host, 200, ms, false)
	}
}

// The exact production failure. mobile.prod-one.fabrikam.example is a CDN-fronted SPA: GET / is a static
// shell at 20ms, real endpoints do work and answer at ~145ms. The old ladder read that as a 7x
// collapse and aborted after 67 requests, leaving 2238 of 2282 endpoints unjudged.
func TestFastHomePageDoesNotAbortAHealthyTarget(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	b.SetBaseline("target.test", 20) // GET / off a CDN

	// Real endpoint traffic, well over the seven windows the old code needed to abort.
	for i := 0; i < 400; i++ {
		b.Observe("target.test", 200, 130+int64(i%40), false) // 130ms to 169ms
	}

	if reason := b.Aborted(); reason != "" {
		t.Fatalf("aborted a healthy target: %s", reason)
	}
	if got := b.WorkingBaseline("target.test"); got < 130 || got > 170 {
		t.Fatalf("working baseline %dms should reflect endpoint traffic, not the 20ms base URL", got)
	}
	for _, e := range b.Events() {
		if e.Action == "brake" {
			t.Fatalf("braked a healthy target: %s", e.Detail)
		}
	}
}

// The rule still has to fire when the target genuinely slows down under the load.
func TestRealDegradationStillBrakesThenAborts(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	b.SetBaseline("target.test", 300)

	feed(b, "target.test", pacingWindow, 400) // establishes the working baseline
	if b.WorkingBaseline("target.test") != 400 {
		t.Fatalf("working baseline should be 400ms, got %d", b.WorkingBaseline("target.test"))
	}

	// Now four times slower, and above the absolute floor.
	feed(b, "target.test", pacingWindow, 1600)
	if b.Aborted() != "" {
		t.Fatal("first degraded window should brake, not abort: a false abort costs the whole run")
	}
	braked := false
	for _, e := range b.Events() {
		if e.Rule == "latency_brake" {
			braked = true
		}
	}
	if !braked {
		t.Fatal("a sustained 4x slowdown above the floor must brake")
	}

	// Still degraded after backing off twice: stop.
	feed(b, "target.test", pacingWindow, 1600)
	feed(b, "target.test", pacingWindow, 1600)
	if b.Aborted() == "" {
		t.Fatal("a target that stays degraded through two rate reductions must end the run")
	}
	if !strings.Contains(b.Aborted(), "target_degraded") {
		t.Fatalf("wrong abort reason: %s", b.Aborted())
	}
}

// A target falling over should not get two polite rate reductions first.
func TestCollapseAbortsImmediately(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	feed(b, "target.test", pacingWindow, 200)
	feed(b, "target.test", pacingWindow, 4000) // 20x
	if b.Aborted() == "" {
		t.Fatal("a 20x collapse must abort without braking first")
	}
}

// The absolute floor. A target that goes from 30ms to 200ms is six times slower and still fast;
// stopping there discards the run over nothing.
func TestFloorSuppressesRatiosOnFastTargets(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	feed(b, "target.test", pacingWindow, 30)
	feed(b, "target.test", pacingWindow*4, 200)
	if b.Aborted() != "" {
		t.Fatalf("aborted below the latency floor: %s", b.Aborted())
	}
	for _, e := range b.Events() {
		if e.Action == "brake" {
			t.Fatalf("braked below the latency floor: %s", e.Detail)
		}
	}
}

// ...but the floor must not become a blanket exemption for fast targets. A 30ms target answering at
// 900ms is in real trouble and has crossed the floor.
func TestFloorDoesNotExemptARealCollapseOnAFastTarget(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	feed(b, "target.test", pacingWindow, 30)
	feed(b, "target.test", pacingWindow, 900) // 30x, over the floor
	if b.Aborted() == "" {
		t.Fatal("a fast target that slows to 900ms has collapsed and must abort")
	}
}

// One pathological outlier must not move the verdict. A mean would: a single 20s timeout in fifty
// requests adds 400ms, which is most of the way to the floor on its own.
func TestOneOutlierDoesNotTripTheLadder(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	feed(b, "target.test", pacingWindow, 100)

	for i := 0; i < pacingWindow-1; i++ {
		b.Observe("target.test", 200, 110, false)
	}
	b.Observe("target.test", 200, 20000, false) // one very slow response

	if b.Aborted() != "" {
		t.Fatalf("a single outlier aborted the run: %s", b.Aborted())
	}
}

// Transport failures are not latency measurements. Their elapsed time is a dial timeout, and
// letting them into the median makes a healthy target look collapsed. The error-streak rule owns
// this failure mode instead.
func TestFailedRequestsAreExcludedFromLatency(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	feed(b, "target.test", pacingWindow, 100)

	// Nine failures is under the streak limit, interleaved so the streak keeps resetting.
	for i := 0; i < pacingWindow; i++ {
		if i%6 == 0 {
			b.Observe("target.test", 0, 20000, true)
		} else {
			b.Observe("target.test", 200, 110, false)
		}
	}
	if b.Aborted() != "" {
		t.Fatalf("timeouts leaked into the latency median: %s", b.Aborted())
	}
}

// Nothing may fire before a full window of real traffic exists, because until then there is no
// honest reference to compare against.
func TestNoLatencyRuleBeforeAWorkingBaselineExists(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	b.SetBaseline("target.test", 10)

	feed(b, "target.test", pacingWindow-1, 5000)
	if b.Aborted() != "" {
		t.Fatalf("fired before a working baseline existed: %s", b.Aborted())
	}
	if b.WorkingBaseline("target.test") != 0 {
		t.Fatal("working baseline should not be set before a full window")
	}
}

// The rate-limit arm is a separate signal and must keep working: 429s are the target telling us
// directly, and they do not depend on any latency reference.
func TestRateLimitingStillBrakesAndAborts(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")

	for round := 0; round < 4; round++ {
		for i := 0; i < pacingWindow; i++ {
			status := 200
			if i%10 == 0 {
				status = 429 // 10%, over the 5% ratio
			}
			b.Observe("target.test", status, 100, false)
		}
	}
	if b.Aborted() == "" {
		t.Fatal("sustained 429s must still end the run")
	}
	if !strings.Contains(b.Aborted(), "rate_limited") {
		t.Fatalf("wrong abort reason: %s", b.Aborted())
	}
}

// The reason string an operator reads has to name the number the rule actually used. The old one
// named the base-URL probe, which is precisely the value that was not being compared against.
func TestAbortReasonNamesTheWorkingBaseline(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("target.test", 5, 4, "waf_probe")
	b.SetBaseline("target.test", 20)
	feed(b, "target.test", pacingWindow, 200)
	feed(b, "target.test", pacingWindow, 4000)

	// Aborted() carries the rule; the sentence the operator reads is the abort event's detail,
	// which is what gets stored in the scan record and rendered in the results modal.
	var detail string
	for _, e := range b.Events() {
		if e.Action == "abort" {
			detail = e.Detail
		}
	}
	if detail == "" {
		t.Fatal("no abort event was recorded")
	}
	if !strings.Contains(detail, "200ms") {
		t.Fatalf("abort detail should name the 200ms working baseline: %s", detail)
	}
	if strings.Contains(detail, "20ms") {
		t.Fatalf("abort detail still names the base-URL probe: %s", detail)
	}
	if !strings.Contains(detail, "this run measured") {
		t.Fatalf("abort detail should say the baseline came from this run's own traffic: %s", detail)
	}

	// And the working baseline is on the record too, so an operator can see both numbers.
	if got := b.WorkingBaseline("target.test"); got != 200 {
		t.Fatalf("working baseline should be reported as 200ms, got %d", got)
	}
	var sawBaselineEvent bool
	for _, e := range b.Events() {
		if e.Rule == "working_baseline" && strings.Contains(e.Detail, "200ms") {
			sawBaselineEvent = true
		}
	}
	if !sawBaselineEvent {
		t.Fatal("the working baseline should be logged when it is established, " +
			"otherwise the operator cannot tell what the ratio was measured against")
	}
	_ = fmt.Sprintf // keep fmt used if the assertions above change
}

// A sustained WAF/bot-manager wall on one host abandons THAT host without aborting the run or
// touching the hosts that answer. This is the gap that let a Cloudflare-fronted CDN take 1104
// signal-free 403s in one run instead of ~25.
func TestWAFBlockWallAbandonsOneHostWithoutAbortingTheRun(t *testing.T) {
	b := NewHostBudget()
	b.Acquire("static.example.com", 2, 2, "test")
	b.Acquire("app.example.com", 2, 2, "test")

	for i := 0; i < PacingBlockStreakAbandon; i++ {
		b.NoteBlock("static.example.com", true)
	}
	if !b.HostBlocked("static.example.com") {
		t.Fatalf("a host returning %d consecutive blocks should be abandoned", PacingBlockStreakAbandon)
	}
	if b.HostBlocked("app.example.com") {
		t.Fatal("abandoning one host must not abandon another")
	}
	if b.Aborted() != "" {
		t.Fatalf("a per-host WAF wall must not abort the whole run, got %q", b.Aborted())
	}
	if got := b.BlockedHosts(); len(got) != 1 || got[0] != "static.example.com" {
		t.Fatalf("BlockedHosts should name exactly the walled host, got %v", got)
	}
}

// A reached response between block runs resets the streak, so an application that merely auth-walls
// some paths (answering real content in between) is never mistaken for a WAF wall and abandoned.
func TestReachedResponseResetsTheBlockStreak(t *testing.T) {
	b := NewHostBudget() // NoteBlock lazily registers the host, so no Acquire is needed
	for i := 0; i < PacingBlockStreakAbandon-1; i++ {
		b.NoteBlock("h.example.com", true)
	}
	b.NoteBlock("h.example.com", false) // one reached response
	for i := 0; i < PacingBlockStreakAbandon-1; i++ {
		b.NoteBlock("h.example.com", true)
	}
	if b.HostBlocked("h.example.com") {
		t.Fatal("a reached response between block runs must reset the streak")
	}
}

// One page in trouble is set aside and the others go on. The same trouble on two pages ends the run.
func TestTroubleOnOnePageDoesNotEndTheRun(t *testing.T) {
	const host, slow, fast = "target.test", "GET target.test/report", "GET target.test/item"
	start := func() *HostBudget {
		b := NewHostBudget()
		b.Acquire(host, 5, 4, "triage")
		for i := 0; i < pacingWindow; i++ {
			b.ObservePage(host, fast, 5, 200, 5, false)
		}
		return b
	}

	b := start()
	for i := 0; i < 4*pacingWindow; i++ {
		b.ObservePage(host, slow, 3000, 200, 1000+int64(i%50)*100, false)
	}
	if b.Aborted() != "" || b.PageSetAside(host, slow) != "" || len(b.Events()) > 2 {
		t.Errorf("a page that always takes 3 seconds was treated as trouble: %+v", b.Events())
	}

	for rule, observe := range map[string]func(b *HostBudget, page string){
		"target_degraded":    func(b *HostBudget, page string) { b.ObservePage(host, page, 20, 200, 4000, false) },
		"rate_limited":       func(b *HostBudget, page string) { b.ObservePage(host, page, 20, 429, 5, false) },
		"transport_collapse": func(b *HostBudget, page string) { b.ObservePage(host, page, 20, 0, 5, true) },
	} {
		b := start()
		for i := 0; i < 4*pacingWindow && b.PageSetAside(host, slow) == ""; i++ {
			observe(b, slow)
		}
		if b.PageSetAside(host, slow) != rule || b.PageSetAside(host, fast) != "" || b.Aborted() != "" {
			t.Errorf("%s: set aside %q, aborted %q, want only the slow page set aside", rule, b.PageSetAside(host, slow), b.Aborted())
		}

		b = start()
		for i := 0; i < 4*pacingWindow && b.Aborted() == ""; i++ {
			observe(b, []string{slow, fast}[i%2])
		}
		if b.Aborted() != rule {
			t.Errorf("%s on every page: aborted %q, want %q", rule, b.Aborted(), rule)
		}
	}
}
