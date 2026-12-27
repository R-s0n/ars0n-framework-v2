package utils

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils/triage"
)

// plainBugServer has the bugs a first look has to find, and one page of each kind that is sound.
func plainBugServer(t *testing.T) *httptest.Server {
	t.Helper()
	number := regexp.MustCompile(`^1(\+4093-4093)?$`)
	numeric := regexp.MustCompile(`^\d+([+-]\d+)*$`)
	quoted := regexp.MustCompile(`^hello(' AND \(4093\*7\)=28651 AND 'a'='a)?$`)
	quotedFalse := regexp.MustCompile(`^hello' AND \(4093\*7\)=\d+ AND 'a'='a$`)
	const row, none = "<p>1 item: chair, 40 euro, in stock</p>", "<p>0 items matched</p>"

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;").Replace(q)
		fail := func(message string) {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, message)
		}
		page := none
		switch r.URL.Path {
		case "/text":
			page = "<p>You searched for " + q + "</p>"
		case "/attr":
			page = `<input name="q" value="` + q + `">`
		case "/escaped":
			page = "<p>You searched for " + escaped + "</p>"
		case "/bound":
			if q == "hello" {
				page = row
			}
		case "/number":
			// select name from item where id = <q>
			switch {
			case number.MatchString(q):
				page = row
			case !numeric.MatchString(q):
				fail(`ERROR: syntax error at or near "` + strings.TrimLeft(q, "0123456789 +'") + `"`)
				return
			}
		case "/quoted", "/quoted-quiet":
			// select name from item where name = '<q>'
			switch {
			case quoted.MatchString(q):
				page = row
			case strings.Contains(q, "'") && !quotedFalse.MatchString(q) && !strings.Contains(q, "''"):
				if r.URL.Path == "/quoted-quiet" {
					fail("Something went wrong")
					return
				}
				fail(`ERROR: syntax error at or near "` + strings.TrimLeft(strings.TrimPrefix(q, "hello"), "'") + `"`)
				return
			}
		}
		fmt.Fprint(w, "<html><body>"+page+"</body></html>")
	}))
	t.Cleanup(s.Close)
	return s
}

// A first Investigate, with no setting touched, has to find the two commonest web bugs on a page that
// shows them openly. The default depth used to send the census and nothing that could confirm either.
func TestTheDefaultDepthConfirmsPlainXSSAndSQLInjection(t *testing.T) {
	ctx := triageTestDB(t)
	srv := plainBugServer(t)
	for _, tc := range []struct {
		path, value string
		class       triage.ClassID
		oracle      string // empty: no finding
	}{
		{"/text", "hello", triage.ClassXSSReflected, "element_created"},
		{"/attr", "hello", triage.ClassXSSReflected, "attribute_created"},
		{"/escaped", "hello", triage.ClassXSSReflected, ""},
		{"/number", "1", triage.ClassSQL, "boolean_differential"},
		{"/quoted", "hello", triage.ClassSQL, "parser_error"},
		{"/quoted-quiet", "hello", triage.ClassSQL, "boolean_differential"},
		{"/bound", "hello", triage.ClassSQL, ""},
	} {
		rr := triageUnitRunner(t, tc.class)
		rr.budget.RemainingPerRun = rr.budget.PerRun
		u, slot := triageQueryUnit(srv.URL, "q")
		u.Template.URL = srv.URL + tc.path + "?q=" + tc.value
		slot.Value = tc.value
		u.Slots = []triage.Slot{slot}
		rr.plan.Pairs = []triagePair{{Slot: slot, Class: tc.class, Eligible: true}}
		uc := rr.unitContext(ctx, u)
		if uc == nil || !uc.judgeable {
			t.Fatalf("%s: the baseline was not usable", tc.path)
		}
		rr.runSlot(ctx, u, slot, uc.baseline, uc.samples, uc.prelude, 0)

		found := ""
		var said []string
		for _, v := range rr.verdicts {
			said = append(said, fmt.Sprintf("%s %s %s", v.Verdict.State, v.Verdict.Oracle, v.Verdict.Reason))
			if v.Verdict.State == triage.StateFinding {
				found = v.Verdict.Oracle
			}
		}
		if found != tc.oracle {
			t.Errorf("%s: want %q, got %q\n  %s", tc.path, tc.oracle, found, strings.Join(said, "\n  "))
		}
		if rr.sent > 10 {
			t.Errorf("%s: %d requests for one input is not a first look", tc.path, rr.sent)
		}
		t.Logf("%s: %d requests", tc.path, rr.sent)
	}
}

func TestAProbeAboveTheDepthSaysHowToSendIt(t *testing.T) {
	ctx := triageTestDB(t)
	srv := plainBugServer(t)
	rr := triageUnitRunner(t, triage.ClassSQL)
	rr.budget.RemainingPerRun = rr.budget.PerRun
	u, slot := triageQueryUnit(srv.URL, "q")
	u.Template.URL = srv.URL + "/bound?q=hello"
	rr.plan.Pairs = []triagePair{{Slot: slot, Class: triage.ClassSQL, Eligible: true}}
	uc := rr.unitContext(ctx, u)
	rr.runSlot(ctx, u, slot, uc.baseline, uc.samples, uc.prelude, 0)

	seen := map[triage.ProbeID]int{}
	for _, skip := range rr.cov(u.VectorID, slot.Key, triage.ClassSQL).Skipped {
		if seen[skip.ProbeID]++; seen[skip.ProbeID] > 1 {
			t.Errorf("%s is reported as skipped more than once", skip.ProbeID)
		}
		if strings.HasPrefix(string(skip.ProbeID), "SQL-D") &&
			!strings.Contains(skip.Reason, "not sent at depth reduced; set the depth of this class to full") {
			t.Errorf("%s: %q", skip.ProbeID, skip.Reason)
		}
	}
	if len(seen) == 0 {
		t.Error("the default depth skipped nothing, so this test measured nothing")
	}
}
