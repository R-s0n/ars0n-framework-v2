package utils

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strconv"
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

	sum := func(re *regexp.Regexp, s string) string {
		return re.ReplaceAllStringFunc(s, func(m string) string {
			p := re.FindStringSubmatch(m)
			a, _ := strconv.Atoi(p[1])
			b, _ := strconv.Atoi(p[3])
			return strconv.Itoa(map[string]int{"+": a + b, "-": a - b, "*": a * b}[p[2]])
		})
	}
	braces := regexp.MustCompile(`\{\{(\d+)([*-])(\d+)\}\}`)
	evaluate := func(s string) string { return sum(braces, s) }
	overflow := regexp.MustCompile(`\$\{1\*\(\(1\)\.valueOf\('(\d+)'\)\+(\d+)\)\}`)
	arithmetic := regexp.MustCompile(`\$\(\((\d+)(\+)(\d+)\)\)`)
	substitution := regexp.MustCompile(`\$\(echo (\w+)\)`)
	echoed := func(s string) string { return substitution.ReplaceAllString(sum(arithmetic, s), "$1") }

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
		case "/theme", "/theme-bound":
			// The same query on a cookie, behind a server that drops a cookie with a space in it.
			theme := ""
			for _, part := range strings.Split(r.Header.Get("Cookie"), "; ") {
				if v, ok := strings.CutPrefix(part, "theme="); ok && !strings.Contains(v, " ") {
					theme = strings.ReplaceAll(v, "/**/", " ")
				}
			}
			if theme == "hello" || r.URL.Path == "/theme" && quoted.MatchString(theme) {
				page = row
			}
		case "/template":
			page = "<p>Hello " + evaluate(q) + "</p>"
		case "/expression":
			page = "<p>Hello " + overflow.ReplaceAllStringFunc(q, func(m string) string {
				p := overflow.FindStringSubmatch(m)
				a, _ := strconv.Atoi(p[1])
				b, _ := strconv.Atoi(p[2])
				return strconv.Itoa(int(int32(a + b)))
			}) + "</p>"
		case "/ping":
			// ping -c1 <q>
			first, rest, _ := strings.Cut(q, ";echo ")
			page = "<pre>ping: bad address '" + first + "'\n" + echoed(strings.TrimSuffix(rest, ";")) + "</pre>"
		case "/ping-cookie", "/ping-cookie-safe":
			// The same command with a cookie, which ends at the first semicolon.
			host, _, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Cookie"), "host="), ";")
			if r.URL.Path == "/ping-cookie" {
				host = echoed(host)
			}
			page = "<pre>ping: bad address '" + host + "'</pre>"
		case "/find":
			// find({name: q}), where q[$ne]=x has already become an object
			for key := range r.URL.Query() {
				if operator, ok := strings.CutPrefix(key, "q["); ok && operator != "$eq]" {
					fail("MongoServerError: unknown operator: " + strings.TrimSuffix(operator, "]"))
					return
				}
			}
			if q == "hello" || r.URL.Query().Get("q[$eq]") == "hello" {
				page = row
			}
		case "/file":
			// open("/var/www/docs/" + q), or q itself when it is absolute
			switch name := path.Join("/var/www/docs", q); {
			case name == "/var/www/docs/hello":
				page = "<pre>the document</pre>"
			case name == "/etc/passwd" || q == "/etc/passwd":
				page = "<pre>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n</pre>"
			default:
				w.WriteHeader(http.StatusNotFound)
				page = "<p>No such document</p>"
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

// Every class either concludes at the default depth or names the depth that would.
func TestEveryClassConcludesAtTheDefaultDepthOrNamesTheOneItNeeds(t *testing.T) {
	ctx := triageTestDB(t)
	srv := plainBugServer(t)
	const needsFull = "Set the depth of this attack class to Full to send them"
	for _, tc := range []struct {
		class triage.ClassID
		path  string
		tier  triage.ProbeTier // empty: the default
		state triage.TriageState
		says  string
	}{
		{triage.ClassSSTI, "/template", "", triage.StateFinding, ""},
		{triage.ClassSSTI, "/template", triage.TierFull, triage.StateFinding, ""},
		{triage.ClassSSTI, "/escaped", "", triage.StateCannotDetermine, needsFull},
		{triage.ClassSSTI, "/escaped", triage.TierFull, triage.StateCannotDetermine, `Raise "Requests per input"`},
		{triage.ClassELI, "/expression", "", triage.StateFinding, ""},
		{triage.ClassELI, "/escaped", "", triage.StateClean, "Not tried at this depth: #{...}"},
		{triage.ClassCMDI, "/ping", "", triage.StateFinding, "CMDI-CF1 reproduced it"},
		{triage.ClassCMDI, "/escaped", "", triage.StateCannotDetermine, needsFull},
		{triage.ClassNoSQL, "/find", "", triage.StateFinding, ""},
		{triage.ClassNoSQL, "/escaped", "", triage.StateCannotDetermine, "set the depth of this attack class to Full to send it"},
		{triage.ClassTraversal, "/file", "", triage.StateFinding, ""},
		{triage.ClassTraversal, "/escaped", "", triage.StateClean, ""},
		{triage.ClassLFI, "/file", "", triage.StateFinding, ""},
		{triage.ClassLFI, "/escaped", "", triage.StateClean, ""},
		{triage.ClassDeser, "/escaped", "", triage.StateCannotDetermine, needsFull},
		{triage.ClassSQL, "/theme", "", triage.StateFinding, "SQL-A1w"},
		// No depth settles these three, so none of them may send the user to one.
		{triage.ClassSQL, "/theme-bound", "", triage.StateCannotDetermine, "needs a differential tool"},
		{triage.ClassSQL, "/bound", "", triage.StateCannotDetermine, "needs a differential tool"},
		{triage.ClassSSTI, "/file", "", triage.StateCannotDetermine, "blocked: "},
	} {
		rr := triageUnitRunner(t, tc.class)
		rr.budget.RemainingPerRun = rr.budget.PerRun
		most := 14
		if tc.tier != "" {
			cs := rr.settings.Classes[TriageClassKey(tc.class)]
			cs.Tier, most = string(tc.tier), 40
			rr.settings.Classes[TriageClassKey(tc.class)] = cs
		}
		u, slot := triageQueryUnit(srv.URL, "q")
		u.Template.URL = srv.URL + tc.path + "?q=hello"
		if strings.HasPrefix(tc.path, "/theme") {
			u.Template.URL = srv.URL + tc.path
			u.Template.SetHeader("Cookie", "theme=hello")
			slot.Kind, slot.Key, slot.Name = triage.KindCookie, "cookie:theme", "theme"
			u.Slots = []triage.Slot{slot}
		}
		rr.plan.Pairs = []triagePair{{Slot: slot, Class: tc.class, Eligible: true}}
		uc := rr.unitContext(ctx, u)
		if uc == nil || !uc.judgeable {
			t.Fatalf("%s: the baseline was not usable", tc.path)
		}
		rr.runSlot(ctx, u, slot, uc.baseline, uc.samples, uc.prelude, 0)

		name := fmt.Sprintf("%s on %s at depth %q", tc.class, tc.path, tc.tier)
		reached, said := false, ""
		for _, v := range rr.verdicts {
			said += fmt.Sprintf("\n  %s %s", v.Verdict.State, v.Verdict.Reason)
			reached = reached || v.Verdict.State == tc.state && strings.Contains(v.Verdict.Reason, tc.says)
			if (tc.path == "/file" || strings.HasSuffix(tc.path, "bound")) && strings.Contains(v.Verdict.Reason, needsFull) {
				t.Errorf("%s: names a depth that does not help: %s", name, v.Verdict.Reason)
			}
			if v.Verdict.State == triage.StateFinding && tc.state != triage.StateFinding {
				t.Errorf("%s: a finding on a safe page", name)
			}
		}
		if !reached && tc.state != "" {
			t.Errorf("%s: want %s with %q, got%s", name, tc.state, tc.says, said)
		}
		if rr.sent > most {
			t.Errorf("%s: %d requests", name, rr.sent)
		}
		t.Logf("%s: %d requests", name, rr.sent)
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
			!strings.Contains(skip.Reason, "not sent at depth Quick; set the depth of this attack class to Full") {
			t.Errorf("%s: %q", skip.ProbeID, skip.Reason)
		}
	}
	if len(seen) == 0 {
		t.Error("the default depth skipped nothing, so this test measured nothing")
	}
}
