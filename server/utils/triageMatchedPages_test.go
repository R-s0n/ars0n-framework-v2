package utils

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"ars0n-framework-v2-server/utils/triage"
)

// queryValue is the value a qs style parser builds for one name: user=a, user[]=a, user[$ne]=a and
// user[$in][]=a.
func queryValue(q url.Values, name string) any {
	var out any
	if q.Has(name) {
		out = q.Get(name)
	}
	keys := make([]string, 0, len(q))
	for key := range q {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		rest, ok := strings.CutPrefix(key, name+"[")
		if !ok || !strings.HasSuffix(rest, "]") {
			continue
		}
		parts := strings.Split(strings.TrimSuffix(rest, "]"), "][")
		var v any = q.Get(key)
		if parts[len(parts)-1] == "" {
			list := []any{}
			for _, s := range q[key] {
				list = append(list, s)
			}
			v, parts = list, parts[:len(parts)-1]
		}
		if len(parts) == 0 {
			out = v
			continue
		}
		object, ok := out.(map[string]any)
		if !ok {
			object = map[string]any{}
		}
		object[parts[0]] = v
		out = object
	}
	return out
}

// mongoMatches is find({user: want}) for one stored name.
func mongoMatches(name string, want any) (bool, error) {
	operators, ok := want.(map[string]any)
	if !ok {
		return want == name, nil
	}
	all := true
	for op, v := range operators {
		s, _ := v.(string)
		list, _ := v.([]any)
		in := slices.Contains(list, any(name))
		switch op {
		case "$eq":
			all = all && v == name
		case "$ne":
			all = all && v != name
		case "$gt":
			all = all && name > s
		case "$gte":
			all = all && name >= s
		case "$lt":
			all = all && name < s
		case "$in":
			all = all && in
		case "$nin":
			all = all && !in
		case "$exists":
			all = all && v != "false" && v != false
		case "$regex":
			re, err := regexp.Compile(s)
			if err != nil {
				return false, errors.New("Regular expression is invalid")
			}
			all = all && re.MatchString(name)
		default:
			return false, errors.New("unknown operator: " + op)
		}
	}
	return all, nil
}

// matchedPages has each bug next to a page that looks the same and does not have it. The path of a
// sound page ends in -safe.
func matchedPages(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	safe := strings.HasSuffix(r.URL.Path, "-safe")
	page := func(body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	asJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	switch strings.TrimSuffix(r.URL.Path, "-safe") {
	case "/users", "/users/search":
		var want any
		if r.Method == http.MethodPost {
			var body map[string]any
			raw, _ := io.ReadAll(r.Body)
			if json.Unmarshal(raw, &body) != nil {
				asJSON(http.StatusBadRequest, map[string]string{"error": "send a JSON object"})
				return
			}
			want = body["user"]
		} else {
			want = queryValue(q, "user")
		}
		if _, isText := want.(string); safe && !isText {
			if r.Method == http.MethodPost {
				asJSON(http.StatusBadRequest, map[string]string{"error": "user must be a string"})
				return
			}
			want = q.Get("user")
		}
		found := []string{}
		for _, name := range []string{"alice", "bob", "carol"} {
			ok, err := mongoMatches(name, want)
			if err != nil {
				asJSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if ok {
				found = append(found, name)
			}
		}
		asJSON(http.StatusOK, map[string]any{"count": len(found), "users": found})
	case "/doc-pre", "/doc-json", "/doc-form", "/doc-help":
		// open("/srv/docs/" + file), or file itself when it is absolute
		name, text := q.Get("file"), "Read this first."
		full := path.Join("/srv/docs", name)
		if strings.HasPrefix(name, "/") {
			full = path.Clean(name)
		}
		switch {
		case full == "/srv/docs/readme.txt":
		case !safe && full == "/etc/passwd":
			text = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
		case r.URL.Path == "/doc-help-safe":
			// A help article that quotes one line of the file.
			page("<p>No such article. Did you mean: how to read /etc/passwd? A line such as root:x:0:0:root:/root:/bin/bash has seven fields.</p>")
			return
		default:
			w.WriteHeader(http.StatusNotFound)
			text = "No such document"
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/doc-json"):
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"content": text})
		case strings.HasPrefix(r.URL.Path, "/doc-form"):
			page("<form><textarea>\n    " + strings.ReplaceAll(html.EscapeString(text), "\n", "\n    ") + "</textarea></form>")
		default:
			page("<pre>" + html.EscapeString(text) + "</pre>")
		}
	case "/transfer":
		// The value goes on to a second service, with or without encoding it.
		to := q.Get("to")
		if safe {
			to = url.QueryEscape(to)
		}
		forwarded, _ := url.ParseQuery("currency=eur&to=" + to)
		page(fmt.Sprintf("<p>%d fields sent for %s</p>", len(forwarded), html.EscapeString(forwarded.Get("to"))))
	case "/account":
		if origin := r.Header.Get("Origin"); origin != "" && (!safe || origin == "https://app.example.test") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		asJSON(http.StatusOK, map[string]string{"name": "alice", "plan": "basic"})
	case "/link":
		host := "www.example.test"
		if forwarded := r.Header.Get("X-Forwarded-Host"); forwarded != "" && !safe {
			host = forwarded
		}
		page(`<p>Your link: <a href="https://` + html.EscapeString(host) + `/reset/1">reset</a></p>`)
	case "/jump":
		// The sound page passes the value on to the page after the sign-in.
		to := q.Get("to")
		if safe {
			to = "/welcome?next=" + url.QueryEscape(to)
		}
		w.Header()["Location"] = []string{to}
		w.WriteHeader(http.StatusFound)
	default:
		w.WriteHeader(http.StatusNotFound)
		page("<p>Not found</p>")
	}
}

// Every accuracy fix has a page with the bug and one without. A false alarm is worse than a miss, so
// nothing positive may stand on a sound page, whatever the class.
func TestInvestigateTellsMatchedPagesApart(t *testing.T) {
	input := func(target, param string) recordedInput {
		return recordedInput{method: "GET", target: target, point: "query", param: param}
	}
	body := `{"user":"alice"}`
	target := newInvestigateTarget(t, matchedPages,
		input("/users?user=alice", "user"), input("/users-safe?user=alice", "user"),
		recordedInput{method: "POST", target: "/users/search", point: "body", param: "user", body: body},
		recordedInput{method: "POST", target: "/users/search-safe", point: "body", param: "user", body: body},
		input("/doc-pre?file=readme.txt", "file"), input("/doc-pre-safe?file=readme.txt", "file"),
		input("/doc-json?file=readme.txt", "file"), input("/doc-json-safe?file=readme.txt", "file"),
		input("/doc-form?file=readme.txt", "file"), input("/doc-form-safe?file=readme.txt", "file"),
		input("/doc-help-safe?file=readme.txt", "file"),
		input("/transfer?to=alice", "to"), input("/transfer-safe?to=alice", "to"),
		input("/account?view=short", "view"), input("/account-safe?view=short", "view"),
		input("/link?step=1", "step"), input("/link-safe?step=1", "step"),
	)
	want := map[string][]triage.ClassID{
		"GET /users":         {triage.ClassNoSQL},
		"POST /users/search": {triage.ClassNoSQL},
		"GET /doc-pre":       {triage.ClassTraversal, triage.ClassLFI},
		"GET /doc-json":      {triage.ClassTraversal, triage.ClassLFI},
		"GET /doc-form":      {triage.ClassTraversal, triage.ClassLFI},
		"GET /transfer":      {triage.ClassHPP},
		"GET /account":       {triage.ClassCORS},
		"GET /link":          {triage.ClassHostHeader},
	}
	settings := quickSettings()
	settings.Pacing.PerRunProbes = 20000
	target.mustTellApart(settings, want)
}

// Full depth uses up the probes for one input, and what came back before that still counts.
func TestFullDepthFindsWhatTheDefaultDepthFinds(t *testing.T) {
	body := `{"user":"alice"}`
	target := newInvestigateTarget(t, matchedPages,
		recordedInput{method: "GET", target: "/users?user=alice", point: "query", param: "user"},
		recordedInput{method: "GET", target: "/users-safe?user=alice", point: "query", param: "user"},
		recordedInput{method: "POST", target: "/users/search", point: "body", param: "user", body: body},
		recordedInput{method: "POST", target: "/users/search-safe", point: "body", param: "user", body: body},
	)
	settings := quickSettings(triage.ClassNoSQL)
	nosql := settings.Classes[TriageClassKey(triage.ClassNoSQL)]
	nosql.Tier = string(triage.TierFull)
	settings.Classes[TriageClassKey(triage.ClassNoSQL)] = nosql
	target.mustTellApart(settings, map[string][]triage.ClassID{
		"GET /users": {triage.ClassNoSQL}, "POST /users/search": {triage.ClassNoSQL},
	})
}

// mustTellApart runs Investigate and fails for every bug it misses and every one it makes up.
func (r *investigateTarget) mustTellApart(settings TriageInvestigateSettings, want map[string][]triage.ClassID) {
	t, target := r.t, r
	t.Helper()
	run := target.start(settings)
	status, message, rows := target.finish(run)
	t.Logf("the run ended as %s: %s", status, message)

	found := map[string][]triage.ClassID{}
	for _, row := range rows {
		page, v := target.vectors[row.VectorID], row.Verdict
		if v.State.Kind() != triage.StateKindPositive {
			if slices.Contains(want[page], v.Class) {
				t.Logf("%s %s %s: %s %s", page, v.Class, v.SlotKey, v.State, v.Reason)
			}
			continue
		}
		if !slices.Contains(want[page], v.Class) {
			t.Errorf("false alarm on %s %s: %s %s: %s", page, v.SlotKey, v.Class, v.State, v.Reason)
			continue
		}
		found[page] = append(found[page], v.Class)
		// The evidence has to be a request that went out, or the pointer shows an empty one.
		var delivered bool
		err := dbPool.QueryRow(target.ctx, `
			SELECT f.delivered FROM triage_verdicts v
			JOIN triage_fidelity f ON f.run_id = v.run_id AND f.vector_id = v.vector_id AND f.slot_key = v.slot_key
			     AND f.class_id = v.class_id AND f.ordinal = v.evidence_ordinal
			WHERE v.run_id = $1 AND v.vector_id = $2 AND v.slot_key = $3 AND v.class_id = $4 AND v.arm = $5`,
			run, row.VectorID, string(v.SlotKey), int(v.Class), row.Arm).Scan(&delivered)
		if err != nil || !delivered {
			t.Errorf("%s %s %s: the evidence is not a request that was sent (%v): %s", page, v.Class, row.Arm, err, v.Reason)
		}
	}
	for page, classes := range want {
		for _, class := range classes {
			if !slices.Contains(found[page], class) {
				t.Errorf("missed: %s on %s", class, page)
			}
		}
	}
}

// A payload from the user goes out as typed when nothing is said about a marker.
func TestACustomPayloadIsSentExactlyAsTyped(t *testing.T) {
	const payload = "/./etc/passwd"
	target := newInvestigateTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/open" && r.URL.Query().Get("file") == payload {
			fmt.Fprint(w, "<pre>secret-line</pre>")
			return
		}
		fmt.Fprint(w, "<p>No such file</p>")
	},
		recordedInput{method: "GET", target: "/open?file=a", point: "query", param: "file"},
		recordedInput{method: "GET", target: "/open-safe?file=a", point: "query", param: "file"},
	)
	run := func(marker string) (states map[string]triage.TriageState, reasons string) {
		s := quickSettings(triage.ClassLFI)
		s.CustomPayloads = []TriageCustomPayload{{
			ID: "cp-1", Class: TriageClassKey(triage.ClassLFI), Label: "exact path", Payload: payload,
			Points: []string{"query"}, Tier: "reduced", Risk: "R0", MarkerPos: marker, Enabled: true,
			Detection: TriageDetection{Mode: TriageDetectBodyContains, Pattern: "secret-line"},
		}}
		states = map[string]triage.TriageState{}
		_, _, rows := target.finish(target.start(s))
		for _, row := range rows {
			if strings.Contains(row.Arm+row.Verdict.Reason, "cp-1") {
				states[target.vectors[row.VectorID]] = row.Verdict.State
				reasons += row.Verdict.Reason + "\n"
			}
		}
		return states, reasons
	}
	if states, reasons := run(""); states["GET /open"].Kind() != triage.StateKindPositive ||
		states["GET /open-safe"].Kind() == triage.StateKindPositive {
		t.Errorf("without a marker: %v\n%s", states, reasons)
	}
	if states, reasons := run("prefix"); states["GET /open"].Kind() == triage.StateKindPositive ||
		!strings.Contains(reasons, "Set the test text to none") {
		t.Errorf("with a marker the row has to say the payload was changed: %v\n%s", states, reasons)
	}
}

// A page that answered while crawling and now sends us to the sign-in page tells nothing about its
// inputs. A page that always redirected is tested as before.
func TestInvestigateDoesNotCallADeadSessionClean(t *testing.T) {
	target := newInvestigateTarget(t, func(w http.ResponseWriter, r *http.Request) {
		to := "/start"
		if r.URL.Path == "/profile" {
			to = "/login?next=%2Fprofile"
		}
		http.Redirect(w, r, to, http.StatusFound)
	},
		recordedInput{method: "GET", target: "/profile?tab=main", point: "query", param: "tab", header: "Cookie: sid=1"},
		recordedInput{method: "GET", target: "/go?tab=main", point: "query", param: "tab"},
	)
	for page, status := range map[string]string{"/profile": "[200]", "/go": "[302]"} {
		if _, err := dbPool.Exec(target.ctx, `
			INSERT INTO consolidated_url_endpoints (id, scope_target_id, url, normalized_url, domain, path, method, status_codes)
			VALUES ($1, $2, $3, $3, '127.0.0.1', $4, 'GET', $5::jsonb)`,
			uuid.New().String(), target.id, target.srv.URL+page, page, status); err != nil {
			t.Fatal(err)
		}
	}
	_, message, rows := target.finish(target.start(quickSettings(triage.ClassCRLF, triage.ClassRedirect, triage.ClassLFI)))
	clean := map[string]int{}
	for _, row := range rows {
		if row.Verdict.State == triage.StateClean {
			clean[target.vectors[row.VectorID]]++
		}
	}
	if clean["GET /profile"] != 0 {
		t.Errorf("%d checks are clean on a page that only answered with the sign-in page", clean["GET /profile"])
	}
	if clean["GET /go"] == 0 {
		t.Error("no check is clean on a page that always redirects")
	}
	if !strings.Contains(message, "sign") {
		t.Errorf("the run does not say the session ended: %s", message)
	}
}

// The browser sends a CSRF cookie with every request, so it must not stop the checks of a page.
func TestACSRFCookieDoesNotStopTheChecks(t *testing.T) {
	const cookie = "Cookie: sid=1; csrftoken=q8Zr2LkVw0xNf4Tb"
	target := newInvestigateTarget(t, plainBugServer(t).Config.Handler.ServeHTTP,
		recordedInput{method: "GET", target: "/quoted?q=hello", point: "query", param: "q", header: cookie},
		recordedInput{method: "GET", target: "/escaped?q=hello", point: "query", param: "q", header: cookie},
	)
	target.finish(target.start(quickSettings(triage.ClassSQL)))
	if got, _ := target.triagePointers(); !slices.Equal(got, []string{"GET /quoted SQL"}) {
		t.Errorf("the pointers are %q, want the SQL injection on /quoted", got)
	}
}

// The first look finds a redirect that the input decides, and leaves alone one that only passes the
// value on.
func TestTheReflectionProbeSeesTheRedirectAddress(t *testing.T) {
	target := newInvestigateTarget(t, matchedPages,
		recordedInput{method: "GET", target: "/jump?to=/home", point: "query", param: "to"},
		recordedInput{method: "GET", target: "/jump-safe?to=/home", point: "query", param: "to"},
	)
	run, err := StartReflectionProbe(target.ctx, target.id)
	if err != nil {
		t.Fatal(err)
	}
	if status, message := waitForReflectionRun(target.ctx, run); status != "completed" {
		t.Fatalf("the reflection probe ended as %q: %s", status, message)
	}
	var got []string
	for _, raw := range pointersGET(t, target.id)["pointers"].([]any) {
		p := raw.(map[string]any)
		got = append(got, fmt.Sprintf("%s %v %v", target.vectors[p["vector_id"].(string)], p["attack_class"], p["grade"]))
	}
	if !slices.Equal(got, []string{"GET /jump REDIRECT low"}) {
		t.Errorf("the pointers are %q, want one redirect worth a look on /jump", got)
	}
}
