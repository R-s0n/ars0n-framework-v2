package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The test binary doubles as the docker command: useFakeDocker puts a copy of it first on PATH and says
// through the environment what the "tool" prints and how long it runs.
func init() {
	if os.Getenv("URLFLOW_FAKE_DOCKER") == "" {
		return
	}
	args := strings.Join(os.Args[1:], " ")
	if path := os.Getenv("URLFLOW_FAKE_LOG"); path != "" {
		if file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintf(file, "%s\n", args)
			if len(os.Args) > 2 && os.Args[2] == "-i" {
				_, _ = io.Copy(file, os.Stdin)
			}
			file.Close()
		}
	}
	var replies []dockerReply
	_ = json.Unmarshal([]byte(os.Getenv("URLFLOW_FAKE_REPLIES")), &replies)
	for _, reply := range replies {
		if strings.Contains(args, reply.When) {
			fmt.Print(reply.Out)
			fmt.Fprint(os.Stderr, reply.Err)
			os.Exit(reply.Exit)
		}
	}
	switch {
	case strings.Contains(args, " grep -vc "):
		fmt.Println("1")
	case strings.Contains(args, " ffuf ") && strings.Contains(args, " -o "):
		for i, a := range os.Args {
			if a == "-o" && i+1 < len(os.Args) {
				_ = os.WriteFile(os.Args[i+1], []byte(os.Getenv("URLFLOW_FAKE_FFUF")), 0o644)
			}
		}
	case strings.Contains(args, " test -f "):
	default:
		fmt.Print(os.Getenv("URLFLOW_FAKE_OUTPUT"))
		if d, err := time.ParseDuration(os.Getenv("URLFLOW_FAKE_SLEEP")); err == nil {
			time.Sleep(d)
		}
	}
	os.Exit(0)
}

// dockerReply is what the stand-in for docker answers to a command that contains When.
type dockerReply struct {
	When, Out, Err string
	Exit           int
}

func answerDocker(t *testing.T, replies ...dockerReply) {
	t.Helper()
	text, err := json.Marshal(replies)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("URLFLOW_FAKE_REPLIES", string(text))
}

func useFakeDocker(t *testing.T, output string, runs time.Duration) {
	t.Helper()
	dir := t.TempDir()
	name := "docker"
	if runtime.GOOS == "windows" {
		name = "docker.exe"
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("URLFLOW_FAKE_DOCKER", "1")
	// The first start of a new program can take seconds while the system checks it, which a test with a
	// time limit would count as the tool's own time.
	if out, err := exec.Command("docker", "warm-up").CombinedOutput(); err != nil {
		t.Fatalf("the stand-in for docker does not run: %v %s", err, out)
	}
	t.Setenv("URLFLOW_FAKE_OUTPUT", output)
	t.Setenv("URLFLOW_FAKE_SLEEP", runs.String())

	prev := remoteKillFn
	remoteKillFn = func(bool, string, string) {}
	t.Cleanup(func() { remoteKillFn = prev })
}

func urlFlowTarget(t *testing.T, ctx context.Context, address string) string {
	t.Helper()
	id := triageTestTarget(t, ctx)
	if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET scope_target = $1 WHERE id = $2`, address, id); err != nil {
		t.Fatal(err)
	}
	return id
}

// hitServer answers everything with 200 and records which hosts were asked for which paths.
func hitServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[extractDomain("http://"+r.Host+"/")+r.URL.Path] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		var out []string
		for h := range hits {
			out = append(out, h)
		}
		sort.Strings(out)
		return out
	}
}

type finishedRun struct{ status, result, errText string }

func crawlOnce(t *testing.T, ctx context.Context, targetID, address string, limit time.Duration) finishedRun {
	t.Helper()
	var last finishedRun
	executeCrawlerScan(ctx, "katana_url", "katana", "katana_url_scans", uuid.New().String(), address, targetID,
		[]ScanHostTarget{{Host: extractDomain(address), URL: address, IsDirect: true, Selected: true}}, limit, false, "", nil, "",
		func(seedURL string, _ ScanHostTarget, _ *crawlAuth) []string {
			return []string{"docker", "katana", "-u", seedURL}
		},
		func(_, status, result, errorMsg, _, _ string) { last = finishedRun{status, result, errorMsg} })
	return last
}

func discoveredURLs(t *testing.T, ctx context.Context, targetID string) []string {
	t.Helper()
	rows, err := dbPool.Query(ctx, `SELECT url FROM discovered_endpoints WHERE scope_target_id = $1 ORDER BY url`, targetID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			t.Fatal(err)
		}
		out = append(out, u)
	}
	return out
}

// A crawl of one host that reached its time limit used to throw away everything it had found, and
// nothing out of scope may be requested on the way.
func TestACrawlThatRunsOutOfTimeKeepsWhatItFound(t *testing.T) {
	ctx := triageTestDB(t)
	srv, hits := hitServer(t)
	target := urlFlowTarget(t, ctx, srv.URL)
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	useFakeDocker(t, srv.URL+"/a\n"+srv.URL+"/b\nhttp://localhost"+port+"/elsewhere\n"+srv.URL+"/hal", 60*time.Second)

	got := crawlOnce(t, ctx, target, srv.URL, 10*time.Second)
	if got.status != "partial" || !strings.Contains(got.errText, "time limit") || !strings.Contains(got.errText, "The 2 URL(s)") {
		t.Errorf("run finished as %+v, want partial with the count it kept", got)
	}
	// The link to another host is kept, so somebody can allow the host. It is not requested.
	if found := strings.Join(discoveredURLs(t, ctx, target), " "); found != srv.URL+"/a "+srv.URL+"/b http://localhost"+port+"/elsewhere" {
		t.Errorf("stored %q", found)
	}
	if h := strings.Join(hits(), " "); h != "127.0.0.1/ 127.0.0.1/a 127.0.0.1/b" {
		t.Errorf("requests went to %q, want the first page and the two found in scope", h)
	}
}

// Katana echoes its start page whether or not anything answered there.
func TestACrawlOfAHostThatNeverAnsweredIsAnError(t *testing.T) {
	ctx := triageTestDB(t)
	srv, _ := hitServer(t)
	dead := srv.URL
	srv.Close()
	target := urlFlowTarget(t, ctx, dead)
	useFakeDocker(t, dead+"\n", 0)

	got := crawlOnce(t, ctx, target, dead, 30*time.Second)
	if got.status != "error" || !strings.Contains(got.errText, "no response from "+dead) {
		t.Errorf("run finished as %+v, want an error naming the host", got)
	}
	if found := discoveredURLs(t, ctx, target); len(found) != 0 {
		t.Errorf("stored %v for a host that never answered", found)
	}
}

func TestACrawlSaysWhenTheFirstPageRefused(t *testing.T) {
	ctx := triageTestDB(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer srv.Close()
	target := urlFlowTarget(t, ctx, srv.URL)
	useFakeDocker(t, srv.URL+"/\n", 0)

	got := crawlOnce(t, ctx, target, srv.URL, 30*time.Second)
	if got.status != "success" || !strings.Contains(got.result, "answered 403 to its first page") {
		t.Errorf("run finished as %+v, want the refusal in the result", got)
	}
}

// An archive lookup that timed out kept nothing either.
func TestAnArchiveLookupThatTimesOutKeepsWhatItFound(t *testing.T) {
	res, urls := archiveHostOutcome("gau", ScanHostTarget{Host: "app.example.test"}, archiveHostRun{
		Stdout: "https://app.example.test/a\nhttps://app.example.test/b\nhttps://app.exam", TimedOut: true,
		Err: context.DeadlineExceeded, Elapsed: time.Minute,
	})
	if len(urls) != 2 || res.URLs != 2 || res.Status != "error" {
		t.Fatalf("got %+v with %v, want an error that kept two URLs", res, urls)
	}
}

// A target on its own port or on plain http answers only there.
func TestResolveScanHostsUsesTheTargetsOwnAddress(t *testing.T) {
	ctx := triageTestDB(t)
	for address, want := range map[string]string{
		"http://app.example.test:8081/start": "http://app.example.test:8081",
		"https://app.example.test:8443":      "https://app.example.test:8443",
		"http://app.example.test":            "http://app.example.test",
		"https://app.example.test":           "https://app.example.test",
	} {
		targets, _, err := ResolveScanHosts(urlFlowTarget(t, ctx, address), "", nil)
		if err != nil || len(targets) != 1 {
			t.Fatalf("%s: got %v, %v", address, targets, err)
		}
		if targets[0].URL != want || !targets[0].IsDirect || targets[0].Host != "app.example.test" {
			t.Errorf("%s: resolved to %+v, want %s", address, targets[0], want)
		}
	}
}

// Postgres and Go have to give the same answer about a host. Where a rule names a port or is a regex the
// SQL may let more through, never less.
func TestScopeSQLAgreesWithGoOnRealRules(t *testing.T) {
	ctx := triageTestDB(t)
	rule := func(effect ScopeEffect, kind ScopeKind, value string, port int, within string) ScopeRule {
		return ScopeRule{Effect: effect, Kind: kind, Value: value, Port: port, Within: within, Enabled: true}
	}
	hosts := []string{"example.test", "app.example.test", "admin.example.test", "deep.admin.example.test", "myexample.test",
		"example.test.evil.test", "10.0.0.18", "110.0.0.18", "dev-app.other.test", "o_o.example.test", "oxo.example.test"}
	scopes := map[string]struct {
		rules []ScopeRule
		exact bool
	}{
		"no rules":         {nil, true},
		"subtree and deny": {[]ScopeRule{rule(EffectAllow, KindSubtree, "example.test", 0, ""), rule(EffectDeny, KindSubtree, "admin.example.test", 0, "")}, true},
		"subdomains only":  {[]ScopeRule{rule(EffectAllow, KindSubdomains, "example.test", 0, "")}, true},
		"contains within":  {[]ScopeRule{rule(EffectAllow, KindContains, "app", 0, "other.test")}, true},
		"contains digits":  {[]ScopeRule{rule(EffectAllow, KindContains, "10.0", 0, "")}, true},
		"underscore":       {[]ScopeRule{rule(EffectAllow, KindSubdomains, "o_o.example.test", 0, ""), rule(EffectAllow, KindHost, "o_o.example.test", 0, "")}, true},
		"deny only":        {[]ScopeRule{rule(EffectDeny, KindHost, "app.example.test", 0, "")}, true},
		"one port":         {[]ScopeRule{rule(EffectAllow, KindHost, "app.example.test", 8443, "")}, false},
		// A host query cannot see a path, so it keeps the host and the address is checked later.
		"denied path":  {scopeRulesFor(t, "!/logout", "!app.example.test/admin"), true},
		"allowed path": {scopeRulesFor(t, "app.example.test/shop"), false},
		"two levels":   {atLevel(1, scopeRulesFor(t, "example.test", "!admin.example.test")), true},
	}
	for name, sc := range scopes {
		s := newScanScope("app.example.test", nil, sc.rules)
		for _, h := range hosts {
			var inSQL bool
			if err := dbPool.QueryRow(ctx, `SELECT `+s.InScopeHostSQL("h")+` FROM (SELECT $1::text AS h) q`, h).Scan(&inSQL); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			inGo := s.AllowsURL("https://"+h+"/") || s.AllowsURL("https://"+h+":8443/") || s.AllowsURL("https://"+h+"/shop")
			if (inGo && !inSQL) || (sc.exact && inGo != inSQL) {
				t.Errorf("%s: %s is %v in SQL and %v in Go", name, h, inSQL, inGo)
			}
		}
	}
}

// atLevel makes the rules those of a target above.
func atLevel(level int, rules []ScopeRule) []ScopeRule {
	for i := range rules {
		rules[i].Level = level
	}
	return rules
}

func seedDiscovered(t *testing.T, ctx context.Context, targetID string, urls ...string) {
	t.Helper()
	scan := uuid.New().String()
	for _, u := range urls {
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO discovered_endpoints (scan_id, scan_type, scope_target_id, url, domain, path, normalized_path)
			VALUES ($1,'katana',$2,$3,$4,'/','/')`, scan, targetID, u, extractDomain(u)); err != nil {
			t.Fatal(err)
		}
	}
}

func consolidateOnce(t *testing.T, ctx context.Context, targetID string) map[string]interface{} {
	t.Helper()
	runID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO endpoint_consolidation_runs (scan_id, scope_target_id, status) VALUES ($1,$2,'pending')`, runID, targetID); err != nil {
		t.Fatal(err)
	}
	executeConsolidation(runID, targetID)
	var status, result string
	if err := dbPool.QueryRow(ctx, `SELECT status, result FROM endpoint_consolidation_runs WHERE scan_id = $1`, runID).
		Scan(&status, &result); err != nil || status != "success" {
		t.Fatalf("consolidation ended as %q, %v", status, err)
	}
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(result), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The identity merges spellings; requests go to the address that was seen. /strict/ and /view?doc=12
// answered, /strict and /view did not, and both used to be ruled out.
func TestEndpointsAreRequestedAtTheAddressTheyWereSeenAt(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test")
	seen := []string{"https://app.example.test/strict/", "https://app.example.test/view?doc=12",
		"https://app.example.test/find?q=a%26b+c&page=2"}
	seedDiscovered(t, ctx, target, seen...)
	consolidateOnce(t, ctx, target)

	run := &validationRun{ctx: ctx, scanID: uuid.New().String(), scopeTargetID: target}
	if _, err := dbPool.Exec(ctx, `INSERT INTO endpoint_validation_scans (scan_id, scope_target_id, status) VALUES ($1,$2,'running')`,
		run.scanID, target); err != nil {
		t.Fatal(err)
	}
	queue, err := run.buildQueue()
	if err != nil {
		t.Fatal(err)
	}
	requested, names := map[string]string{}, []string{}
	for _, c := range queue {
		requested[c.url] = c.canonicalURL
		names = append(names, c.canonicalURL)
	}
	for _, u := range seen {
		if _, ok := requested[u]; !ok {
			t.Errorf("%s is not requested as seen; the queue holds %v", u, requested)
		}
	}
	sort.Strings(names)
	want := "https://app.example.test/find?q=a%26b+c https://app.example.test/strict https://app.example.test/view"
	if strings.Join(names, " ") != want {
		t.Errorf("endpoints are named %v, want %s", names, want)
	}

	if _, err := dbPool.Exec(ctx, `UPDATE consolidated_url_endpoints SET validation_status = 'valid', validation_testable = TRUE
		WHERE scope_target_id = $1`, target); err != nil {
		t.Fatal(err)
	}
	sel, err := SelectParamEnumTargets(ctx, target, ParamTargetOptions{Tool: "arjun"})
	if err != nil {
		t.Fatal(err)
	}
	var given []string
	for _, tg := range sel.Targets {
		given = append(given, tg.RequestURL())
	}
	sort.Strings(given)
	sort.Strings(seen)
	if strings.Join(given, " ") != strings.Join(seen, " ") {
		t.Errorf("the parameter tools were given %v, want %v", given, seen)
	}

	// Validate stores where a plain http address moved to, because the tools after it follow nothing.
	moved := "https://app.example.test/strict/?moved=1"
	run.commit([]ValidationVerdict{{EndpointID: sel.Targets[0].ID, EndpointKey: "k", URL: sel.Targets[0].URL, Method: "GET",
		Status: "valid", MovedTo: moved, Evidence: map[string]interface{}{}}})
	var stored string
	if err := dbPool.QueryRow(ctx, `SELECT observed_url FROM consolidated_url_endpoints WHERE id = $1`, sel.Targets[0].ID).
		Scan(&stored); err != nil || stored != moved {
		t.Errorf("observed_url is %q after the move, %v", stored, err)
	}
}

// A denied host stays out of the parameter tools even when its endpoints are already in the list.
func TestParameterToolsSkipADeniedHost(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test")
	seedDiscovered(t, ctx, target, "https://app.example.test/a", "https://admin.example.test/b", "https://app.example.test:8443/c")
	consolidateOnce(t, ctx, target)
	if _, err := dbPool.Exec(ctx, `UPDATE consolidated_url_endpoints SET validation_status = 'valid', validation_testable = TRUE
		WHERE scope_target_id = $1`, target); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		effect, kind, value string
		port                int
	}{{"allow", "subtree", "example.test", 0}, {"deny", "host", "admin.example.test", 0}, {"deny", "host", "app.example.test", 8443}} {
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO scope_rules (scope_target_id, effect, kind, value, port, blast, enabled, canonical)
			VALUES ($1,$2,$3,$4,NULLIF($5,0),'narrow',TRUE,$6)`,
			target, r.effect, r.kind, r.value, r.port, fmt.Sprintf("%s %s %s %d", r.effect, r.kind, r.value, r.port)); err != nil {
			t.Fatal(err)
		}
	}
	sel, err := SelectParamEnumTargets(ctx, target, ParamTargetOptions{Tool: "x8"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sel.Targets) != 1 || sel.Targets[0].RequestURL() != "https://app.example.test/a" {
		t.Errorf("selected %+v, want only the endpoint the rules admit", sel.Targets)
	}
}

func TestConsolidationSaysWhenItKeptNothing(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test:8443")
	seedDiscovered(t, ctx, target, "https://app.example.test/a", "https://elsewhere.test/b")
	warning, _ := consolidateOnce(t, ctx, target)["warning"].(string)
	if !strings.Contains(warning, "None of the 2 URLs") || !strings.Contains(warning, "1 on another port") {
		t.Errorf("warning = %q", warning)
	}
	seedDiscovered(t, ctx, target, "https://app.example.test:8443/a", "https://api.example.test/b")
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'api.example.test', true)`, target)
	out := consolidateOnce(t, ctx, target)
	if out["endpoint_count"] != float64(2) || out["warning"] != nil {
		t.Errorf("got %v endpoints and warning %v, want the target's port and the other host's own port", out["endpoint_count"], out["warning"])
	}
}

// Two targets can have the same address. The id says which one is meant, and nothing else may.
func TestURLScanTargetGoesByID(t *testing.T) {
	ctx := triageTestDB(t)
	address := "https://" + uuid.New().String() + ".example.test"
	first, second := urlFlowTarget(t, ctx, address), urlFlowTarget(t, ctx, address)
	ask := func(body string) (string, string, int) {
		rec := httptest.NewRecorder()
		id, u, ok := urlScanTarget(rec, httptest.NewRequest("POST", "/katana-url/run", bytes.NewBufferString(body)))
		if ok != (rec.Code == http.StatusOK) {
			t.Errorf("%s: ok=%v but the answer was %d", body, ok, rec.Code)
		}
		return id, u, rec.Code
	}
	for _, want := range []string{first, second} {
		if id, u, _ := ask(`{"scope_target_id":"` + want + `","url":"https://other.test"}`); id != want || u != address {
			t.Errorf("asked for %s, got %s at %s", want, id, u)
		}
	}
	if id, _, _ := ask(`{"url":"` + address + `"}`); id != first && id != second {
		t.Errorf("the address alone found %q", id)
	}
	// The access check does not know this spelling, so it must not pick a target here either.
	if id, _, code := ask(`{"Scope_Target_ID":"` + first + `"}`); id != "" || code != http.StatusBadRequest {
		t.Errorf("an unknown spelling of the key found %q with %d", id, code)
	}
	if _, _, code := ask(`{"scope_target_id":"` + uuid.New().String() + `","url":"` + address + `"}`); code != http.StatusBadRequest {
		t.Errorf("an unknown id fell back to the address, code %d", code)
	}
}

// A fuzz step against a host that never answers used to be a success with advice about wordlists.
func TestAFuzzStepWithNoHostBehindItSaysSo(t *testing.T) {
	ctx := triageTestDB(t)
	srv, _ := hitServer(t)
	u, _ := url.Parse(srv.URL)
	target := urlFlowTarget(t, ctx, srv.URL)
	srv.Close()
	useFakeDocker(t, "", 0)
	step := FuzzStep{ID: uuid.New().String(), Scheme: "http", FFUFMode: "clusterbomb",
		RawRequest: "GET /{{p01}} HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n",
		Positions:  []FuzzPosition{{Token: "{{p01}}", Wordlist: "builtin-small"}},
		Options:    map[string]any{"filterStatus": "404"}}
	scope := LoadScanScope(target)

	t.Setenv("URLFLOW_FAKE_FFUF", `{"results":[]}`)
	got := fuzzHostSilent(ctx, uuid.New().String(), target, step, t.TempDir(), scope)
	if !strings.HasPrefix(got, "No response from "+u.Host) || !strings.Contains(got, "Reason: ") {
		t.Errorf("got %q", got)
	}
	vhosts := step
	vhosts.RawRequest = "GET / HTTP/1.1\r\nHost: {{p01}}.example.test\r\n\r\n"
	if got := fuzzHostSilent(ctx, uuid.New().String(), target, vhosts, t.TempDir(), scope); got != "" {
		t.Errorf("a step that fuzzes host names was stopped: %q", got)
	}
	t.Setenv("URLFLOW_FAKE_FFUF", `{"results":[{"status":404}]}`)
	if got := fuzzHostSilent(ctx, uuid.New().String(), target, step, t.TempDir(), scope); got != "" {
		t.Errorf("a host that answered was called silent: %q", got)
	}
}

// Filters set for the whole flow are laid under a step's own options, so the control has to override them
// or a target whose answer to nonsense is 404 looks silent.
func TestTheControlIgnoresFlowFilters(t *testing.T) {
	control := baselineStepFor(FuzzStep{Options: map[string]any{"filterSize": "12", "threads": float64(3)}})
	args := strings.Join(fuzfOptionArgs(effectiveFuzzOptions(map[string]any{"filterStatus": "404", "autocalibration": true},
		control.Options), "FUZZP01"), " ")
	if strings.Contains(args, "-fc") || strings.Contains(args, "-fs") || strings.Contains(args, "-ac") ||
		!strings.Contains(args, "-mc all") || !strings.Contains(args, "-t 3") {
		t.Errorf("control runs with %q", args)
	}
}

// The canonical address is a name for the endpoint. A server can answer 404 to it.
func TestInvestigateRequestsTheAddressThatWasSeen(t *testing.T) {
	ctx := triageTestDB(t)
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path != "/strict/" {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	target := urlFlowTarget(t, ctx, srv.URL)
	seedDiscovered(t, ctx, target, srv.URL+"/strict/")
	consolidateOnce(t, ctx, target)
	if _, err := dbPool.Exec(ctx, `UPDATE consolidated_url_endpoints SET validation_status = 'valid', validation_testable = TRUE,
		url = $2, observed_url = $3 WHERE scope_target_id = $1`, target, srv.URL+"/strict", srv.URL+"/strict/"); err != nil {
		t.Fatal(err)
	}
	scanID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO endpoint_investigation_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'pending')`, scanID, target); err != nil {
		t.Fatal(err)
	}
	ExecuteEndpointInvestigation(scanID, target)
	var status, result string
	if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(result::text, '') FROM endpoint_investigation_scans WHERE scan_id = $1`, scanID).
		Scan(&status, &result); err != nil {
		t.Fatal(err)
	}
	seen := strings.Join(asked, " ")
	if !strings.Contains(seen, "/strict/") || strings.Contains(seen+" ", "/strict ") {
		t.Errorf("run %s asked for %q, want only the address with the slash", status, seen)
	}
	if !strings.Contains(result, srv.URL+`/strict"`) {
		t.Errorf("the result does not name the endpoint by its canonical address: %.300s", result)
	}
}
