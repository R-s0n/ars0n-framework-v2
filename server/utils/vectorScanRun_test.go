package utils

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Whole scans, run through runVectorScan against a local web server and a tool that is this test
// binary, because the verdict is made of what the tool said, what the target answered and what scope
// allows, and only the runner sees all three.

// TestVectorToolHelper is the tool. It does nothing in an ordinary test run.
func TestVectorToolHelper(t *testing.T) {
	if os.Getenv("VECTOR_TOOL_HELPER") != "1" {
		return
	}
	fmt.Print(os.Getenv("VECTOR_TOOL_OUTPUT"))
	if os.Getenv("VECTOR_TOOL_HANG") == "1" {
		time.Sleep(time.Minute)
	}
	code, _ := strconv.Atoi(os.Getenv("VECTOR_TOOL_EXIT"))
	os.Exit(code)
}

type fakeToolRun struct {
	output string
	exit   int
	hang   bool
}

// fakeVectorTool makes every tool run answer from runs, in order, repeating the last one. It returns
// a counter of how many were started.
func fakeVectorTool(t *testing.T, runs ...fakeToolRun) *int {
	t.Helper()
	started := 0
	before, delay := vectorToolCommand, vectorStartRetryDelay
	vectorStartRetryDelay = time.Millisecond
	vectorToolCommand = func(ctx context.Context, _ string, _ []string) (*exec.Cmd, func()) {
		run := runs[min(started, len(runs)-1)]
		started++
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestVectorToolHelper$")
		cmd.Env = append(os.Environ(), "VECTOR_TOOL_HELPER=1", "VECTOR_TOOL_OUTPUT="+run.output,
			"VECTOR_TOOL_EXIT="+strconv.Itoa(run.exit))
		if run.hang {
			cmd.Env = append(cmd.Env, "VECTOR_TOOL_HANG=1")
		}
		return cmd, func() {}
	}
	t.Cleanup(func() { vectorToolCommand, vectorStartRetryDelay = before, delay })
	return &started
}

// vectorScanCase is one scan of one vector.
type vectorScanCase struct {
	vector vectorRow
	tool   VectorTool
	target string
	during func(target string) // runs after eligibility is decided and before the scan starts
}

type vectorScanOutcome struct {
	status, reason, scanError string
	findings, traces          int
	stored                    string // everything the scan wrote about this vector
}

func runVectorScanCase(t *testing.T, ctx context.Context, tc vectorScanCase) vectorScanOutcome {
	t.Helper()
	v := tc.vector
	v.ID = uuid.New().String()
	base, err := url.Parse(tc.target)
	if err != nil {
		t.Fatal(err)
	}
	v.Scheme, v.Domain = base.Scheme, base.Hostname()
	v.Port, _ = strconv.Atoi(base.Port())
	v.EvidenceURL = tc.target + v.EvidenceURL

	target := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active)
		VALUES ($1, 'URL', 'Passive', $2, FALSE)`, target, tc.target); err != nil {
		t.Fatalf("create scope target: %v", err)
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, target)
	})
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO attack_vectors (id, scope_target_id, vector_key, method, scheme, domain, port, path,
		    insertion_point, parameters, evidence_url, raw_request)
		VALUES ($1,$2,'k',$3,$4,$5,$6,$7,$8,$9,$10,$11)`, v.ID, target, v.Method, v.Scheme, v.Domain,
		v.Port, v.Path, v.InsertionPoint, v.Parameters, v.EvidenceURL, v.RawRequest); err != nil {
		t.Fatalf("create vector: %v", err)
	}

	tool := tc.tool
	tool.Key, tool.Name = "helper", "Helper"
	if tool.Category == "" {
		tool.Category = "cmdi"
	}
	tool.InsertionPoints = VectorHTTPInsertionPoints
	if tool.Compose == nil {
		tool.Compose = func(VectorInput, map[string]any, string) ([]string, []string) { return []string{}, nil }
	}
	if tool.Parse == nil {
		tool.Parse = func(stdout, _ string, row vectorRow) []VectorFinding {
			if !strings.Contains(stdout, "VULNERABLE") {
				return nil
			}
			return []VectorFinding{{VectorID: row.ID, Tool: "helper", Kind: "test", URL: row.EvidenceURL}}
		}
	}

	rows, err := loadRowsFor(ctx, tool, target)
	if err != nil {
		t.Fatal(err)
	}
	report := BuildVectorEligibility(tool, rows, nil, nil, nil)
	if tc.during != nil {
		tc.during(target)
	}
	scanID := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO vector_scans (id, scope_target_id, category, tool, status)
		VALUES ($1, $2, 'cmdi', 'helper', 'running')`, scanID, target); err != nil {
		t.Fatalf("create scan: %v", err)
	}
	runVectorScan(scanID, target, tool, rows, report, map[string]any{}, map[string]any{})

	var out vectorScanOutcome
	if err := dbPool.QueryRow(ctx, `
		SELECT v.status, v.reason, COALESCE(s.error, ''),
		       (SELECT COUNT(*) FROM vector_findings f WHERE f.scan_id = s.id),
		       (SELECT COUNT(*) FROM vector_scan_traces tr WHERE tr.scan_id = s.id),
		       CONCAT(s::text, v::text,
		         (SELECT string_agg(f::text, ' ') FROM vector_findings f WHERE f.scan_id = s.id),
		         (SELECT string_agg(tr::text, ' ') FROM vector_scan_traces tr WHERE tr.scan_id = s.id),
		         (SELECT string_agg(o::text, ' ') FROM vector_rate_observations o WHERE o.scan_id = s.id))
		FROM vector_scans s JOIN vector_scan_vectors v ON v.scan_id = s.id
		WHERE s.id = $1`, scanID).Scan(&out.status, &out.reason, &out.scanError, &out.findings,
		&out.traces, &out.stored); err != nil {
		t.Fatalf("read the verdict: %v", err)
	}
	return out
}

func queryVector(path string) vectorRow {
	return vectorRow{Method: "GET", Path: path, InsertionPoint: "query", Parameters: []string{"q"},
		EvidenceURL: path + "?q=shoes"}
}

func TestAPageThatDoesNotExistIsNotAScanResult(t *testing.T) {
	ctx := triageTestDB(t)
	var posts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exists" {
			return
		}
		if r.URL.Path == "/post-only" && r.Method == http.MethodPost {
			if err := r.ParseForm(); err == nil && r.PostForm.Get("email") == "a@example.com" {
				posts++
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	fakeVectorTool(t, fakeToolRun{output: "scan finished"})

	got := runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/exists")})
	if got.status != "clean" {
		t.Errorf("a page that answered: got %+v", got)
	}

	got = runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/gone")})
	if got.status != "error" || !strings.Contains(got.reason, "Not tested") ||
		!strings.Contains(got.reason, "/gone?q=shoes answered 404") {
		t.Errorf("the payloads all went to a 404: got %+v", got)
	}

	// The control request is a GET, so a route that only takes POST looks missing until it is asked
	// the way the tool asks it.
	got = runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: vectorRow{Method: "POST",
		Path: "/post-only", InsertionPoint: "body", Parameters: []string{"email"}, EvidenceURL: "/post-only",
		RawRequest: "POST /post-only HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded" +
			"\r\nContent-Length: 19\r\n\r\nemail=a@example.com"}})
	if got.status != "clean" || posts != 1 {
		t.Errorf("a POST route that exists: got %+v after %d confirming requests", got, posts)
	}

	// A payload that fired reached something, whatever the control request was told.
	fakeVectorTool(t, fakeToolRun{output: "VULNERABLE"})
	got = runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/gone")})
	if got.status != "findings" || got.findings != 1 {
		t.Errorf("a finding was demoted: got %+v", got)
	}
}

// Telling an operator to lower the rate when the port is closed sends them the wrong way.
func TestAnUnreachableTargetIsNamedAsOne(t *testing.T) {
	ctx := triageTestDB(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + listener.Addr().String()
	listener.Close()
	fakeVectorTool(t, fakeToolRun{output: "scan finished"})

	got := runVectorScanCase(t, ctx, vectorScanCase{target: closed, vector: queryVector("/search")})
	want := "could not be reached (connection refused at " + closed + "). Check the scheme, port"
	if got.status != "error" || !strings.Contains(got.reason, want) {
		t.Errorf("vector: got %+v, want it to contain %q", got, want)
	}
	if !strings.Contains(got.scanError, want) || strings.Contains(got.scanError, "429") {
		t.Errorf("scan: got %q", got.scanError)
	}
}

func TestAToolThatNeverStartedIsRetriedAndNeverClean(t *testing.T) {
	ctx := triageTestDB(t)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	died := fakeToolRun{exit: 2, output: "runtime/cgo: pthread_create failed: Resource temporarily " +
		"unavailable\nSIGABRT: abort\nPC=0x7f2c m=0 sigcode=18446744073709551610\n"}

	started := fakeVectorTool(t, died, fakeToolRun{output: "scan finished"})
	got := runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/a")})
	if got.status != "clean" || *started != 2 || got.traces != 2 {
		t.Errorf("a second start that worked: got %+v after %d starts", got, *started)
	}

	started = fakeVectorTool(t, died)
	got = runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/a")})
	if got.status != "error" || !strings.Contains(got.reason, "was not tested") || *started != 2 {
		t.Errorf("a tool that never ran: got %+v after %d starts", got, *started)
	}

	started = fakeVectorTool(t, fakeToolRun{exit: 1, output: "nothing found"})
	got = runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/a")})
	if got.status != "clean" || *started != 1 {
		t.Errorf("exit 1 is how several tools say they found nothing: got %+v after %d starts", got, *started)
	}

	fakeVectorTool(t, fakeToolRun{exit: 137, output: "testing parameter q"})
	got = runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/a")})
	if got.status != "error" || !strings.Contains(got.reason, "was not fully tested") {
		t.Errorf("a tool that was killed: got %+v", got)
	}
}

func TestFindingsPrintedBeforeATimeoutAreKept(t *testing.T) {
	ctx := triageTestDB(t)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	fakeVectorTool(t, fakeToolRun{output: "VULNERABLE\n", hang: true})

	got := runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/a"),
		tool: VectorTool{Timeout: 5 * time.Second}})
	if got.status != "error" || got.findings != 1 || !strings.Contains(got.reason, "timed out") {
		t.Errorf("got %+v, want an unfinished vector that keeps its finding", got)
	}
}

func TestADeniedHostIsNeverSentAnything(t *testing.T) {
	ctx := triageTestDB(t)
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
	defer server.Close()
	started := fakeVectorTool(t, fakeToolRun{output: "scan finished"})

	// The rule arrives after eligibility was decided, which is the case only the runner can catch.
	got := runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: queryVector("/a"),
		during: func(target string) {
			if _, err := dbPool.Exec(ctx, `
				INSERT INTO scope_rules (scope_target_id, effect, kind, value, is_ip, blast, canonical)
				VALUES ($1, 'deny', 'host', '127.0.0.1', TRUE, 'narrow', '!=127.0.0.1')`, target); err != nil {
				t.Fatal(err)
			}
		}})
	if got.status != "skipped" || !strings.Contains(got.reason, "DENY 127.0.0.1") {
		t.Errorf("got %+v, want a skip that names the rule", got)
	}
	if *started != 0 || requests != 0 {
		t.Errorf("%d tool runs and %d requests went to a denied host", *started, requests)
	}
}

func TestScopeDecidesEligibility(t *testing.T) {
	deny := []ScopeRule{
		{Effect: EffectAllow, Kind: KindSubtree, Value: "example.com", Enabled: true},
		{Effect: EffectDeny, Kind: KindHost, Value: "admin.example.com", Enabled: true},
		{Effect: EffectDeny, Kind: KindHost, Value: "www.example.com", Port: 8443, Enabled: true},
	}
	ruled := newScanScope("example.com", nil, deny)
	row := func(scheme, domain string, port int) vectorRow {
		return vectorRow{ID: domain, Method: "GET", Scheme: scheme, Domain: domain, Port: port, Path: "/",
			InsertionPoint: "query", Parameters: []string{"q"}}
	}
	for _, tc := range []struct {
		name  string
		scope *ScanScope
		row   vectorRow
		want  string // empty means eligible
	}{
		{"allowed", ruled, row("https", "www.example.com", 0), ""},
		{"denied host", ruled, row("https", "admin.example.com", 0), "DENY admin.example.com"},
		{"denied port", ruled, row("https", "www.example.com", 8443), "on port 8443 only"},
		{"no rule matches", ruled, row("https", "example.net", 0), "no scope rule allows it"},
		{"whole domain, same site", wholeDomainScope("example.com", nil), row("https", "a.example.com", 0), ""},
		{"whole domain, other site", wholeDomainScope("example.com", nil), row("https", "example.net", 0), "outside the scope boundary"},
		{"own host, same site", newScanScope("example.com", nil, nil), row("https", "a.example.com", 0), "nobody allowed it yet"},
		{"positive control", ruled, canaryVectorRow("t", "sqlmap", CanarySpec{InsertionPoint: "query", Param: "q", Path: "/x"}), ""},
	} {
		rows := []vectorRow{tc.row}
		stampScopeRefusals(tc.scope, rows)
		tool, _ := VectorToolByKey("sqlmap")
		verdict := BuildVectorEligibility(tool, rows, nil, nil, nil).Vectors[0]
		if tc.want == "" && !verdict.Eligible {
			t.Errorf("%s: refused: %s", tc.name, verdict.Reason)
		}
		if tc.want != "" && (verdict.Eligible || !strings.Contains(verdict.Reason, tc.want)) {
			t.Errorf("%s: got eligible %v, reason %q, want %q", tc.name, verdict.Eligible, verdict.Reason, tc.want)
		}
	}
}

// A tool that cannot read its word list sends nothing, or only what it has built in, and then its answer
// looks like a clean target.
func TestAFileTheToolCannotReadIsNotACleanResult(t *testing.T) {
	ctx, before := triageTestDB(t), missingToolFiles
	t.Cleanup(func() { missingToolFiles = before })
	var asked []string
	missingToolFiles = func(_ context.Context, _ string, paths []string) []string {
		asked = paths
		return []string{"/app/wordlists/typo.txt"}
	}
	started := fakeVectorTool(t, fakeToolRun{output: "0 words\n"})
	tool := VectorTool{Parse: func(string, string, vectorRow) []VectorFinding { return nil },
		Options: map[string]VectorOptionMeta{
			"words":  {Kind: "path", Label: "Word list"},
			"unused": {Kind: "path", Label: "Another list"},
			"log":    {Kind: "path", Label: "Log file", OwnFile: true},
			"mode":   {Kind: "string", Label: "Mode"},
		}, Compose: func(VectorInput, map[string]any, string) ([]string, []string) {
			return []string{"-c", "tool -w '/app/wordlists/typo.txt' --log /tmp/log.txt --mode x"}, nil
		}}
	settings := map[string]any{"words": "/app/wordlists/typo.txt", "unused": "/x", "log": "/tmp/log.txt", "mode": "x"}
	_, _, err := runVectorOnce(ctx, uuid.NewString(), uuid.NewString(), tool, vectorRow{ID: uuid.NewString(), IsCanary: true,
		Method: "GET", Scheme: "http", Domain: "shop.lab.test", Path: "/"}, settings, map[string]any{}, nil, nil, 1)
	if err == nil || !strings.Contains(err.Error(), "/app/wordlists/typo.txt") ||
		!strings.Contains(err.Error(), "Word list") {
		t.Errorf("the missing file is not named: %v", err)
	}
	if *started != 0 {
		t.Error("the tool ran without its word list")
	}
	if len(asked) != 1 {
		t.Errorf("only a file that is in the command and that a person chose is checked: %v", asked)
	}
	missingToolFiles = func(context.Context, string, []string) []string { return nil }
	if _, _, err = runVectorOnce(ctx, uuid.NewString(), uuid.NewString(), tool, vectorRow{ID: uuid.NewString(), IsCanary: true,
		Method: "GET", Scheme: "http", Domain: "shop.lab.test", Path: "/"}, settings, map[string]any{}, nil, nil, 1); err != nil {
		t.Errorf("the file is there: %v", err)
	}
}

// A browser leaves its profile in the temp folder, so it gets one that the runner removes.
func TestABrowserRunGetsItsOwnTempFolder(t *testing.T) {
	ctx, before, command := triageTestDB(t), makeContainerDir, vectorToolCommand
	t.Cleanup(func() { makeContainerDir, vectorToolCommand = before, command })
	made, ran := "", ""
	makeContainerDir = func(_ context.Context, _, path string) error { made = path; return nil }
	fakeVectorTool(t, fakeToolRun{})
	fake := vectorToolCommand
	vectorToolCommand = func(ctx context.Context, scanID string, argv []string) (*exec.Cmd, func()) {
		ran = strings.Join(argv, " ")
		return fake(ctx, scanID, argv)
	}
	tool := VectorTool{Container: "c", Binary: "node", StartsBrowser: true,
		Compose: func(VectorInput, map[string]any, string) ([]string, []string) { return []string{"scan.js"}, nil },
		Parse:   func(string, string, vectorRow) []VectorFinding { return nil }}
	vector := vectorRow{ID: uuid.NewString(), IsCanary: true, Method: "GET", Scheme: "http", Domain: "shop.lab.test", Path: "/"}
	scanID := uuid.NewString()
	_, _, _ = runVectorOnce(ctx, scanID, uuid.NewString(), tool, vector, nil, map[string]any{}, nil, nil, 1)
	// The runner removes everything whose name starts with the report path and a dot.
	want := "/tmp/vector-" + scanID[:8] + "-" + vector.ID[:8] + ".out.tmp"
	if made != want || ran != "docker exec -e TMPDIR="+want+" c node scan.js" {
		t.Errorf("made %q, ran %q", made, ran)
	}
	for _, key := range []string{"domdig", "xssfuzz", "pphack", "tinja"} {
		if tool, _ := VectorToolByKey(key); !tool.StartsBrowser {
			t.Errorf("%s starts a browser", key)
		}
	}
}
