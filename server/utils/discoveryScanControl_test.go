package utils

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Every tool MCP run_scan can start as a Wildcard discovery scan must be cancellable and deletable,
// or a caller can start a scan it has no way to stop.
func TestDiscoveryScanKindsCoverRunScanWildcardTools(t *testing.T) {
	for _, tool := range []string{"amass", "subfinder", "sublist3r", "assetfinder", "gau", "ctl",
		"gospider", "subdomainizer", "shuffledns", "cewl", "httpx"} {
		if _, ok := discoveryScanKinds[tool]; !ok {
			t.Errorf("discoveryScanKinds has no entry for %q", tool)
		}
	}
}

// A kind that names a registry entry must resolve to somewhere the tool actually runs, or the
// cancel endpoint marks the row cancelled and stops nothing.
func TestDiscoveryScanKindsResolveWhereTheToolRuns(t *testing.T) {
	for key, kind := range discoveryScanKinds {
		if !strings.HasSuffix(kind.table, "_scans") {
			t.Errorf("%s: table %q does not look like a scan table", key, kind.table)
		}
		if kind.registryKey == "" {
			continue
		}
		reg, ok := WildcardToolByKey(kind.registryKey)
		if !ok {
			t.Errorf("%s: wildcard registry has no %q entry", key, kind.registryKey)
			continue
		}
		if (reg.Container == "") == (reg.Image == "") {
			t.Errorf("%s: registry entry %q must name exactly one of Container or Image (got %q / %q)",
				key, kind.registryKey, reg.Container, reg.Image)
		}
	}
}

// The cancel endpoint marks a row 'cancelled' and then kills the process, which makes the runner
// write 'error'. Every status write to these tables must refuse to overwrite 'cancelled', or the
// cancel is silently undone. This reads the source so a new Update*ScanStatus cannot skip it.
func TestDiscoveryStatusUpdatesKeepCancelled(t *testing.T) {
	tables := map[string]bool{}
	for _, kind := range discoveryScanKinds {
		tables[kind.table] = true
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	update := regexp.MustCompile("UPDATE\\s+([a-z0-9_]+)\\s+SET\\s+status\\s*=\\s*\\$1[^`]*`(?:\\s*\\+\\s*scanStatusGuard\\w+)?")
	found := map[string]int{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "discoveryScanControl.go" || f == "scanCancel.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range update.FindAllStringSubmatch(string(src), -1) {
			if !tables[m[1]] {
				continue
			}
			found[m[1]]++
			if !strings.Contains(m[0], "IS DISTINCT FROM 'cancelled'") && !strings.Contains(m[0], "scanStatusGuard") {
				t.Errorf("%s: status update on %s does not keep 'cancelled': %s", f, m[1], m[0])
			}
		}
	}
	for table := range tables {
		if found[table] == 0 {
			t.Errorf("no Update*ScanStatus found for %s; the source check above is no longer looking at it", table)
		}
	}
}

func TestDiscoveryScanRunning(t *testing.T) {
	for status, want := range map[string]bool{
		"pending": true, "running": true, "processing": true,
		"success": false, "completed": false, "error": false, "cancelled": false, "": false,
	} {
		if got := discoveryScanRunning(status); got != want {
			t.Errorf("discoveryScanRunning(%q) = %v, want %v", status, got, want)
		}
	}
}

func TestParseKillCount(t *testing.T) {
	if n, err := parseKillCount("3\n"); err != nil || n != 3 {
		t.Errorf("parseKillCount(\"3\\n\") = %d, %v", n, err)
	}
	if _, err := parseKillCount("sh: grep: not found\n"); err == nil {
		t.Error("garbage output must be an error, not zero processes stopped")
	}
}

// httpx defaults to 443 only. Thirty-one ports per host turned a 1,552-host liveness check into
// about 48,000 requests.
func TestDefaultHttpxPortsIs443Only(t *testing.T) {
	if len(defaultHttpxPorts) != 1 || defaultHttpxPorts[0] != 443 {
		t.Fatalf("defaultHttpxPorts = %v, want [443]", defaultHttpxPorts)
	}
}

// Sublist3r's runner writes 'success'. The merge used to read it only when 'completed', so Sublist3r
// results never reached the consolidated subdomain list.
func TestConsolidationReadsSublist3rSuccess(t *testing.T) {
	src, err := os.ReadFile("liveWebServers.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)FROM sublist3r_scans\s+WHERE scope_target_id = \$1\s+AND status (?:= '([a-z]+)'|IN \(([^)]+)\))`).
		FindStringSubmatch(string(src))
	if m == nil {
		t.Fatal("could not find the sublist3r query in ConsolidateSubdomains")
	}
	if m[1] != "success" && !strings.Contains(m[2], "'success'") {
		t.Fatalf("ConsolidateSubdomains reads sublist3r rows with %q/%q; the runner writes 'success'", m[1], m[2])
	}
	runner, err := os.ReadFile("subdomainScrapingUtils.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(runner), `UpdateSublist3rScanStatus(scanID, "success"`) {
		t.Fatal("the sublist3r runner no longer writes 'success'; update ConsolidateSubdomains to match")
	}
}

func TestTagDiscoveryDockerArgs(t *testing.T) {
	const id = "11111111-2222-3333-4444-555555555555"
	cases := []struct {
		in, want []string
	}{
		// "docker" first, as most runners build it.
		{[]string{"docker", "exec", "c1", "httpx", "-l", "x"},
			[]string{"docker", "exec", "-e", "ARS0N_SCAN_ID=" + id, "c1", "httpx", "-l", "x"}},
		// The subcommand first, as the amass and subfinder builders return it for exec.Command("docker", args...).
		{[]string{"exec", "c1", "subfinder", "-d", "a.com"},
			[]string{"exec", "-e", "ARS0N_SCAN_ID=" + id, "c1", "subfinder", "-d", "a.com"}},
		{[]string{"docker", "run", "--rm", "img", "gau", "a.com"},
			[]string{"docker", "run", "--label", "ars0n.scan_id=" + id, "-e", "ARS0N_SCAN_ID=" + id, "--rm", "img", "gau", "a.com"}},
		{[]string{"run", "--rm", "img"},
			[]string{"run", "--label", "ars0n.scan_id=" + id, "-e", "ARS0N_SCAN_ID=" + id, "--rm", "img"}},
		// Anything else is left alone rather than mangled.
		{[]string{"docker", "cp", "a", "b"}, []string{"docker", "cp", "a", "b"}},
		{[]string{"docker"}, []string{"docker"}},
		{nil, nil},
	}
	for _, c := range cases {
		got := tagDiscoveryDockerArgs(c.in, id)
		if strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("tagDiscoveryDockerArgs(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
	in := []string{"docker", "exec", "c1", "httpx"}
	if got := tagDiscoveryDockerArgs(in, ""); strings.Join(got, " ") != strings.Join(in, " ") {
		t.Errorf("an empty scan id must leave the command unchanged, got %q", got)
	}
	if strings.Join(in, " ") != "docker exec c1 httpx" {
		t.Errorf("tagDiscoveryDockerArgs modified its input slice: %q", in)
	}
}

// RunCeWLScansForUrls starts one runner per URL under the SAME scan id. The first to finish must not
// clear the registry while the others are alive, or a delete would be let through mid-run.
func TestDiscoveryRunnersAreReferenceCounted(t *testing.T) {
	const id = "refcount-test-scan"
	_, first := BeginScanRun("cewl", id)
	_, second := BeginScanRun("cewl", id)
	done, ok := ScanRunDone(id)
	if !ok || !ScanRunAlive(id) {
		t.Fatal("a tracked runner must read as alive")
	}
	first()
	first() // a second call of the same release must not count twice
	if !ScanRunAlive(id) {
		t.Fatal("the scan read as finished while one of its two runners was still alive")
	}
	select {
	case <-done:
		t.Fatal("done closed while a runner was still alive")
	default:
	}
	second()
	if ScanRunAlive(id) {
		t.Fatal("the scan still reads as alive after its last runner returned")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("done was not closed when the last runner returned")
	}
}

// Every runner must register itself with BeginScanRun, tag commands via NewTaggedDockerCommand,
// and check ScanStopped before spawning and in loops.
func TestEveryDiscoveryRunnerRegistersTagsAndChecks(t *testing.T) {
	type runner struct {
		file, fn, tool string
		spawns         bool
	}
	runners := []runner{
		{"amassUtils.go", "ExecuteAndParseAmassScan", "amass", true},
		{"subdomainScrapingUtils.go", "ExecuteAndParseSublist3rScan", "sublist3r", false},
		{"subdomainScrapingUtils.go", "ExecuteAndParseAssetfinderScan", "assetfinder", true},
		{"subdomainScrapingUtils.go", "ExecuteAndParseGauScan", "gau", true},
		{"subdomainScrapingUtils.go", "ExecuteAndParseCTLScan", "ctl", false},
		{"subdomainScrapingUtils.go", "ExecuteAndParseSubfinderScan", "subfinder", true},
		{"liveWebServers.go", "ExecuteAndParseHttpxScan", "httpx", true},
		{"bruteForceUtils.go", "ExecuteAndParseShuffleDNSScan", "shuffledns", true},
		{"bruteForceUtils.go", "ExecuteAndParseShuffleDNSWithWordlist", "shuffledns", true},
		{"bruteForceUtils.go", "ExecuteAndParseCeWLScan", "cewl", true},
		{"javaScriptLinkDiscovery.go", "executeAndParseGoSpiderScan", "gospider", true},
		{"javaScriptLinkDiscovery.go", "executeAndParseSubdomainizerScan", "subdomainizer", true},
	}
	for _, r := range runners {
		src, err := os.ReadFile(r.file)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(src), "\r\n", "\n")
		start := strings.Index(text, "\nfunc "+r.fn+"(")
		if start < 0 {
			t.Errorf("%s: %s not found", r.file, r.fn)
			continue
		}
		end := strings.Index(text[start+1:], "\nfunc ")
		body := text[start:]
		if end >= 0 {
			body = text[start : start+1+end]
		}
		if !strings.Contains(body, `BeginScanRun("`+r.tool+`", scanID)`) {
			t.Errorf("%s does not register itself with BeginScanRun(%q, scanID)", r.fn, r.tool)
		}
		if !strings.Contains(body, `ScanStopped(ctx, "`+r.tool+`", scanID)`) {
			t.Errorf("%s never checks ScanStopped(ctx, %q, scanID)", r.fn, r.tool)
		}
		if strings.Contains(body, "WithTimeout(context.Background()") {
			t.Errorf("%s still derives timeout from context.Background()", r.fn)
		}
		if strings.Contains(body, `exec.Command("docker"`) {
			t.Errorf("%s still calls raw exec.Command(\"docker\"...)", r.fn)
		}
		if !r.spawns {
			continue
		}
		if !strings.Contains(body, "NewTaggedDockerCommand(") {
			t.Errorf("%s spawns a docker command without NewTaggedDockerCommand", r.fn)
		}
		if strings.Contains(body, "ScanWallClockTimeout(") && !strings.Contains(body, "RunWithTimeLimit(") {
			t.Errorf("%s uses ScanWallClockTimeout without RunWithTimeLimit", r.fn)
		}
	}

	// The CeWL chain's brute force is a separate scan with its own id.
	src, err := os.ReadFile("bruteForceUtils.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`BeginScanRun("shufflednscustom", shuffleDNSScanID)`,
		`NewTaggedDockerCommand(shuffleCtx, shuffleDNSScanID, shuffleArgv)`,
		`ScanStopped(shuffleBaseCtx, "shufflednscustom", shuffleDNSScanID)`,
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("the CeWL-fed ShuffleDNS run is missing %s", want)
		}
	}
}
