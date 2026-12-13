package utils

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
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
	update := regexp.MustCompile("UPDATE\\s+([a-z0-9_]+)\\s+SET\\s+status\\s*=\\s*\\$1[^`]*`")
	found := map[string]int{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "discoveryScanControl.go" {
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
			if !strings.Contains(m[0], "IS DISTINCT FROM 'cancelled'") {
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

func TestImageRepository(t *testing.T) {
	for in, want := range map[string]string{
		"caffix/amass:v4.2.0@sha256:b11100806a4fd31990103a92d296cd5b7dd5442502e3cf51aceeeaa397305d08": "caffix/amass",
		"caffix/amass:v4.2.0": "caffix/amass",
		"sxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862": "sxcurity/gau",
		"sxcurity/gau":                    "sxcurity/gau",
		"registry.local:5000/team/tool:1": "registry.local:5000/team/tool",
	} {
		if got := imageRepository(in); got != want {
			t.Errorf("imageRepository(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchEphemeralContainers(t *testing.T) {
	ps := strings.Join([]string{
		"aaa\tsxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862\t\"/usr/local/bin/gau bestbuy.com --providers wayback\"",
		"bbb\tsxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862\t\"/usr/local/bin/gau example.org --providers wayback\"",
		"ccc\tcaffix/amass:v4.2.0\t\"/bin/amass enum -d bestbuy.com\"",
		"",
	}, "\n")
	got := matchEphemeralContainers(ps,
		"sxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862", "bestbuy.com")
	if len(got) != 1 || got[0] != "aaa" {
		t.Fatalf("matched %v, want [aaa]: only the gau container for this domain", got)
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

// The kill script, run for real: it must stop a process whose argv carries the marker, leave one
// that does not, and not kill its own shell before it has counted.
func TestDiscoveryKillScriptStopsOnlyTheMarkedProcess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("walks /proc, which only exists on Linux")
	}
	marker := "discovery-kill-test-" + time.Now().Format("150405.000000000")
	// "sleep 60; :" rather than "sleep 60": a single command can be exec'd in place of the shell,
	// which would drop the marker (the shell's $0) from the process's argv and test nothing.
	target := exec.Command("sh", "-c", "sleep 60; :", marker)
	bystander := exec.Command("sh", "-c", "sleep 60; :", "unrelated-"+marker[:9])
	for _, c := range []*exec.Cmd{target, bystander} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
	}
	defer bystander.Process.Kill()
	defer target.Process.Kill()

	out, err := exec.Command("sh", "-c", discoveryKillScript, "_", marker).Output()
	if err != nil {
		t.Fatalf("kill script failed: %v", err)
	}
	if n, err := parseKillCount(string(out)); err != nil || n != 1 {
		t.Fatalf("kill script reported %q, want exactly 1 process stopped", strings.TrimSpace(string(out)))
	}

	done := make(chan error, 1)
	go func() { done <- target.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the marked process was still running 5s after the kill script reported it stopped")
	}
	// Signal 0 delivers nothing and fails only if the process is gone.
	if err := bystander.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("the unmarked process was stopped too: %v", err)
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
	m := regexp.MustCompile(`(?s)FROM sublist3r_scans\s+WHERE scope_target_id = \$1\s+AND status = '([a-z]+)'`).
		FindStringSubmatch(string(src))
	if m == nil {
		t.Fatal("could not find the sublist3r query in ConsolidateSubdomains")
	}
	if m[1] != "success" {
		t.Fatalf("ConsolidateSubdomains reads sublist3r rows with status %q; the runner writes 'success'", m[1])
	}
	runner, err := os.ReadFile("subdomainScrapingUtils.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(runner), `UpdateSublist3rScanStatus(scanID, "success"`) {
		t.Fatal("the sublist3r runner no longer writes 'success'; update ConsolidateSubdomains to match")
	}
}
