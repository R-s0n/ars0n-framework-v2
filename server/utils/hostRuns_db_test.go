package utils

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// TestExitWithCode is not a test of its own: exitError starts this binary again to get a real exit code.
func TestExitWithCode(t *testing.T) {
	switch os.Getenv("HOST_RUNS_EXIT") {
	case "1":
		os.Exit(1)
	case "124":
		os.Exit(124)
	}
}

func exitError(t *testing.T, code string) error {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestExitWithCode$")
	cmd.Env = append(os.Environ(), "HOST_RUNS_EXIT="+code)
	err := cmd.Run()
	if err == nil {
		t.Fatalf("exit code %s gave no error", code)
	}
	return err
}

func TestHostRunsNamesTheHostsThatDidNotFinish(t *testing.T) {
	timeout, failure := exitError(t, "124"), exitError(t, "1")

	var fine hostRuns
	fine.add("https://a.example.com", nil, false, "", true)
	if status, message := fine.emptyOutcome(); status != "completed" || message != "No results found" || fine.summary() != "" {
		t.Errorf("all fine = %q %q %q", status, message, fine.summary())
	}

	var mixed hostRuns
	mixed.add("https://a.example.com", timeout, false, "", true)
	mixed.add("https://b.example.com", failure, false, "traceback\nCould not connect\n", false)
	mixed.add("https://c.example.com", nil, false, "", true)
	want := "1 of 3 web servers stopped at the 5 minute limit: https://a.example.com. 1 of 3 web servers failed: https://b.example.com (Could not connect)."
	if got := mixed.summary(); got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	if status, message := mixed.emptyOutcome(); status != "completed" || message != "No results found. "+want {
		t.Errorf("mixed outcome = %q %q", status, message)
	}

	var none hostRuns
	for i := 0; i < 7; i++ {
		none.add("https://a.example.com", errors.New("no such container"), false, "", false)
	}
	status, message := none.emptyOutcome()
	if status != "error" || !strings.HasPrefix(message, "7 of 7 web servers failed") || !strings.HasSuffix(message, "and 2 more.") {
		t.Errorf("all failed = %q %q", status, message)
	}
}

func TestHostRunsRecordAPartialScan(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.NewString()+".invalid", "workspace", nil)
	scanID := uuid.NewString()
	if _, err := dbPool.Exec(ctx, `INSERT INTO gospider_scans (scan_id, domain, status, scope_target_id) VALUES ($1, 'x.invalid', 'pending', $2)`, scanID, targetID); err != nil {
		t.Fatal(err)
	}
	var hosts hostRuns
	hosts.add("https://a.example.com", context.DeadlineExceeded, true, "", true)
	hosts.record(ctx, "gospider", "gospider_scans", scanID)
	updateGoSpiderScanStatus(scanID, "success", "a.x.invalid", "", "", "1s", "")

	var status, message, reason string
	if err := dbPool.QueryRow(ctx, `
		SELECT s.status, s.error, m.stop_reason FROM gospider_scans s
		JOIN scan_run_meta m ON m.kind = 'gospider' AND m.run_id = s.scan_id::text
		WHERE s.scan_id = $1`, scanID).Scan(&status, &message, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "success" || reason != "run_time_limit" || !strings.Contains(message, "stopped at the 5 minute limit: https://a.example.com") {
		t.Errorf("row = %q %q %q", status, message, reason)
	}
}

// The folder is deleted when a scan ends, so two scans that share one lose each other's results.
func TestEachSubdomainizerScanHasItsOwnFolder(t *testing.T) {
	tool := wildcardTestTool(t, "subdomainizer")
	settings := map[string]any{"collectSecrets": true, "collectCloudAssets": true}
	one, two := subdomainizerWildcardMount("one"), subdomainizerWildcardMount("two")
	argv, _ := buildSubdomainizerWildcardCommand(one, "https://www.example.com", tool, settings)
	if one == two || !strings.HasPrefix(argvValue(argv, "-o"), one+"/") || !strings.HasPrefix(argvValue(argv, "-sop"), one+"/") {
		t.Errorf("folders %q and %q, command %s", one, two, strings.Join(argv, " "))
	}
	for _, f := range subdomainizerWildcardCollectedFiles(two, settings) {
		if !strings.HasPrefix(f.path, two+"/") {
			t.Errorf("%s is read from %s, outside the scan's folder", f.label, f.path)
		}
	}
}
