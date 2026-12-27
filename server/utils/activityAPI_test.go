package utils

import (
	"regexp"
	"strings"
	"testing"
)

// A status word Activity does not know shows a finished run as failed.
func TestActivityKnowsEveryStoredRunStatus(t *testing.T) {
	want := map[string]string{
		TriageRunRunning: "running", TriageRunCompleted: "completed", TriageRunCancelled: "cancelled", TriageRunError: "failed", TriageRunIncomplete: "partial",
		flowRunPending: "queued", flowRunAborted: "cancelled", detectedFlowRunPlanned: "queued", detectedFlowRunStopped: "cancelled",
		refreshRunAwaiting: "paused", refreshRunFailed: "failed",
	}
	for raw, state := range want {
		if got := activityState(activityStateInput{Kind: "triage_run", Label: "Triage", RawStatus: raw}); got.State != state || got.UnrecognizedStatus != "" {
			t.Errorf("%q is shown as %q (unrecognized %q), want %q", raw, got.State, got.UnrecognizedStatus, state)
		}
	}
}

func TestActivityStateMapping(t *testing.T) {
	cases := []struct {
		name             string
		in               activityStateInput
		wantState        string
		wantWaiting      string
		wantUnrecognized string
		wantErrPrefix    string
		wantSafetyLimit  bool
		wantForceResults string
		wantOmit         bool
	}{
		{
			name:      "pending is queued",
			in:        activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "pending"},
			wantState: "queued",
		},
		{
			name:      "queued is queued",
			in:        activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "queued"},
			wantState: "queued",
		},
		{
			name:      "starting is queued",
			in:        activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "starting"},
			wantState: "queued",
		},
		{
			name:        "awaiting_approval on scan_approval waits for your_ok",
			in:          activityStateInput{Kind: "scan_approval", Label: "Nuclei", RawStatus: "awaiting_approval"},
			wantState:   "queued",
			wantWaiting: "your_ok",
		},
		{
			name:      "running with cancel_requested is cancelling",
			in:        activityStateInput{Kind: "metadata", Label: "Metadata", RawStatus: "running", CancelRequested: true},
			wantState: "cancelling",
		},
		{
			name:      "running normal is running",
			in:        activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "running"},
			wantState: "running",
		},
		{
			name:      "processing normal is running",
			in:        activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "processing"},
			wantState: "running",
		},
		{
			name:      "cancelling is cancelling",
			in:        activityStateInput{Kind: "flow_detection", Label: "Request flow replay", RawStatus: "cancelling"},
			wantState: "cancelling",
		},
		{
			name:        "awaiting_input is paused and waits for your_input",
			in:          activityStateInput{Kind: "session_refresh", Label: "Session refresh", RawStatus: "awaiting_input"},
			wantState:   "paused",
			wantWaiting: "your_input",
		},
		{
			name:      "paused is paused",
			in:        activityStateInput{Kind: "auto_scan", Label: "Auto scan", RawStatus: "paused"},
			wantState: "paused",
		},
		{
			name:      "cancelled with live runner stays cancelling",
			in:        activityStateInput{Kind: "katana_url", Label: "Katana", RawStatus: "cancelled", RunnerAlive: true},
			wantState: "cancelling",
		},
		{
			name:      "auto_scan cancelled with live child stays cancelling",
			in:        activityStateInput{Kind: "auto_scan", Label: "Auto scan", RawStatus: "cancelled", RunnerAlive: true},
			wantState: "cancelling",
		},
		{
			name:      "cancelled with dead runner is cancelled",
			in:        activityStateInput{Kind: "katana_url", Label: "Katana", RawStatus: "cancelled", RunnerAlive: false},
			wantState: "cancelled",
		},
		{
			name:            "aborted flow_detection maps to cancelled safety_limit",
			in:              activityStateInput{Kind: "flow_detection", Label: "Request flow replay", RawStatus: "aborted"},
			wantState:       "cancelled",
			wantSafetyLimit: true,
		},
		{
			name:            "aborted endpoint_validation maps to cancelled safety_limit",
			in:              activityStateInput{Kind: "endpoint_validation", Label: "Validate endpoints", RawStatus: "aborted"},
			wantState:       "cancelled",
			wantSafetyLimit: true,
		},
		{
			name:            "aborted endpoint_scan without operator note maps to safety_limit",
			in:              activityStateInput{Kind: "endpoint_scan", Label: "Endpoint investigation", RawStatus: "aborted", Meta: map[string]interface{}{"note": "Validation hit per-host budget"}},
			wantState:       "cancelled",
			wantSafetyLimit: true,
		},
		{
			name:            "aborted endpoint_scan with operator note is operator cancel",
			in:              activityStateInput{Kind: "endpoint_scan", Label: "Endpoint investigation", RawStatus: "aborted", Meta: map[string]interface{}{"note": "Run was cancelled by the operator"}},
			wantState:       "cancelled",
			wantSafetyLimit: false,
		},
		{
			name:             "vector_scan completed with cancel_requested is cancelled kept",
			in:               activityStateInput{Kind: "vector_scan", Label: "Dalfox", RawStatus: "completed", CancelRequested: true},
			wantState:        "cancelled",
			wantForceResults: "kept",
		},
		{
			name:      "success is completed",
			in:        activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "success"},
			wantState: "completed",
		},
		{
			name:      "approved scan_approval is completed and omitted from activity list",
			in:        activityStateInput{Kind: "scan_approval", Label: "Nuclei", RawStatus: "approved"},
			wantState: "completed",
			wantOmit:  true,
		},
		{
			name:      "partial is partial",
			in:        activityStateInput{Kind: "httpx", Label: "httpx", RawStatus: "partial"},
			wantState: "partial",
		},
		{
			name:      "error with restart message is interrupted",
			in:        activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "error", Error: "Scan was interrupted by a server restart and automatically failed on startup."},
			wantState: "interrupted",
		},
		{
			name:      "error without restart message is failed",
			in:        activityStateInput{Kind: "ctl", Label: "CTL", RawStatus: "error", Error: "crt.sh timed out"},
			wantState: "failed",
		},
		{
			name:      "interrupted is interrupted",
			in:        activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "interrupted"},
			wantState: "interrupted",
		},
		{
			name:          "stopped at the run limit with results kept is partial, not completed",
			in:            activityStateInput{Kind: "amass", Label: "Amass", RawStatus: "success", StopReason: "run_time_limit"},
			wantState:     "partial",
			wantErrPrefix: "Stopped at the run limit. Results found up to then are kept.",
		},
		{
			name:             "unknown status maps to failed with unrecognized_status",
			in:               activityStateInput{Kind: "subfinder", Label: "Subfinder", RawStatus: "throttled"},
			wantState:        "failed",
			wantUnrecognized: "throttled",
			wantErrPrefix:    `Unrecognized status "throttled" from Subfinder.`,
		},
	}

	validStates := map[string]bool{
		"queued": true, "running": true, "paused": true, "cancelling": true,
		"completed": true, "partial": true, "cancelled": true, "failed": true, "interrupted": true,
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := activityState(tc.in)
			if !validStates[got.State] {
				t.Fatalf("state %q is not in the 9-state vocabulary", got.State)
			}
			if got.State != tc.wantState {
				t.Errorf("State = %q, want %q", got.State, tc.wantState)
			}
			if got.WaitingFor != tc.wantWaiting {
				t.Errorf("WaitingFor = %q, want %q", got.WaitingFor, tc.wantWaiting)
			}
			if got.UnrecognizedStatus != tc.wantUnrecognized {
				t.Errorf("UnrecognizedStatus = %q, want %q", got.UnrecognizedStatus, tc.wantUnrecognized)
			}
			if tc.wantErrPrefix != "" && got.ErrorOverride != tc.wantErrPrefix {
				t.Errorf("ErrorOverride = %q, want %q", got.ErrorOverride, tc.wantErrPrefix)
			}
			if got.SafetyLimitFallback != tc.wantSafetyLimit {
				t.Errorf("SafetyLimitFallback = %v, want %v", got.SafetyLimitFallback, tc.wantSafetyLimit)
			}
			if got.ForceStopResults != tc.wantForceResults {
				t.Errorf("ForceStopResults = %q, want %q", got.ForceStopResults, tc.wantForceResults)
			}
			if got.OmitFromActivityList != tc.wantOmit {
				t.Errorf("OmitFromActivityList = %v, want %v", got.OmitFromActivityList, tc.wantOmit)
			}
		})
	}
}

func TestActivityQueryUsesOnlyRegistryIdentifiers(t *testing.T) {
	sqlText, armCount := buildActivityQuerySQL()

	expectedArms := 0
	for _, k := range ScanKinds() {
		if k.MemoryOnly || k.Table == "" || k.Key == "ffuf" {
			continue
		}
		expectedArms++
		if !strings.Contains(sqlText, "'"+k.Key+"'::text AS kind") {
			t.Errorf("activity SQL missing arm for kind %q", k.Key)
		}
		if !strings.Contains(sqlText, "FROM "+k.Table+" t") {
			t.Errorf("activity SQL missing FROM %s for kind %q", k.Table, k.Key)
		}
	}
	if armCount != expectedArms {
		t.Fatalf("armCount = %d, want %d", armCount, expectedArms)
	}

	// Only $1 and $2 placeholders are allowed.
	phRe := regexp.MustCompile(`\$\d+`)
	for _, ph := range phRe.FindAllString(sqlText, -1) {
		if ph != "$1" && ph != "$2" {
			t.Errorf("unexpected SQL placeholder %s in activity query", ph)
		}
	}

	// Never select stdout, stderr, command, or session-refresh credential columns.
	for _, forbidden := range []string{
		"t.stdout", "t.stderr", "t.command",
		"t.provided", "t.captured", "t.set_cookies", "t.bodies", "t.input_request",
	} {
		if strings.Contains(sqlText, forbidden) {
			t.Errorf("activity SQL must never select %s", forbidden)
		}
	}

	// Latest runs query uses zero placeholders and covers every non-memory, non-aggregate table kind except ffuf.
	latestSQL, latestArms := buildLatestRunsSQL()
	expectedLatest := 0
	for _, k := range ScanKinds() {
		if k.MemoryOnly || k.Aggregate || k.Table == "" || k.Key == "ffuf" {
			continue
		}
		expectedLatest++
		if !strings.Contains(latestSQL, "'"+k.Key+"'::text AS kind") {
			t.Errorf("latest_runs SQL missing arm for kind %q", k.Key)
		}
	}
	if latestArms != expectedLatest {
		t.Fatalf("latestRuns armCount = %d, want %d", latestArms, expectedLatest)
	}
	if phRe.MatchString(latestSQL) {
		t.Errorf("latest_runs SQL should not contain request placeholders")
	}
}
