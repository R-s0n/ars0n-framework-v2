package utils

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestResultsAtTimeLimitKeepsWholeLines(t *testing.T) {
	atLimit, cancel := RunWithTimeLimit(context.Background(), time.Nanosecond)
	defer cancel()
	<-atLimit.Done()

	for _, tc := range []struct{ name, output, want string }{
		{"a line cut short is dropped", "a.example.com\nb.example.com\nc.exam", "a.example.com\nb.example.com\n"},
		{"complete output is kept as it is", "a.example.com\nb.example.com\n", "a.example.com\nb.example.com\n"},
		{"nothing but a cut line is nothing", "a.exam", ""},
		{"blank lines are nothing", "\n \n", ""},
		{"no output", "", ""},
	} {
		got, limited := resultsAtTimeLimit(context.Background(), atLimit, "amass", "", tc.output)
		if !limited || got != tc.want {
			t.Errorf("%s: got %q, limited=%v, want %q, true", tc.name, got, limited, tc.want)
		}
	}
}

// Only the run's own limit keeps partial output. A tool that crashed or a run someone cancelled must
// not be stored as a success.
func TestResultsAtTimeLimitIgnoresOtherStops(t *testing.T) {
	running, cancelRunning := RunWithTimeLimit(context.Background(), time.Hour)
	defer cancelRunning()

	parent, cancelParent := context.WithCancelCause(context.Background())
	byUser, cancelByUser := RunWithTimeLimit(parent, time.Hour)
	defer cancelByUser()
	cancelParent(&StopCause{By: "user"})

	parentErr, cancelParentErr := context.WithCancelCause(context.Background())
	otherErr, cancelOtherErr := RunWithTimeLimit(parentErr, time.Hour)
	defer cancelOtherErr()
	cancelParentErr(errors.New("server shutting down"))

	for name, ctx := range map[string]context.Context{
		"still running": running, "cancelled by a user": byUser, "another cause": otherErr,
	} {
		if got, limited := resultsAtTimeLimit(context.Background(), ctx, "amass", "", "a.example.com\nb.ex"); limited || got != "a.example.com\nb.ex" {
			t.Errorf("%s: got %q, limited=%v", name, got, limited)
		}
	}
}

// amass ignores -timeout on intel, so the run limit is what makes timeoutMinutes true.
func TestAmassIntelRunLimitFollowsTheSetting(t *testing.T) {
	t.Setenv("ARS0N_SCAN_TIMEOUT_MINUTES", "")
	for _, tc := range []struct {
		name   string
		stored map[string]any
		want   time.Duration
	}{
		{"default", nil, 60 * time.Minute},
		{"longer than an hour", map[string]any{"timeoutMinutes": 300}, 300 * time.Minute},
		{"short", map[string]any{"timeoutMinutes": 10}, 10 * time.Minute},
	} {
		if got := amassIntelRunLimit(roundTripJSON(t, tc.stored)); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}

	t.Setenv("ARS0N_SCAN_TIMEOUT_MINUTES", "20")
	if got := amassIntelRunLimit(map[string]any{"timeoutMinutes": 300}); got != 20*time.Minute {
		t.Errorf("ARS0N_SCAN_TIMEOUT_MINUTES must win: got %s", got)
	}
}

// Amass must get to its own -timeout before the framework stops it.
func TestAmassRunLimitLeavesRoomForItsOwnTimeout(t *testing.T) {
	t.Setenv("ARS0N_SCAN_TIMEOUT_MINUTES", "")
	for _, tc := range []struct {
		name   string
		stored map[string]any
		want   time.Duration
	}{
		{"default", nil, 65 * time.Minute},
		{"longer than an hour", map[string]any{"timeoutMinutes": 300}, 305 * time.Minute},
		{"short", map[string]any{"timeoutMinutes": 10}, 15 * time.Minute},
	} {
		args, _ := amassWildcardCommandArgs("example.com", 10, roundTripJSON(t, tc.stored))
		if got := amassRunLimit(args); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
	if got := amassRunLimit([]string{"run", "enum"}); got != 65*time.Minute {
		t.Errorf("without -timeout: got %s", got)
	}

	t.Setenv("ARS0N_SCAN_TIMEOUT_MINUTES", "20")
	args, _ := amassWildcardCommandArgs("example.com", 10, nil)
	if got := amassRunLimit(args); got != 20*time.Minute {
		t.Errorf("ARS0N_SCAN_TIMEOUT_MINUTES must win: got %s", got)
	}
}
