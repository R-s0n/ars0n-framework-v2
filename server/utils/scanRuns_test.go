package utils

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBeginScanRunCancelBeforeStart(t *testing.T) {
	orig := scanRunRowFn
	defer func() { scanRunRowFn = orig }()

	scanRunRowFn = func(ctx context.Context, kind, runID string) (string, string, error) {
		return "cancelled", "11111111-2222-3333-4444-555555555555", nil
	}

	ctx, end := BeginScanRun("subfinder", "aaaaaaaa-1111-2222-3333-444444444444")
	defer end()

	if ctx.Err() == nil {
		t.Fatal("expected context to be born cancelled when row is already cancelled")
	}
	if !errors.Is(context.Cause(ctx), ErrCancelledByOperator) {
		t.Fatalf("context.Cause = %v, want ErrCancelledByOperator", context.Cause(ctx))
	}
	if !ScanRunCancelled(ctx) {
		t.Fatal("ScanRunCancelled(ctx) = false, want true")
	}
}

func TestCancelScanRunCancelsContextWithCause(t *testing.T) {
	orig := scanRunRowFn
	defer func() { scanRunRowFn = orig }()
	scanRunRowFn = func(ctx context.Context, kind, runID string) (string, string, error) {
		return "running", "11111111-2222-3333-4444-555555555555", nil
	}

	const runID = "bbbbbbbb-1111-2222-3333-444444444444"
	ctx, end := BeginScanRun("katana_url", runID)
	defer end()

	cause := &StopCause{By: "agent", UserID: "user-1"}
	if !CancelScanRun(runID, cause) {
		t.Fatal("CancelScanRun returned false for live run")
	}
	if ctx.Err() == nil {
		t.Fatal("expected ctx to be cancelled")
	}
	if !ScanRunCancelled(ctx) {
		t.Fatal("ScanRunCancelled(ctx) = false, want true")
	}
	got, ok := ScanStopCauseOf(ctx)
	if !ok || got.By != "agent" || got.UserID != "user-1" {
		t.Fatalf("ScanStopCauseOf = (%+v, %v), want By=agent UserID=user-1", got, ok)
	}
	// Second cancel is harmless.
	_ = CancelScanRun(runID, &StopCause{By: "user", UserID: "user-2"})
	got2, _ := ScanStopCauseOf(ctx)
	if got2.By != "agent" {
		t.Fatalf("second cancel overwrote cause to %+v", got2)
	}
}

func TestRunWithTimeLimitEndsAsALimitStop(t *testing.T) {
	// Case 1: timer expires -> limit stop, ScanRunCancelled is false.
	parent := context.Background()
	limitCtx, cancel := RunWithTimeLimit(parent, 25*time.Millisecond)
	defer cancel()

	<-limitCtx.Done()
	sc, ok := ScanStopCauseOf(limitCtx)
	if !ok {
		t.Fatal("expected StopCause on expired RunWithTimeLimit context")
	}
	if sc.By != "limit" || sc.Reason != "run_time_limit" {
		t.Fatalf("StopCause = %+v, want By=limit Reason=run_time_limit", sc)
	}
	if ScanRunCancelled(limitCtx) {
		t.Fatal("ScanRunCancelled must be false for a limit stop")
	}

	// Case 2: parent cancelled by user before timer expires -> reports user.
	userCtx, userCancel := context.WithCancelCause(context.Background())
	runCtx, runCancel := RunWithTimeLimit(userCtx, 5*time.Second)
	defer runCancel()

	userCancel(&StopCause{By: "user", UserID: "u-1"})
	<-runCtx.Done()
	sc2, ok2 := ScanStopCauseOf(runCtx)
	if !ok2 || sc2.By != "user" {
		t.Fatalf("parent user cancel StopCause = (%+v, %v), want By=user", sc2, ok2)
	}
	if !ScanRunCancelled(runCtx) {
		t.Fatal("ScanRunCancelled must be true for parent user cancel")
	}
}

func TestScanRunsAreReferenceCounted(t *testing.T) {
	orig := scanRunRowFn
	defer func() { scanRunRowFn = orig }()
	scanRunRowFn = func(ctx context.Context, kind, runID string) (string, string, error) {
		return "running", "11111111-2222-3333-4444-555555555555", nil
	}

	const id = "cccccccc-1111-2222-3333-444444444444"
	_, end1 := BeginScanRun("cewl", id)
	_, end2 := BeginScanRun("cewl", id)

	done, ok := ScanRunDone(id)
	if !ok || !ScanRunAlive(id) {
		t.Fatal("expected run to read as alive")
	}
	end1()
	end1() // idempotent release must not decrement twice
	if !ScanRunAlive(id) {
		t.Fatal("run marked dead while second ref still alive")
	}
	select {
	case <-done:
		t.Fatal("done channel closed while second ref still alive")
	default:
	}

	end2()
	if ScanRunAlive(id) {
		t.Fatal("run still alive after last ref ended")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("done channel did not close after last ref ended")
	}
}

func TestCancelScanRunsForTargetOnlyTouchesThatTarget(t *testing.T) {
	orig := scanRunRowFn
	defer func() { scanRunRowFn = orig }()
	const targetA = "11111111-1111-1111-1111-111111111111"
	const targetB = "22222222-2222-2222-2222-222222222222"
	const runA = "dddddddd-1111-1111-1111-111111111111"
	const runB = "eeeeeeee-2222-2222-2222-222222222222"

	scanRunRowFn = func(ctx context.Context, kind, runID string) (string, string, error) {
		if runID == runA {
			return "running", targetA, nil
		}
		return "running", targetB, nil
	}

	ctxA, endA := BeginScanRun("subfinder", runA)
	defer endA()
	ctxB, endB := BeginScanRun("subfinder", runB)
	defer endB()

	n := CancelScanRunsForTarget(targetA, ErrTargetDeleted)
	if n != 1 {
		t.Fatalf("CancelScanRunsForTarget(targetA) = %d, want 1", n)
	}
	if ctxA.Err() == nil || !errors.Is(context.Cause(ctxA), ErrTargetDeleted) {
		t.Fatalf("targetA ctx not cancelled with ErrTargetDeleted: err=%v cause=%v", ctxA.Err(), context.Cause(ctxA))
	}
	if ctxB.Err() != nil {
		t.Fatalf("targetB ctx should not have been cancelled, got %v", ctxB.Err())
	}
	if n2 := CancelScanRunsForTarget(targetA, ErrTargetDeleted); n2 != 0 {
		t.Fatalf("second CancelScanRunsForTarget(targetA) = %d, want 0", n2)
	}
}

func TestStopWordsAreClosedCodes(t *testing.T) {
	allowed := map[string]bool{
		"run_time_limit":   true,
		"safety_limit":     true,
		"declined":         true,
		"approval_timeout": true,
	}
	re := regexp.MustCompile(`StopCause\{[^}]*Reason:\s*"([^"]+)"`)
	roots := []string{".", ".."}
	checked := 0
	for _, dir := range roots {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range re.FindAllStringSubmatch(string(src), -1) {
				checked++
				if !allowed[m[1]] {
					t.Errorf("%s: StopCause Reason %q is not in closed stop codes", f, m[1])
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected at least one StopCause Reason in server source")
	}
}
