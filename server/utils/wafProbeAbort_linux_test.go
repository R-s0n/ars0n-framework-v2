//go:build linux

package utils

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// fakeDockerForProbe is a docker client that runs its command on this machine. The probe it starts is
// a separate process, as in the container: killing the client does not stop it, and only the client
// carries its output. PROBE_MODE picks what the probe does on SIGTERM, or that no process is found.
const fakeDockerForProbe = `#!/bin/sh
dir=$(dirname "$0")
shift
tag=
while :; do
  case "$1" in
    -i) shift ;;
    -e) tag=$2; shift 2 ;;
    *) break ;;
  esac
done
shift
case "$1" in
  python)
    env "$tag" sh "$dir/probe.sh" "$dir/started-${tag#*=}" >"$dir/out.$$" 2>/dev/null </dev/null &
    wait
    [ "$PROBE_MODE" = slow ] && { : >"$dir/ended"; sleep 1.5; }
    cat "$dir/out.$$"
    ;;
  sh)
    if [ "$PROBE_MODE" = none ]; then echo 0; else exec "$@"; fi
    ;;
  cat)
    printf '%s' '{"scan_id":"x","partial":true,"results":{"baseline":{}},"budget":{"requests_sent":3}}'
    ;;
esac
`

const fakeProbe = `if [ "$PROBE_MODE" = deaf ]; then
  trap '' TERM
elif [ "$PROBE_MODE" = silent ]; then
  trap 'exit 1' TERM
else
  trap 'trap "" TERM; sleep 0.6; printf "%s" "{\"run\":{\"status\":\"aborted\"},\"verdict\":{\"posture\":\"waf\"},\"findings\":[1],\"recommendations\":{},\"budget\":{\"requests_sent\":41,\"trips_used\":0}}"; exit 0' TERM
fi
: >"$1"
i=0
while [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
`

func fakeProbeDocker(t *testing.T, mode string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"docker": fakeDockerForProbe, "probe.sh": fakeProbe} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PROBE_MODE", mode)
	return dir
}

func insertProbeRow(t *testing.T, ctx context.Context, targetID, runID string) string {
	t.Helper()
	id := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO waf_probe_scans (scan_id, url, status, scope_target_id, run_id)
		VALUES ($1, 'https://triage-store-test.invalid/', 'pending', $2, NULLIF($3, '')::uuid)`,
		id, targetID, runID); err != nil {
		t.Fatalf("insert probe row: %v", err)
	}
	return id
}

// startProbe runs one probe and returns once its process can be signalled.
func startProbe(t *testing.T, dir, scanID, targetID string) <-chan struct{} {
	t.Helper()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		ExecuteAndParseWAFProbeScan(scanID, "https://triage-store-test.invalid/", targetID, []byte(`{}`))
	}()
	t.Cleanup(func() { <-ended }) // a failed test must not close the database under its runner
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(dir, "started-"+scanID)); err == nil {
			return ended
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the probe did not start")
	return nil
}

func waitProbeEnd(t *testing.T, ended <-chan struct{}, limit time.Duration) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(limit):
		t.Fatalf("the runner was still alive %s after the abort", limit)
	}
	// The goroutine that waits for the runner ends with it.
	for i := 0; i < 40; i++ {
		buf := make([]byte, 1<<20)
		if !strings.Contains(string(buf[:runtime.Stack(buf, true)]), "stopWAFProbeRunner") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("a goroutine still waits for a runner that has ended")
}

func probeRow(t *testing.T, ctx context.Context, scanID string) (status, result string, requests int) {
	t.Helper()
	if err := dbPool.QueryRow(ctx, `
		SELECT status, COALESCE(result, ''), COALESCE(requests_sent, 0) FROM waf_probe_scans WHERE scan_id = $1`,
		scanID).Scan(&status, &result, &requests); err != nil {
		t.Fatalf("read probe row: %v", err)
	}
	return status, result, requests
}

func probeRoute(t *testing.T, h http.HandlerFunc, name, id string) map[string]interface{} {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/", nil), map[string]string{name: id}))
	out := map[string]interface{}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("answer %d %q: %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func TestWAFProbeAbortKeepsTheFullDocument(t *testing.T) {
	ctx := triageTestDB(t)
	targetID := triageTestTarget(t, ctx)
	dir := fakeProbeDocker(t, "answer")
	scanID := insertProbeRow(t, ctx, targetID, "")
	ended := startProbe(t, dir, scanID, targetID)

	res, code, err := CancelScan(ctx, nil, "waf_probe", scanID, "", CancelOptions{Stop: &StopCause{By: "user"}})
	if err != nil || code != http.StatusOK {
		t.Fatalf("cancel = (%d, %v)", code, err)
	}
	if !res.Cancelled || res.State != "cancelling" || !res.RunnerStillAlive || res.KilledProcesses == 0 {
		t.Fatalf("the reply must come before the probe has ended, got %+v", res)
	}
	if got := probeRoute(t, GetWAFProbeScanStatus, "scan_id", scanID)["status"]; got != "running" {
		t.Fatalf("status route = %v before the document is stored, want running", got)
	}

	again, _, err := CancelScan(ctx, nil, "waf_probe", scanID, "", CancelOptions{Stop: &StopCause{By: "agent"}})
	if err != nil || !again.Cancelled || again.AlreadyFinished || again.State != "cancelling" || again.StoppedBy != "user" {
		t.Fatalf("second cancel = (%+v, %v)", again, err)
	}

	waitProbeEnd(t, ended, 5*time.Second)
	status, result, requests := probeRow(t, ctx, scanID)
	if status != "aborted" || !strings.Contains(result, `"verdict"`) || !strings.Contains(result, `"findings"`) || requests != 41 {
		t.Fatalf("stored (%s, %d requests, %s), want the full document", status, requests, result)
	}
	if got := probeRoute(t, GetWAFProbeScanStatus, "scan_id", scanID)["status"]; got != "aborted" {
		t.Fatalf("status route = %v after the end, want aborted", got)
	}
	last, _, err := CancelScan(ctx, nil, "waf_probe", scanID, "", CancelOptions{})
	if err != nil || !last.Cancelled || last.State != "cancelled" || last.RunnerStillAlive {
		t.Fatalf("cancel after the end = (%+v, %v)", last, err)
	}
}

func TestWAFProbeBatchAbortKeepsTheFullDocument(t *testing.T) {
	ctx := triageTestDB(t)
	targetID := triageTestTarget(t, ctx)
	dir := fakeProbeDocker(t, "answer")
	runID := uuid.New().String()
	first := insertProbeRow(t, ctx, targetID, runID)
	queued := insertProbeRow(t, ctx, targetID, runID)
	ended := startProbe(t, dir, first, targetID)

	res, code, err := CancelScan(ctx, nil, "waf_probe_run", runID, "", CancelOptions{Stop: &StopCause{By: "user"}})
	if err != nil || code != http.StatusOK || !res.Cancelled || res.State != "cancelling" || !res.RunnerStillAlive {
		t.Fatalf("cancel = (%+v, %d, %v)", res, code, err)
	}
	if got := probeRoute(t, GetWAFProbeRunResults, "run_id", runID)["in_progress"]; got != true {
		t.Fatalf("in_progress = %v before the document is stored, want true", got)
	}
	again, _, err := CancelScan(ctx, nil, "waf_probe_run", runID, "", CancelOptions{})
	if err != nil || !again.Cancelled || again.AlreadyFinished {
		t.Fatalf("second cancel = (%+v, %v)", again, err)
	}

	waitProbeEnd(t, ended, 5*time.Second)
	if status, result, _ := probeRow(t, ctx, first); status != "aborted" || !strings.Contains(result, `"verdict"`) {
		t.Fatalf("stored (%s, %s), want the full document", status, result)
	}
	// The queued probe never starts.
	ExecuteAndParseWAFProbeScan(queued, "https://triage-store-test.invalid/", targetID, []byte(`{}`))
	if status, result, _ := probeRow(t, ctx, queued); status != "aborted" || result != "" {
		t.Fatalf("queued probe = (%s, %q), want aborted without a result", status, result)
	}
	if got := probeRoute(t, GetWAFProbeRunResults, "run_id", runID)["in_progress"]; got != false {
		t.Fatalf("in_progress = %v after the end, want false", got)
	}
}

func TestWAFProbeAbortEndsAtOnceWhenNothingWasSignalled(t *testing.T) {
	ctx := triageTestDB(t)
	targetID := triageTestTarget(t, ctx)
	dir := fakeProbeDocker(t, "none")
	scanID := insertProbeRow(t, ctx, targetID, "")
	ended := startProbe(t, dir, scanID, targetID)

	if _, _, err := CancelScan(ctx, nil, "waf_probe", scanID, "", CancelOptions{Stop: &StopCause{By: "user"}}); err != nil {
		t.Fatal(err)
	}
	waitProbeEnd(t, ended, 3*time.Second)
	if status, result, _ := probeRow(t, ctx, scanID); status != "aborted" || !strings.Contains(result, "operator_kill") {
		t.Fatalf("stored (%s, %s), want the checkpoint marked as stopped by the operator", status, result)
	}
}

// A probe can die on the signal without a document, long before the abort stops waiting for one.
func TestWAFProbeAbortKeepsTheCheckpointOfAProbeThatDiesSilently(t *testing.T) {
	ctx := triageTestDB(t)
	targetID := triageTestTarget(t, ctx)
	dir := fakeProbeDocker(t, "silent")
	scanID := insertProbeRow(t, ctx, targetID, "")
	ended := startProbe(t, dir, scanID, targetID)

	res, _, err := CancelScan(ctx, nil, "waf_probe", scanID, "", CancelOptions{Stop: &StopCause{By: "user"}})
	if err != nil || res.KilledProcesses == 0 {
		t.Fatalf("cancel = (%+v, %v)", res, err)
	}
	waitProbeEnd(t, ended, 5*time.Second)
	if status, result, requests := probeRow(t, ctx, scanID); status != "aborted" || !strings.Contains(result, "operator_kill") || requests != 3 {
		t.Fatalf("stored (%s, %d requests, %q), want the checkpoint", status, requests, result)
	}
}

func TestWAFProbeSecondCancelLeavesADocumentOnItsWayAlone(t *testing.T) {
	ctx := triageTestDB(t)
	targetID := triageTestTarget(t, ctx)
	dir := fakeProbeDocker(t, "slow")
	scanID := insertProbeRow(t, ctx, targetID, "")
	ended := startProbe(t, dir, scanID, targetID)

	if _, _, err := CancelScan(ctx, nil, "waf_probe", scanID, "", CancelOptions{Stop: &StopCause{By: "user"}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ { // the probe has ended, its document has not arrived
		if _, err := os.Stat(filepath.Join(dir, "ended")); err == nil {
			break
		}
		if i > 100 {
			t.Fatal("the probe did not end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	again, _, err := CancelScan(ctx, nil, "waf_probe", scanID, "", CancelOptions{})
	if err != nil || again.KilledProcesses != 0 || !again.RunnerStillAlive {
		t.Fatalf("second cancel = (%+v, %v)", again, err)
	}
	waitProbeEnd(t, ended, 5*time.Second)
	if status, result, _ := probeRow(t, ctx, scanID); status != "aborted" || !strings.Contains(result, `"verdict"`) {
		t.Fatalf("stored (%s, %q), want the full document", status, result)
	}
}

func TestWAFProbeCancelledBeforeItStartsSendsNothing(t *testing.T) {
	ctx := triageTestDB(t)
	targetID := triageTestTarget(t, ctx)
	dir := fakeProbeDocker(t, "answer")

	// The cancel marks the row after the runner has read it as pending and before it claims it.
	scanID := insertProbeRow(t, ctx, targetID, "")
	prev := scanRunRowFn
	scanRunRowFn = func(c context.Context, kind, id string) (string, string, error) {
		status, target, err := prev(c, kind, id)
		_, _ = dbPool.Exec(ctx, `UPDATE waf_probe_scans SET status = 'aborted' WHERE scan_id = $1`, id)
		return status, target, err
	}
	ExecuteAndParseWAFProbeScan(scanID, "https://triage-store-test.invalid/", targetID, []byte(`{}`))
	scanRunRowFn = prev
	if _, err := os.Stat(filepath.Join(dir, "started-"+scanID)); err == nil {
		t.Fatal("a cancelled probe was started")
	}

	// A batch that moves to its next probe while the cancel runs: that probe has a runner already.
	runID := uuid.New().String()
	next := insertProbeRow(t, ctx, targetID, runID)
	runCtx, finish := BeginScanRun("waf_probe", next)
	defer finish()
	if _, _, err := CancelScan(ctx, nil, "waf_probe_run", runID, "", CancelOptions{Stop: &StopCause{By: "user"}}); err != nil {
		t.Fatal(err)
	}
	if runCtx.Err() == nil {
		t.Fatal("the batch's next probe was not stopped")
	}
}

func TestWAFProbeAbortStopsTheRunnerAfterTheGracePeriod(t *testing.T) {
	ctx := triageTestDB(t)
	targetID := triageTestTarget(t, ctx)
	prev := wafProbeAbortGrace
	wafProbeAbortGrace = 500 * time.Millisecond
	defer func() { wafProbeAbortGrace = prev }()
	dir := fakeProbeDocker(t, "deaf")
	scanID := insertProbeRow(t, ctx, targetID, "")
	ended := startProbe(t, dir, scanID, targetID)

	res, _, err := CancelScan(ctx, nil, "waf_probe", scanID, "", CancelOptions{Stop: &StopCause{By: "user"}})
	if err != nil || !res.RunnerStillAlive {
		t.Fatalf("cancel = (%+v, %v)", res, err)
	}
	waitProbeEnd(t, ended, 5*time.Second)
	if status, result, _ := probeRow(t, ctx, scanID); status != "aborted" || !strings.Contains(result, "operator_kill") {
		t.Fatalf("stored (%s, %s), want the checkpoint marked as stopped by the operator", status, result)
	}
}
