package utils

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// stopTestDatabase makes every query fail as it does while the database restarts, until start is called.
func stopTestDatabase(t *testing.T) (start func()) {
	t.Helper()
	down, err := pgxpool.New(context.Background(), "postgres://nobody:nothing@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
	if err != nil {
		t.Fatal(err)
	}
	up := dbPool
	dbPool = down
	started := false
	start = func() {
		if !started {
			started = true
			dbPool = up
			down.Close()
		}
	}
	t.Cleanup(start)
	return start
}

func shortOutageWaits(t *testing.T) {
	t.Helper()
	retry, grace, after := databaseRetryEvery, abandonedGrace, abandonedAfter
	databaseRetryEvery, abandonedGrace, abandonedAfter = 50*time.Millisecond, 100*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { databaseRetryEvery, abandonedGrace, abandonedAfter = retry, grace, after })
}

func insertScanRow(t *testing.T, ctx context.Context, table, targetID, status string) string {
	t.Helper()
	id := uuid.New().String()
	columns, values := "scan_id, scope_target_id, status", "$1, $2, $3"
	if table != "nuclei_scans" {
		columns, values = columns+", domain", values+", 'outage.test'"
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO `+table+` (`+columns+`) VALUES (`+values+`)`, id, targetID, status); err != nil {
		t.Fatalf("insert into %s: %v", table, err)
	}
	return id
}

// waitForStatus polls until a row has one of the statuses that end a scan, or the time is up.
func waitForStatus(t *testing.T, ctx context.Context, table, scanID string) (status, reason string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(error, '') FROM `+table+` WHERE scan_id = $1`, scanID).Scan(&status, &reason); err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		if isAutoScanStepFinished(status) {
			return status, reason
		}
	}
	return status, reason
}

func TestAScanThatEndsWhileTheDatabaseIsDownKeepsItsResult(t *testing.T) {
	ctx := wildcardTestDB(t)
	shortOutageWaits(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)
	scanID := insertScanRow(t, ctx, "httpx_scans", targetID, "pending")
	runCtx, end := BeginScanRun("httpx", scanID)

	start := stopTestDatabase(t)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		defer end()
		if ScanStopped(runCtx, "httpx", scanID) {
			t.Error("an outage was taken for a cancel")
		}
		UpdateHttpxScanStatus(scanID, "success", "the result", "", "httpx", "1s")
	}()
	time.Sleep(500 * time.Millisecond)
	start()
	<-ended

	var status, result string
	if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(result, '') FROM httpx_scans WHERE scan_id = $1`, scanID).Scan(&status, &result); err != nil {
		t.Fatal(err)
	}
	if status != "success" || result != "the result" {
		t.Errorf("after the outage the scan is %q with %q", status, result)
	}
}

func TestARowThatItsRunnerLeftOpenIsClosed(t *testing.T) {
	ctx := wildcardTestDB(t)
	shortOutageWaits(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)

	left := insertScanRow(t, ctx, "httpx_scans", targetID, "pending")
	_, end := BeginScanRun("httpx", left)
	end()
	if status, reason := waitForStatus(t, ctx, "httpx_scans", left); status != "error" || reason != abandonedScanText {
		t.Errorf("a row left open is %q, %q", status, reason)
	}

	stopped := insertScanRow(t, ctx, "metadata_scans", targetID, "running")
	_, end = BeginScanRun("metadata", stopped)
	if _, err := dbPool.Exec(ctx, `UPDATE metadata_scans SET cancel_requested = true WHERE scan_id = $1`, stopped); err != nil {
		t.Fatal(err)
	}
	end()
	if status, _ := waitForStatus(t, ctx, "metadata_scans", stopped); status != "cancelled" {
		t.Errorf("a row left open after a cancel is %q", status)
	}

	// Neither a scan that another runner took over nor one that is finished is touched.
	handedOn := insertScanRow(t, ctx, "httpx_scans", targetID, "running")
	_, end = BeginScanRun("httpx", handedOn)
	end()
	_, endSecond := BeginScanRun("httpx", handedOn)
	defer endSecond()
	done := insertScanRow(t, ctx, "httpx_scans", targetID, "success")
	_, end = BeginScanRun("httpx", done)
	end()
	time.Sleep(5 * abandonedGrace)
	for id, want := range map[string]string{handedOn: "running", done: "success"} {
		var status string
		if err := dbPool.QueryRow(ctx, `SELECT status FROM httpx_scans WHERE scan_id = $1`, id).Scan(&status); err != nil || status != want {
			t.Errorf("row = %q (%v), want %q", status, err, want)
		}
	}
}

// Every kind that has a run table must accept the statements that run after its last runner ended.
func TestEveryKindOfScanRowCanBeClosed(t *testing.T) {
	ctx := wildcardTestDB(t)
	for _, kind := range ScanKinds() {
		if err := closeAbandonedScanRow(ctx, kind, uuid.New().String()); err != nil {
			t.Errorf("%s: %v", kind.Key, err)
		}
		if err := storeFailureReason(ctx, kind, uuid.New().String()); err != nil {
			t.Errorf("%s: %v", kind.Key, err)
		}
	}
}

func TestAFailedRunSaysWhy(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)
	crash := "[INF] starting\nfatal error: newosproc\n\n" + strings.Repeat("goroutine 1 [running]:\n", 2000) + "rip    0x7f298164af63"
	for _, c := range []struct{ status, stored, stderr, want string }{
		{"error", "", "\x1b[34mbanner\x1b[0m\ncrt.sh returned status 502\n\n", "crt.sh returned status 502"},
		{"failed", "", crash, "fatal error: newosproc"},
		{"error", "", "refused with Bearer abcdefghijklmnop1234", "refused with Bearer [REDACTED]"},
		{"error", "The tool was not found.", "exit status 1", "The tool was not found."},
		{"error", "", " \n", ""},
		{"success", "", "3 sources did not answer", ""},
	} {
		id := insertScanRow(t, ctx, "ctl_scans", targetID, c.status)
		if _, err := dbPool.Exec(ctx, `UPDATE ctl_scans SET error = $2, stderr = $3 WHERE scan_id = $1`, id, c.stored, c.stderr); err != nil {
			t.Fatal(err)
		}
		_, end := BeginScanRun("ctl", id)
		end()
		kind, _ := ScanKindByKey("ctl")
		if err := storeFailureReason(ctx, kind, id); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := dbPool.QueryRow(ctx, `SELECT COALESCE(error, '') FROM ctl_scans WHERE scan_id = $1`, id).Scan(&got); err != nil || got != c.want {
			t.Errorf("%s run with %.40q says %q (%v), want %q", c.status, c.stderr, got, err, c.want)
		}
	}
}

func autoScanWithNucleiHook(t *testing.T, ctx context.Context, hook func(targetID string) string) autoScanStored {
	t.Helper()
	shortOutageWaits(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)
	if _, err := dbPool.Exec(ctx, `INSERT INTO target_urls (url, scope_target_id) VALUES ($1, $2)`, "https://a."+uuid.New().String()+".test", targetID); err != nil {
		t.Fatalf("insert target url: %v", err)
	}
	autoScanTestConfig(t, ctx, "nuclei")
	sessionID := autoScanTestSession(t, ctx, targetID)
	prev := AutoScanNucleiStep
	defer func() { AutoScanNucleiStep = prev }()
	AutoScanNucleiStep = func(string, string) (string, error) { return hook(targetID), nil }

	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	RunAutoScanSync(runCtx, sessionID, targetID, nil)
	return readAutoScan(t, ctx, sessionID)
}

func TestAutoScanGoesOnWhenNothingWorksOnAScanAnyMore(t *testing.T) {
	ctx := wildcardTestDB(t)
	got := autoScanWithNucleiHook(t, ctx, func(targetID string) string {
		return insertScanRow(t, ctx, "nuclei_scans", targetID, "running")
	})
	if got.status != "completed" || got.failed["nuclei"] != abandonedScanText {
		t.Errorf("session = %+v", got)
	}
}

func TestAutoScanGoesOnAfterAnOutage(t *testing.T) {
	ctx := wildcardTestDB(t)
	got := autoScanWithNucleiHook(t, ctx, func(string) string {
		time.AfterFunc(500*time.Millisecond, stopTestDatabase(t))
		return ""
	})
	if got.status != "completed" || strings.Join(got.stepsRun, ",") != "nuclei" {
		t.Errorf("session = %+v", got)
	}
}

func TestAPausedAutoScanStaysPausedDuringAnOutage(t *testing.T) {
	ctx := wildcardTestDB(t)
	shortOutageWaits(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)
	pauseAutoScanAtStep(targetID, "httpx")
	run := &autoScanRun{ctx: ctx, sessionID: uuid.New().String(), targetID: targetID}

	start := stopTestDatabase(t)
	resumed := make(chan bool, 1)
	go func() { resumed <- run.waitWhilePaused("httpx") }()
	select {
	case <-resumed:
		t.Fatal("the outage ended the pause")
	case <-time.After(6 * time.Second):
	}
	start()
	if _, err := dbPool.Exec(ctx, `UPDATE auto_scan_state SET is_paused = false WHERE scope_target_id = $1`, targetID); err != nil {
		t.Fatal(err)
	}
	select {
	case goOn := <-resumed:
		if !goOn {
			t.Error("the run ended instead of going on")
		}
	case <-time.After(10 * time.Second):
		t.Error("the run did not go on after the pause ended")
	}
}
