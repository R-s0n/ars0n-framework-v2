package utils

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// limitTestScan seeds one target on a local server, with n endpoints below prefix and a pending run.
func limitTestScan(t *testing.T, ctx context.Context, prefix string, n int, handler http.HandlerFunc) (targetID, runID string) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	targetID = triageTestTarget(t, ctx)
	if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET scope_target = $2 WHERE id = $1`, targetID, srv.URL); err != nil {
		t.Fatalf("point target at test server: %v", err)
	}
	for i := 0; i < n; i++ {
		path := fmt.Sprintf("%s%d", prefix, i)
		if _, err := dbPool.Exec(ctx, `
			INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, domain, path, method)
			VALUES ($1, $2, $2, '127.0.0.1', $3, 'GET')`, targetID, srv.URL+path, path); err != nil {
			t.Fatalf("insert endpoint: %v", err)
		}
	}
	runID = uuid.New().String()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO endpoint_scan_runs (run_id, scope_target_id, status, phase, total_endpoints)
		VALUES ($1, $2, 'pending', 'pending', $3)`, runID, targetID, n); err != nil {
		t.Fatalf("insert run: %v", err)
	}
	return targetID, runID
}

func limitTestServer(prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, prefix) && r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(prefix, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"path":%q,"items":[1,2,3]}`, r.URL.Path)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><title>Page</title><p>This is %s</p></html>", r.URL.Path)
	}
}

func limitTestProbe(rps float64) ProbeContext {
	return ProbeContext{SafeRPS: rps, RateConfidence: "measured", SafeConcurrency: 4, SizeTolerance: 256, ConfiguredCanonical: true}
}

type limitTestOutcome struct {
	status, note, validation, investigation, stoppedBy, stopReason string
}

func readLimitTestOutcome(t *testing.T, ctx context.Context, runID string) limitTestOutcome {
	t.Helper()
	var o limitTestOutcome
	if err := dbPool.QueryRow(ctx, `
		SELECT r.status, COALESCE(r.note, ''), COALESCE(v.status, ''), COALESCE(i.status, ''),
		       COALESCE(m.stopped_by, ''), COALESCE(m.stop_reason, '')
		FROM endpoint_scan_runs r
		LEFT JOIN endpoint_validation_scans v ON v.scan_id = r.validation_scan_id
		LEFT JOIN endpoint_investigation_scans i ON i.scan_id = r.investigation_scan_id
		LEFT JOIN scan_run_meta m ON m.kind = 'endpoint_scan' AND m.run_id = r.run_id::text
		WHERE r.run_id = $1`, runID).Scan(&o.status, &o.note, &o.validation, &o.investigation,
		&o.stoppedBy, &o.stopReason); err != nil {
		t.Fatalf("read run: %v", err)
	}
	return o
}

func setLimit(t *testing.T, limit *time.Duration, d time.Duration) {
	prev := *limit
	*limit = d
	t.Cleanup(func() { *limit = prev })
}

func TestEndpointScanInvestigatesAfterTheValidationTimeLimit(t *testing.T) {
	ctx := triageTestDB(t)
	setLimit(t, &validationTimeLimit, 3*time.Second)
	targetID, runID := limitTestScan(t, ctx, "/page/", 120, limitTestServer("/page/"))
	executeEndpointScan(runID, targetID, limitTestProbe(30), 120)

	o := readLimitTestOutcome(t, ctx, runID)
	if o.validation != "cancelled" {
		t.Fatalf("validation = %q, want it stopped by its time limit", o.validation)
	}
	if o.investigation != "success" || o.status != "partial" {
		t.Fatalf("run = %+v, want a finished investigation and a partial run", o)
	}
}

func TestEndpointScanUserCancelAndSafetyStopStillEndTheRun(t *testing.T) {
	ctx := triageTestDB(t)

	t.Run("user cancel", func(t *testing.T) {
		targetID, runID := limitTestScan(t, ctx, "/page/", 120, limitTestServer("/page/"))
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			executeEndpointScan(runID, targetID, limitTestProbe(30), 120)
		}()
		time.Sleep(2 * time.Second)
		if _, _, err := CancelScan(ctx, nil, "endpoint_scan", runID, "", CancelOptions{Stop: &StopCause{By: "user"}}); err != nil {
			t.Fatal(err)
		}
		<-ended
		if o := readLimitTestOutcome(t, ctx, runID); o.status != "aborted" || o.investigation != "" || o.stoppedBy != "user" {
			t.Fatalf("run = %+v, want it ended without an investigation", o)
		}
	})

	t.Run("safety stop", func(t *testing.T) {
		ok := limitTestServer("/page/")
		targetID, runID := limitTestScan(t, ctx, "/page/", 120, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/page/") {
				panic(http.ErrAbortHandler) // the connection closes without an answer
			}
			ok(w, r)
		})
		executeEndpointScan(runID, targetID, limitTestProbe(200), 120)
		if o := readLimitTestOutcome(t, ctx, runID); o.status != "aborted" || o.investigation != "" || o.stopReason != "safety_limit" {
			t.Fatalf("run = %+v, want it ended without an investigation", o)
		}
	})
}

func TestEndpointScanReportsTheInvestigationTimeLimit(t *testing.T) {
	ctx := triageTestDB(t)
	setLimit(t, &tier1TimeLimit, 300*time.Millisecond)
	targetID, runID := limitTestScan(t, ctx, "/api/v1/items/", 4, limitTestServer("/api/v1/items/"))

	executeEndpointScan(runID, targetID, limitTestProbe(200), 4)

	o := readLimitTestOutcome(t, ctx, runID)
	if o.investigation != "cancelled" {
		t.Fatalf("investigation = %q, want it stopped by its time limit", o.investigation)
	}
	if o.status != "aborted" || o.stoppedBy != "limit" || o.stopReason != "run_time_limit" {
		t.Fatalf("run = %+v, want a stop recorded for the time limit", o)
	}
	if !strings.Contains(o.note, "45-minute limit") || strings.Contains(o.note, "cancelled by the operator") {
		t.Fatalf("note = %q", o.note)
	}

	results := func() string {
		rec := httptest.NewRecorder()
		GetEndpointInvestigationResults(rec, mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/", nil),
			map[string]string{"scope_target_id": targetID}))
		return rec.Body.String()
	}
	complete := results()
	if strings.Count(complete, "/api/v1/items/") < 4 {
		t.Fatalf("results route does not return the complete investigation: %.300s", complete)
	}

	// A newer run that was stopped halfway does not replace it.
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO endpoint_investigation_scans (scan_id, scope_target_id, status, total_endpoints, processed_endpoints, result, created_at)
		VALUES ($1, $2, 'cancelled', 4, 1, '[]', NOW() + INTERVAL '1 minute')`, uuid.New().String(), targetID); err != nil {
		t.Fatal(err)
	}
	if results() != complete {
		t.Fatal("a run stopped halfway replaced the complete results")
	}
}
