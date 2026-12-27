package main

import (
	"context"
	"fmt"
	"log"

	"ars0n-framework-v2-server/migrations"
	"ars0n-framework-v2-server/utils"
)

func createTables() {
	summary, err := migrations.Apply(context.Background(), dbPool)
	if err != nil {
		log.Fatalf("[ERROR] Failed to apply database migrations: %v", err)
	}
	if len(summary.NewlyApplied) > 0 {
		log.Printf("[INFO] Database migrations up to date (%d already applied, newly applied: %v)",
			summary.AlreadyApplied, summary.NewlyApplied)
	} else {
		log.Printf("[INFO] Database migrations up to date (%d applied, 0 pending)", summary.AlreadyApplied)
	}

	// The list comes first: once the rows are marked, nothing tells which tools may still be running.
	leftovers := utils.LeftoverRuns(context.Background())
	resolveInterruptedScansOnStartup(context.Background())
	utils.StopLeftoverRuns(leftovers)
}

// resolveInterruptedScansOnStartup resolves orphaned in-flight scans left behind by a previous
// process crash or restart using non-destructive UPDATEs (instead of DELETE) so scan history is
// preserved and no table remains permanently wedged in 'pending' or 'running'.
//
// Auto-scan sessions are intentionally left untouched here because ResumeInterruptedAutoScans
// (utils/autoScanResume.go) resumes them right after createTables completes.
func resolveInterruptedScansOnStartup(ctx context.Context) {
	const interruptedMsg = "Scan was interrupted by a server restart and automatically failed on startup."
	// Tables with specialized status semantics handled explicitly below (or resumed by ResumeInterruptedAutoScans).
	specializedTables := map[string]bool{
		"auto_scan_sessions":           true,
		"metadata_scans":               true,
		"vector_scans":                 true,
		"endpoint_validation_scans":    true,
		"endpoint_investigation_scans": true,
		"endpoint_scan_runs":           true,
		"flow_detection_runs":          true,
		"triage_runs":                  true,
		"session_refresh_runs":         true,
	}
	var totalResolved int64
	for _, kind := range utils.ScanKinds() {
		if kind.MemoryOnly || kind.Aggregate || kind.Table == "" || specializedTables[kind.Table] {
			continue
		}
		// The last two words are from builds that stored the phase of an IP/Port scan as its status.
		q := fmt.Sprintf(
			`UPDATE %s SET %s = 'error', %s = $1 WHERE %s IN ('pending', 'queued', 'starting', 'running', 'processing', 'discovering_ips', 'port_scanning')`,
			kind.Table, kind.StatusColName(), kind.ErrorColName(), kind.StatusColName(),
		)
		if tag, err := dbPool.Exec(ctx, q, interruptedMsg); err != nil {
			log.Printf("[WARN] Failed to resolve stuck %s rows on startup: %v", kind.Table, err)
		} else {
			totalResolved += tag.RowsAffected()
		}
	}

	// Metadata scans are cancelled cooperatively: CancelMetaDataScan only sets cancel_requested=true
	// and the running goroutine flips the status to 'cancelled' at its next checkpoint. On startup
	// there is no goroutine left to finish them, so resolve both pending and running rows cleanly.
	cancelStuckMetaDataScansQuery := `
		UPDATE metadata_scans
		SET status = 'cancelled',
			error = 'Scan was interrupted by a server restart and automatically cancelled on startup.'
		WHERE status IN ('pending', 'running');`
	if tag, err := dbPool.Exec(ctx, cancelStuckMetaDataScansQuery); err != nil {
		log.Printf("[WARN] Failed to cancel stuck metadata scans on startup: %v", err)
	} else if n := tag.RowsAffected(); n > 0 {
		totalResolved += n
		log.Printf("[INFO] Cancelled %d stuck metadata scan(s) left in 'pending'/'running' after a restart", n)
	}

	// Tables with specialized status semantics.
	resolveSpecializedStuckScansQuery := `
		UPDATE fuzz_step_runs SET status = 'error',
			detail = 'Step was interrupted by a server restart and automatically failed on startup.'
		WHERE status IN ('pending','running');
		UPDATE vector_scans SET status = 'error',
			error = 'UNTESTED: this scan was interrupted by a server restart, so the vectors it had '
				|| 'not reached were never sent. Their results are unknown, not clean. Re-run it.'
		WHERE status IN ('pending','running');
		UPDATE vector_scan_vectors SET status = 'skipped',
			reason = 'UNTESTED: the scan was interrupted by a server restart before this vector was '
				|| 'sent.'
		WHERE status NOT IN ('skipped','findings','error','clean','control-reused');
		UPDATE endpoint_validation_scans SET status = 'error',
			error = 'Validation was interrupted by a server restart. The endpoints it had not reached '
				|| 'were never checked, so their verdicts are unknown rather than clean. Re-run it.'
		WHERE status IN ('pending','running');
		UPDATE endpoint_investigation_scans SET status = 'error',
			error = 'Investigation was interrupted by a server restart and did not finish. Re-run it.'
		WHERE status IN ('pending','running');
		UPDATE endpoint_scan_runs SET status = 'error',
			error = 'The endpoint scan was interrupted by a server restart and did not finish. Re-run it.'
		WHERE status IN ('pending','running');
		UPDATE flow_detection_runs SET status = 'error',
			abort_reason = COALESCE(NULLIF(abort_reason, ''), 'interrupted_by_restart'),
			last_error = 'Flow detection was interrupted by a server restart and automatically failed on startup.',
			completed_at = COALESCE(completed_at, NOW()),
			updated_at = NOW()
		WHERE status IN ('pending','running','cancelling');
		UPDATE triage_runs SET status = 'error',
			error = 'UNTESTED: triage run was interrupted by a server restart and did not finish. Re-run it.',
			completed_at = COALESCE(completed_at, NOW())
		WHERE status IN ('pending','running');
		UPDATE session_refresh_runs SET status = 'error',
			outcome_status = 'interrupted',
			outcome_detail = 'Session refresh was interrupted by a server restart.',
			updated_at = NOW()
		WHERE status IN ('pending','running');`
	if _, err := dbPool.Exec(ctx, resolveSpecializedStuckScansQuery); err != nil {
		log.Printf("[WARN] Failed to resolve specialized stuck scans on startup: %v", err)
	} else {
		log.Printf("[INFO] Resolved stuck in-flight scan rows left running after a restart (%d standard rows updated)", totalResolved)
	}
}
