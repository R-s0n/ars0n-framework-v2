package main

import (
	"context"
	"fmt"
	"log"

	"ars0n-framework-v2-server/migrations"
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

	resolveInterruptedScansOnStartup(context.Background())
}

// resolveInterruptedScansOnStartup resolves orphaned in-flight scans left behind by a previous
// process crash or restart using non-destructive UPDATEs (instead of DELETE) so scan history is
// preserved and no table remains permanently wedged in 'pending' or 'running'.
//
// Auto-scan sessions are intentionally left untouched here because ResumeInterruptedAutoScans
// (utils/autoScanResume.go) resumes them right after createTables completes.
func resolveInterruptedScansOnStartup(ctx context.Context) {
	const interruptedMsg = "Scan was interrupted by a server restart and automatically failed on startup."
	errorStatusTables := []string{
		"amass_scans",
		"amass_intel_scans",
		"amass_enum_company_scans",
		"httpx_scans",
		"gau_scans",
		"sublist3r_scans",
		"assetfinder_scans",
		"ctl_scans",
		"ctl_company_scans",
		"subfinder_scans",
		"shuffledns_scans",
		"cewl_scans",
		"shufflednscustom_scans",
		"gospider_scans",
		"subdomainizer_scans",
		"nuclei_screenshots",
		"nuclei_scans",
		"securitytrails_company_scans",
		"github_recon_scans",
		"shodan_company_scans",
		"censys_company_scans",
		"metabigor_company_scans",
		"cloud_enum_scans",
		"katana_company_scans",
		"dnsx_company_scans",
		"investigate_scans",
		"katana_url_scans",
		"gospider_url_scans",
		"linkfinder_url_scans",
		"waybackurls_scans",
		"gau_url_scans",
		"ffuf_url_scans",
		"ffuf_scans",
		"waf_probe_scans",
		"x8_scans",
		"arjun_scans",
		"fuzz_runs",
		"vector_reflection_runs",
		"endpoint_consolidation_runs",
	}
	var totalResolved int64
	for _, tbl := range errorStatusTables {
		q := fmt.Sprintf(`UPDATE %s SET status = 'error', error = $1 WHERE status IN ('pending', 'running')`, tbl)
		if tag, err := dbPool.Exec(ctx, q, interruptedMsg); err != nil {
			log.Printf("[WARN] Failed to resolve stuck %s rows on startup: %v", tbl, err)
		} else {
			totalResolved += tag.RowsAffected()
		}
	}

	// Tables whose error column is named error_message rather than error.
	for _, tbl := range []string{"company_metadata_scans", "ip_port_scans"} {
		q := fmt.Sprintf(`UPDATE %s SET status = 'error', error_message = $1 WHERE status IN ('pending', 'running')`, tbl)
		if tag, err := dbPool.Exec(ctx, q, interruptedMsg); err != nil {
			log.Printf("[WARN] Failed to resolve stuck %s rows on startup: %v", tbl, err)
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
		WHERE status NOT IN ('skipped','findings','error','clean');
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
