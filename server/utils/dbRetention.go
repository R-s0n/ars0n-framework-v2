package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

// ToolOutputAgedOutNote replaces aged-out stdout/stderr blobs in discovery scan tables so
// discoveryOutputDiagnosis never mistakes an intentionally pruned run for a tool that printed nothing.
const ToolOutputAgedOutNote = "[output aged out by retention policy]"

// RetentionOptions controls database garbage collection and retention pruning.
type RetentionOptions struct {
	// BlobGracePeriod protects in-flight manual_crawl_captures writes (which insert blobs before
	// capture rows) from having brand-new blobs swept mid-batch. Default: 1 hour.
	BlobGracePeriod time.Duration `json:"-"`
	// TriageBodyRetentionDays removes triage_bodies rows for completed runs older than this many
	// days while marking triage_fidelity.body_state = 'dropped:aged_out'. Default: 30.
	TriageBodyRetentionDays int `json:"triage_body_retention_days"`
	// ToolOutputRetentionDays blanks bulky stdout/stderr on terminal discovery scan rows older
	// than this many days (leaving ToolOutputAgedOutNote in place). Default: 30.
	ToolOutputRetentionDays int `json:"tool_output_retention_days"`
	// ValidationQueueRetentionDays drops write-only endpoint_validation_queue rows belonging to
	// terminal validation scans older than this many days. Default: 1.
	ValidationQueueRetentionDays int `json:"validation_queue_retention_days"`
	// DryRun reports counts without mutating rows when true.
	DryRun bool `json:"dry_run"`
}

// DefaultRetentionOptions returns conservative production defaults that prevent unbounded disk
// growth while keeping a full month of forensic detail intact.
func DefaultRetentionOptions() RetentionOptions {
	return RetentionOptions{
		BlobGracePeriod:              time.Hour,
		TriageBodyRetentionDays:      30,
		ToolOutputRetentionDays:      30,
		ValidationQueueRetentionDays: 1,
	}
}

func normalizeRetentionOptions(opts RetentionOptions) RetentionOptions {
	def := DefaultRetentionOptions()
	if opts.BlobGracePeriod <= 0 {
		opts.BlobGracePeriod = def.BlobGracePeriod
	}
	if opts.TriageBodyRetentionDays <= 0 {
		opts.TriageBodyRetentionDays = def.TriageBodyRetentionDays
	}
	if opts.ToolOutputRetentionDays <= 0 {
		opts.ToolOutputRetentionDays = def.ToolOutputRetentionDays
	}
	if opts.ValidationQueueRetentionDays <= 0 {
		opts.ValidationQueueRetentionDays = def.ValidationQueueRetentionDays
	}
	return opts
}

// RetentionReport summarizes rows affected (or eligible in dry-run mode) by one retention sweep.
type RetentionReport struct {
	DryRun                      bool   `json:"dry_run"`
	OrphanCrawlBlobsRemoved     int64  `json:"orphan_crawl_blobs_removed"`
	TriageFidelityMarkedAgedOut int64  `json:"triage_fidelity_marked_aged_out"`
	TriageBodiesRemoved         int64  `json:"triage_bodies_removed"`
	ValidationQueueRowsRemoved  int64  `json:"validation_queue_rows_removed"`
	ToolOutputRowsPruned        int64  `json:"tool_output_rows_pruned"`
	Duration                    string `json:"duration"`
}

// buildOrphanCrawlBlobsSQL returns the query used to delete (or count) unreferenced rows in
// manual_crawl_body_blobs. Both response_body_sha256 and every value inside the storage_originals
// JSONB map are checked so pre-sanitizer originals are never falsely evicted, and a grace period
// on first_seen_at protects concurrent capture batches.
func buildOrphanCrawlBlobsSQL(dryRun bool) string {
	predicate := `
		WHERE b.first_seen_at < NOW() - ($1 * INTERVAL '1 second')
		  AND NOT EXISTS (
		      SELECT 1 FROM manual_crawl_captures c
		      WHERE c.response_body_sha256 = b.sha256
		  )
		  AND NOT EXISTS (
		      SELECT 1 FROM manual_crawl_captures c,
		           LATERAL jsonb_each_text(COALESCE(c.storage_originals, '{}'::jsonb)) kv
		      WHERE kv.value = b.sha256
		  )`
	if dryRun {
		return `SELECT COUNT(*) FROM manual_crawl_body_blobs b` + predicate
	}
	return `DELETE FROM manual_crawl_body_blobs b` + predicate
}

// buildValidationQueuePruneSQL returns the query to remove write-only queue rows for terminal
// endpoint_validation_scans older than $1 days.
func buildValidationQueuePruneSQL(dryRun bool) string {
	predicate := `
		WHERE EXISTS (
			SELECT 1 FROM endpoint_validation_scans s
			WHERE s.scan_id = q.scan_id
			  AND s.status NOT IN ('pending', 'running')
			  AND s.created_at < NOW() - ($1 * INTERVAL '1 day')
		)`
	if dryRun {
		return `SELECT COUNT(*) FROM endpoint_validation_queue q` + predicate
	}
	return `DELETE FROM endpoint_validation_queue q` + predicate
}

// buildToolOutputPruneSQL returns the per-table retention query for one discovery scan table from
// discoveryToolOutputSources. Table names come strictly from the compile-time allowlist.
func buildToolOutputPruneSQL(table string, dryRun bool) (string, error) {
	qt, err := quoteIdent(table)
	if err != nil {
		return "", err
	}
	predicate := `
		WHERE status NOT IN ('pending', 'running')
		  AND created_at < NOW() - ($1 * INTERVAL '1 day')
		  AND (
		      (COALESCE(stdout, '') <> '' AND stdout <> $2 AND length(stdout) > 256)
		      OR
		      (COALESCE(stderr, '') <> '' AND stderr <> $2 AND length(stderr) > 256)
		  )`
	if dryRun {
		return fmt.Sprintf(`SELECT COUNT(*) FROM %s`, qt) + predicate, nil
	}
	return fmt.Sprintf(`
		UPDATE %s
		SET stdout = CASE WHEN COALESCE(stdout, '') <> '' AND length(stdout) > 256 THEN $2 ELSE stdout END,
		    stderr = CASE WHEN COALESCE(stderr, '') <> '' AND length(stderr) > 256 THEN $2 ELSE stderr END`, qt) + predicate, nil
}

// RunDatabaseRetention executes orphan blob GC, aged triage body pruning (updating body_state in the
// same transaction), terminal validation queue cleanup, and old raw tool stdout/stderr pruning.
func RunDatabaseRetention(ctx context.Context, opts RetentionOptions) (RetentionReport, error) {
	if dbPool == nil {
		return RetentionReport{}, fmt.Errorf("database pool not initialized")
	}
	opts = normalizeRetentionOptions(opts)
	started := time.Now()
	report := RetentionReport{DryRun: opts.DryRun}

	// 1. Orphan manual_crawl_body_blobs GC.
	graceSeconds := int64(opts.BlobGracePeriod.Seconds())
	blobSQL := buildOrphanCrawlBlobsSQL(opts.DryRun)
	if opts.DryRun {
		if err := dbPool.QueryRow(ctx, blobSQL, graceSeconds).Scan(&report.OrphanCrawlBlobsRemoved); err != nil {
			return report, fmt.Errorf("count orphan crawl blobs: %w", err)
		}
	} else {
		tag, err := dbPool.Exec(ctx, blobSQL, graceSeconds)
		if err != nil {
			return report, fmt.Errorf("delete orphan crawl blobs: %w", err)
		}
		report.OrphanCrawlBlobsRemoved = tag.RowsAffected()
	}

	// 2. Aged triage_bodies pruning (transactional with triage_fidelity.body_state update).
	if err := pruneTriageBodies(ctx, opts, &report); err != nil {
		return report, err
	}

	// 3. Terminal endpoint_validation_queue cleanup.
	queueSQL := buildValidationQueuePruneSQL(opts.DryRun)
	if opts.DryRun {
		if err := dbPool.QueryRow(ctx, queueSQL, opts.ValidationQueueRetentionDays).Scan(&report.ValidationQueueRowsRemoved); err != nil {
			return report, fmt.Errorf("count validation queue rows: %w", err)
		}
	} else {
		tag, err := dbPool.Exec(ctx, queueSQL, opts.ValidationQueueRetentionDays)
		if err != nil {
			return report, fmt.Errorf("delete validation queue rows: %w", err)
		}
		report.ValidationQueueRowsRemoved = tag.RowsAffected()
	}

	// 4. Aged raw stdout/stderr pruning across all 37 discovery tool scan tables.
	seenTables := make(map[string]bool, len(discoveryToolOutputSources))
	for _, key := range DiscoveryToolOutputKeys() {
		tbl := discoveryToolOutputSources[key].Table
		if seenTables[tbl] {
			continue
		}
		seenTables[tbl] = true
		q, err := buildToolOutputPruneSQL(tbl, opts.DryRun)
		if err != nil {
			continue
		}
		if opts.DryRun {
			var n int64
			if err := dbPool.QueryRow(ctx, q, opts.ToolOutputRetentionDays, ToolOutputAgedOutNote).Scan(&n); err != nil {
				log.Printf("[RETENTION] dry-run skip %s: %v", tbl, err)
				continue
			}
			report.ToolOutputRowsPruned += n
		} else {
			tag, err := dbPool.Exec(ctx, q, opts.ToolOutputRetentionDays, ToolOutputAgedOutNote)
			if err != nil {
				log.Printf("[RETENTION] prune skip %s: %v", tbl, err)
				continue
			}
			report.ToolOutputRowsPruned += tag.RowsAffected()
		}
	}

	report.Duration = time.Since(started).Round(time.Millisecond).String()
	return report, nil
}

func pruneTriageBodies(ctx context.Context, opts RetentionOptions, report *RetentionReport) error {
	if opts.DryRun {
		if err := dbPool.QueryRow(ctx, `
			SELECT COUNT(*) FROM triage_bodies b
			JOIN triage_runs r ON r.id = b.run_id
			WHERE r.status NOT IN ('pending', 'running')
			  AND COALESCE(r.completed_at, r.created_at) < NOW() - ($1 * INTERVAL '1 day')`,
			opts.TriageBodyRetentionDays,
		).Scan(&report.TriageBodiesRemoved); err != nil {
			return fmt.Errorf("count aged triage bodies: %w", err)
		}
		if err := dbPool.QueryRow(ctx, `
			SELECT COUNT(*) FROM triage_fidelity f
			JOIN triage_runs r ON r.id = f.run_id
			WHERE f.body_state = 'stored'
			  AND r.status NOT IN ('pending', 'running')
			  AND COALESCE(r.completed_at, r.created_at) < NOW() - ($1 * INTERVAL '1 day')`,
			opts.TriageBodyRetentionDays,
		).Scan(&report.TriageFidelityMarkedAgedOut); err != nil {
			return fmt.Errorf("count aged triage fidelity rows: %w", err)
		}
		return nil
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin triage body retention tx: %w", err)
	}
	defer tx.Rollback(ctx)

	// Mark fidelity rows first so no stored row can ever dangle after its body row is deleted.
	fidTag, err := tx.Exec(ctx, `
		UPDATE triage_fidelity f
		SET body_state = 'dropped:aged_out'
		FROM triage_runs r
		WHERE r.id = f.run_id
		  AND f.body_state = 'stored'
		  AND r.status NOT IN ('pending', 'running')
		  AND COALESCE(r.completed_at, r.created_at) < NOW() - ($1 * INTERVAL '1 day')`,
		opts.TriageBodyRetentionDays,
	)
	if err != nil {
		return fmt.Errorf("mark aged triage fidelity rows: %w", err)
	}
	report.TriageFidelityMarkedAgedOut = fidTag.RowsAffected()

	bodyTag, err := tx.Exec(ctx, `
		DELETE FROM triage_bodies b
		USING triage_runs r
		WHERE r.id = b.run_id
		  AND r.status NOT IN ('pending', 'running')
		  AND COALESCE(r.completed_at, r.created_at) < NOW() - ($1 * INTERVAL '1 day')`,
		opts.TriageBodyRetentionDays,
	)
	if err != nil {
		return fmt.Errorf("delete aged triage bodies: %w", err)
	}
	report.TriageBodiesRemoved = bodyTag.RowsAffected()

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit triage body retention tx: %w", err)
	}
	return nil
}

// StartDatabaseRetentionLoop runs periodic background database retention and blob GC until ctx is
// cancelled. Waits initialDelay before the first run so startup stays fast and non-blocking.
func StartDatabaseRetentionLoop(ctx context.Context, initialDelay, interval time.Duration) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	if initialDelay <= 0 {
		initialDelay = 10 * time.Minute
	}
	go func() {
		timer := time.NewTimer(initialDelay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		runOnce := func() {
			runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			rep, err := RunDatabaseRetention(runCtx, DefaultRetentionOptions())
			if err != nil {
				log.Printf("[RETENTION] Sweep failed: %v", err)
				return
			}
			if rep.OrphanCrawlBlobsRemoved > 0 || rep.TriageBodiesRemoved > 0 ||
				rep.ValidationQueueRowsRemoved > 0 || rep.ToolOutputRowsPruned > 0 {
				log.Printf("[RETENTION] Pruned blobs=%d triage_bodies=%d (fidelity_marked=%d) validation_queue=%d tool_outputs=%d in %s",
					rep.OrphanCrawlBlobsRemoved, rep.TriageBodiesRemoved, rep.TriageFidelityMarkedAgedOut,
					rep.ValidationQueueRowsRemoved, rep.ToolOutputRowsPruned, rep.Duration)
			}
		}

		runOnce()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runOnce()
			}
		}
	}()
}

// HandleRunMaintenancePrune handles POST /api/maintenance/prune so operators or CLI tools can
// trigger an on-demand retention sweep (or dry-run preview).
func HandleRunMaintenancePrune(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	opts := DefaultRetentionOptions()
	if r.Body != nil {
		var req RetentionOptions
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err == nil {
			opts.DryRun = req.DryRun
			if req.TriageBodyRetentionDays > 0 {
				opts.TriageBodyRetentionDays = req.TriageBodyRetentionDays
			}
			if req.ToolOutputRetentionDays > 0 {
				opts.ToolOutputRetentionDays = req.ToolOutputRetentionDays
			}
			if req.ValidationQueueRetentionDays > 0 {
				opts.ValidationQueueRetentionDays = req.ValidationQueueRetentionDays
			}
		}
	}

	report, err := RunDatabaseRetention(r.Context(), opts)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "retention_failed", err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(report)
}
