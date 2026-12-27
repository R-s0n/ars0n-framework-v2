package utils

import (
	"context"
	"encoding/json"
	"errors"
	"log"

	"github.com/jackc/pgx/v5"
)

// State the orchestrator reads and writes. Kept beside the sequencer so the columns it depends on
// are visible in one place.

// autoScanRead reads one row for the sequencer, and waits for the database as long as it takes: a
// session that gave up on the first failed read could not store that it ended either.
func autoScanRead(ctx context.Context, query, id string, dest ...interface{}) error {
	return untilDatabaseAnswers(ctx, 0, func() error {
		return dbPool.QueryRow(ctx, query, id).Scan(dest...)
	})
}

// autoScanWrite is autoScanRead for a write.
func autoScanWrite(query string, args ...interface{}) error {
	return untilDatabaseAnswers(context.Background(), 0, func() error {
		_, err := dbPool.Exec(context.Background(), query, args...)
		return err
	})
}

// autoScanScopeTarget returns the scope_target string, e.g. "*.example.com".
func autoScanScopeTarget(ctx context.Context, targetID string) (string, error) {
	var scopeTarget string
	err := autoScanRead(ctx, `SELECT scope_target FROM scope_targets WHERE id = $1`, targetID, &scopeTarget)
	return scopeTarget, err
}

func autoScanCount(ctx context.Context, query, targetID string) (int, error) {
	var n int
	err := autoScanRead(ctx, query, targetID, &n)
	return n, err
}

// loadAutoScanConfigValues reads the singleton config row.
//
// It is a GLOBAL singleton with no scope_target_id (database.go:101), so two targets share one set
// of caps. That is pre-existing and deliberately not changed here: making it per target would alter
// what the caps mean on every existing installation. The single-flight guard means only one run
// reads it at a time, which is the case that mattered.
func loadAutoScanConfigValues() (autoScanConfigValues, error) {
	var cfg autoScanConfigValues
	err := dbPool.QueryRow(context.Background(), `
		SELECT row_to_json(c) FROM (
			SELECT amass, sublist3r, assetfinder, gau, ctl, subfinder,
			       consolidate_httpx_round1, shuffledns, cewl, consolidate_httpx_round2,
			       gospider, subdomainizer, consolidate_httpx_round3,
			       nuclei_screenshot, metadata, nuclei,
			       max_consolidated_subdomains AS "maxConsolidatedSubdomains",
			       max_live_web_servers AS "maxLiveWebServers"
			FROM auto_scan_config LIMIT 1
		) c`).Scan(&cfg)
	return cfg, err
}

// CurrentAutoScanConfig is the stored Auto scan configuration in the shape the client reads. A
// session started without a config_snapshot stores this one, which is what the run really uses.
func CurrentAutoScanConfig() (interface{}, error) {
	return loadAutoScanConfigValues()
}

// setAutoScanStep records where the sequence is. It leaves the pause and cancel flags alone: they
// belong to the operator, and one of them may have been set a moment ago.
func setAutoScanStep(targetID, step string) {
	err := autoScanWrite(`
		INSERT INTO auto_scan_state (scope_target_id, current_step, is_paused, is_cancelled, updated_at)
		VALUES ($1, $2, false, false, NOW())
		ON CONFLICT (scope_target_id) DO UPDATE
		SET current_step = EXCLUDED.current_step,
		    updated_at = NOW()`, targetID, step)
	if err != nil {
		log.Printf("[AUTO-SCAN] could not write state for %s: %v", targetID, err)
	}
}

// pauseAutoScanAtStep holds the run at a step because a cap was passed.
func pauseAutoScanAtStep(targetID, step string) {
	setAutoScanStep(targetID, step)
	if err := autoScanWrite(
		`UPDATE auto_scan_state SET is_paused = true, updated_at = NOW() WHERE scope_target_id = $1`, targetID); err != nil {
		log.Printf("[AUTO-SCAN] could not pause %s: %v", targetID, err)
	}
}

// AutoScanFlags is the state of a live Auto scan after a pause, resume or cancel.
type AutoScanFlags struct {
	CurrentStep string
	IsPaused    bool
	IsCancelled bool
}

// SetAutoScanFlags pauses, resumes or cancels the Auto scan running on a target, and reports false
// when none is running. The step belongs to the sequencer, so it cannot be set here, and a cancel
// cannot be taken back: the run may already be stopping.
func SetAutoScanFlags(ctx context.Context, targetID string, paused, cancelled bool) (flags AutoScanFlags, running bool, err error) {
	var sessionID string
	err = dbPool.QueryRow(ctx, `
		WITH live AS (
			SELECT id::text AS id FROM auto_scan_sessions
			 WHERE scope_target_id = $1 AND status IN ('pending','running') LIMIT 1
		)
		INSERT INTO auto_scan_state AS st (scope_target_id, current_step, is_paused, is_cancelled, updated_at)
		SELECT $1, 'idle', $2 AND NOT $3, $3, NOW() FROM live
		ON CONFLICT (scope_target_id) DO UPDATE
		SET is_cancelled = COALESCE(st.is_cancelled, false) OR $3,
		    is_paused = $2 AND NOT (COALESCE(st.is_cancelled, false) OR $3),
		    updated_at = NOW()
		RETURNING st.current_step, st.is_paused, st.is_cancelled, (SELECT id FROM live)`,
		targetID, paused, cancelled).Scan(&flags.CurrentStep, &flags.IsPaused, &flags.IsCancelled, &sessionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return AutoScanFlags{}, false, nil
	}
	if err != nil {
		return AutoScanFlags{}, false, err
	}
	if cancelled {
		RecordScanStop(ctx, "auto_scan", sessionID, stopCauseForCaller(AuthUserFromContext(ctx)))
		// Nothing would act on the flag if the sequencer is gone, and the session would stay open.
		if !IsAutoScanOrchestratorAlive(sessionID) {
			finishAutoScanSession(sessionID, targetID, "cancelled", "")
		}
	}
	return flags, true, nil
}

// AutoScanIsLive reports whether an Auto scan is running on a target.
func AutoScanIsLive(ctx context.Context, targetID string) (bool, error) {
	var live bool
	err := dbPool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM auto_scan_sessions
		                WHERE scope_target_id = $1 AND status IN ('pending','running'))`, targetID).Scan(&live)
	return live, err
}

// recordAutoScanStep appends to steps_run.
//
// This column has been read in four places and written in none, so every historical row is NULL.
// It is the only record of what actually COMPLETED: current_step says where the sequence got to,
// which is a different question and is unvalidated TEXT.
func recordAutoScanStep(sessionID string, stepsRun []string) {
	payload, err := json.Marshal(stepsRun)
	if err != nil {
		return
	}
	if err := autoScanWrite(
		`UPDATE auto_scan_sessions SET steps_run = $1 WHERE id = $2`, string(payload), sessionID); err != nil {
		log.Printf("[AUTO-SCAN] could not record steps_run for %s: %v", sessionID, err)
	}
}

func recordAutoScanSkippedSteps(sessionID string, skipped []AutoScanSkippedStep) {
	payload, err := json.Marshal(skipped)
	if err != nil {
		return
	}
	if err := autoScanWrite(
		`UPDATE auto_scan_sessions SET skipped_steps = $1 WHERE id = $2`, string(payload), sessionID); err != nil {
		log.Printf("[AUTO-SCAN] could not record skipped_steps for %s: %v", sessionID, err)
	}
}

func recordAutoScanFailedSteps(sessionID string, failed map[string]string) {
	payload, err := json.Marshal(failed)
	if err != nil {
		return
	}
	if err := autoScanWrite(
		`UPDATE auto_scan_sessions SET failed_steps = $1 WHERE id = $2`, string(payload), sessionID); err != nil {
		log.Printf("[AUTO-SCAN] could not record failed_steps for %s: %v", sessionID, err)
	}
}

func loadAutoScanFailedSteps(sessionID string) map[string]string {
	failed := map[string]string{}
	var raw []byte
	if err := autoScanRead(context.Background(),
		`SELECT COALESCE(failed_steps, '{}'::jsonb) FROM auto_scan_sessions WHERE id = $1`, sessionID, &raw); err != nil {
		log.Printf("[AUTO-SCAN] could not read failed_steps for %s: %v", sessionID, err)
		return failed
	}
	_ = json.Unmarshal(raw, &failed)
	return failed
}

// finishAutoScanSession closes the session out, records the final counts the history modal shows and
// clears the control flags.
//
// Guarded on the current status so a late writer cannot flip a terminal row. The flags are cleared
// after the row is closed, and only while no other run is live, so a pause or cancel meant for the
// next run survives.
func finishAutoScanSession(sessionID, targetID, status, errMsg string) {
	consolidated, _ := autoScanCount(context.Background(), `SELECT count(*) FROM consolidated_subdomains WHERE scope_target_id = $1`, targetID)
	live, _ := autoScanCount(context.Background(), liveServerCountQuery, targetID)

	var errValue interface{}
	if errMsg != "" {
		errValue = errMsg
	}
	err := autoScanWrite(`
		UPDATE auto_scan_sessions
		SET status = $1,
		    ended_at = NOW(),
		    error_message = COALESCE($2, error_message),
		    final_consolidated_subdomains = $3,
		    final_live_web_servers = $4
		WHERE id = $5 AND status IN ('pending','running')`,
		status, errValue, consolidated, live, sessionID)
	if err != nil {
		log.Printf("[AUTO-SCAN] could not finish session %s: %v", sessionID, err)
	}
	if err := autoScanWrite(`
		INSERT INTO auto_scan_state (scope_target_id, current_step, is_paused, is_cancelled, updated_at)
		SELECT $1, 'completed', false, false, NOW()
		 WHERE NOT EXISTS (SELECT 1 FROM auto_scan_sessions
		                    WHERE scope_target_id = $1 AND status IN ('pending','running'))
		ON CONFLICT (scope_target_id) DO UPDATE
		SET current_step = EXCLUDED.current_step, is_paused = false, is_cancelled = false, updated_at = NOW()`,
		targetID); err != nil {
		log.Printf("[AUTO-SCAN] could not reset state for %s: %v", targetID, err)
	}
}
