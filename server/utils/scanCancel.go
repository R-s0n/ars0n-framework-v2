package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// CancelOptions holds caller overrides for CancelScan.
type CancelOptions struct {
	// Stop records who stopped the run. When nil, CancelScan derives it from the caller's AuthUser.
	Stop *StopCause
}

// CancelResult is the JSON response returned by POST /scans/{tool}/{scan_id}/cancel.
type CancelResult struct {
	Tool             string `json:"tool"`
	ScanID           string `json:"scan_id"`
	ScopeTargetID    string `json:"scope_target_id,omitempty"`
	Status           string `json:"status"`
	State            string `json:"state"`
	Cancelled        bool   `json:"cancelled"`
	AlreadyFinished  bool   `json:"already_finished"`
	KilledProcesses  int    `json:"killed_processes"`
	RunnerStillAlive bool   `json:"runner_still_alive"`
	KillError        string `json:"kill_error,omitempty"`
	Message          string `json:"message"`
	StoppedBy        string `json:"stopped_by,omitempty"`
	Stops            string `json:"stops"`
	Results          string `json:"results"`
}

func stopCauseForCaller(user *AuthUser) *StopCause {
	if user == nil {
		return &StopCause{By: "user"}
	}
	if user.AuthMethod == "token" && user.TokenClientType == "mcp" {
		return &StopCause{By: "agent", UserID: user.ID}
	}
	return &StopCause{By: "user", UserID: user.ID}
}

func isFlipLiveStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending", "queued", "starting", "running", "processing":
		return true
	}
	return false
}

func readExistingStoppedBy(ctx context.Context, kindKey, runID string) string {
	if dbPool == nil {
		return ""
	}
	var by string
	_ = dbPool.QueryRow(ctx,
		`SELECT COALESCE(stopped_by, '') FROM scan_run_meta WHERE kind = $1 AND run_id = $2`,
		kindKey, runID).Scan(&by)
	return by
}

func cancelResultState(status string, alive bool) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "cancelled", "canceled", "stopped", "aborted":
		if alive {
			return "cancelling"
		}
		return "cancelled"
	case "cancelling":
		return "cancelling"
	case "pending", "queued", "starting":
		return "queued"
	case "running", "processing":
		return "running"
	case "paused", "awaiting_input":
		return "paused"
	case "success", "completed", "complete", "done", "finished":
		return "completed"
	case "partial":
		return "partial"
	default:
		return "failed"
	}
}

// CancelScanHandler handles POST /scans/{tool}/{scan_id}/cancel for every registered scan kind.
func CancelScanHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	vars := mux.Vars(r)
	tool, scanID := vars["tool"], vars["scan_id"]
	user := AuthUserFromContext(r.Context())
	res, statusCode, err := CancelScan(r.Context(), user, tool, scanID, ClientIPFromRequest(r), CancelOptions{})
	if err != nil {
		var apiErr *cancelAPIError
		if errors.As(err, &apiErr) {
			writeJSONError(w, statusCode, apiErr.code, apiErr.message)
			return
		}
		writeJSONError(w, statusCode, "internal_error", err.Error())
		return
	}
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(res)
}

type cancelAPIError struct {
	code    string
	message string
}

func (e *cancelAPIError) Error() string { return e.message }

func cancelErrInfo(err error) (code, msg string) {
	var apiErr *cancelAPIError
	if errors.As(err, &apiErr) {
		return apiErr.code, apiErr.message
	}
	return "internal_error", err.Error()
}

// CancelScan is the single internal entry point used by POST /scans/{tool}/{scan_id}/cancel,
// legacy cancel routes, and tests.
func CancelScan(reqCtx context.Context, user *AuthUser, kindKey, runID, clientIP string, opts CancelOptions) (CancelResult, int, error) {
	kind, ok := ScanKindByKey(kindKey)
	if !ok {
		return CancelResult{}, http.StatusBadRequest, &cancelAPIError{
			code:    "unknown_tool",
			message: fmt.Sprintf("Unknown scan tool %q. Known tools: %s.", kindKey, strings.Join(ScanKindKeys(), ", ")),
		}
	}
	runID = strings.TrimSpace(runID)
	if _, err := uuid.Parse(runID); err != nil {
		return CancelResult{}, http.StatusBadRequest, &cancelAPIError{
			code:    "invalid_scan_id",
			message: "scan_id must be a UUID",
		}
	}
	if kind.Cancel == CancelNone {
		reason := kind.NoCancelReason
		if reason == "" {
			reason = "not_cancellable"
		}
		return CancelResult{}, http.StatusConflict, &cancelAPIError{
			code:    "not_cancellable",
			message: fmt.Sprintf("%s runs cannot be cancelled (%s).", kind.Label, reason),
		}
	}

	// Independent timeout context so client disconnect mid-cancel does not leave the tool running.
	ctx, cancelCtx := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancelCtx()

	// Step 3: load target and status (for memory kinds, ResolveScanTargetID checks memory).
	var status, targetID string
	if kind.MemoryOnly {
		tid, err := ResolveScanTargetID(ctx, kind, runID)
		if errors.Is(err, pgx.ErrNoRows) {
			return CancelResult{}, http.StatusNotFound, &cancelAPIError{
				code:    "not_found",
				message: fmt.Sprintf("no %s scan with id %s", kind.Key, runID),
			}
		} else if err != nil {
			return CancelResult{}, http.StatusInternalServerError, err
		}
		targetID = tid
	} else {
		if dbPool == nil {
			return CancelResult{}, http.StatusInternalServerError, errors.New("database not initialized")
		}
		q := fmt.Sprintf(
			`SELECT COALESCE(%s, ''), COALESCE(%s::text, '') FROM %s WHERE %s = $1::uuid LIMIT 1`,
			kind.statusCol(), kind.targetCol(), kind.Table, kind.idCol(),
		)
		if err := dbPool.QueryRow(ctx, q, runID).Scan(&status, &targetID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return CancelResult{}, http.StatusNotFound, &cancelAPIError{
					code:    "not_found",
					message: fmt.Sprintf("no %s scan with id %s", kind.Key, runID),
				}
			}
			return CancelResult{}, http.StatusInternalServerError, err
		}
	}

	// Step 4: defense-in-depth RBAC write check.
	if user != nil {
		if targetID == "" {
			if !user.IsAdmin() {
				return CancelResult{}, http.StatusForbidden, &cancelAPIError{
					code:    "target_access_denied",
					message: "Admin access is required to cancel a run with no scope target",
				}
			}
		} else {
			allowed, _, adminOverride, err := CanAccessScopeTarget(ctx, user, targetID, true)
			if err != nil || !allowed {
				return CancelResult{}, http.StatusForbidden, &cancelAPIError{
					code:    "target_access_denied",
					message: "Write access to this scope target is required to cancel its scans",
				}
			}
			if adminOverride {
				RecordSecurityAudit(ctx, user.ID, "admin_override_target_write", "scope_target", targetID, clientIP, map[string]interface{}{
					"kind":   kind.Key,
					"run_id": runID,
				})
			}
		}
	}

	// Step 4a: determine who stopped it.
	stop := opts.Stop
	if stop == nil {
		stop = stopCauseForCaller(user)
	}
	opts.Stop = stop

	// Adapter kinds delegate steps 5-10 to kind.Adapter.
	if kind.Cancel == CancelAdapter {
		if kind.Adapter == nil {
			return CancelResult{}, http.StatusInternalServerError, fmt.Errorf("no cancel adapter wired for %s", kind.Key)
		}
		res, err := kind.Adapter(ctx, runID, opts)
		if err != nil {
			return CancelResult{}, http.StatusInternalServerError, err
		}
		res.Tool = kind.Key
		res.ScanID = runID
		if res.ScopeTargetID == "" {
			res.ScopeTargetID = targetID
		}
		res.Stops = kind.Stops.String()
		res.Results = kind.CancelResultsWord()
		if res.StoppedBy == "" {
			if existing := readExistingStoppedBy(ctx, kind.Key, runID); existing != "" {
				res.StoppedBy = existing
			} else if res.Cancelled {
				res.StoppedBy = stop.By
			}
		}
		if res.State == "" {
			res.State = cancelResultState(res.Status, res.RunnerStillAlive)
		}
		if user != nil {
			RecordSecurityAudit(ctx, user.ID, "scan_cancelled", "scan_run", kind.Key+":"+runID, clientIP, map[string]interface{}{
				"scope_target_id":  targetID,
				"killed_processes": res.KilledProcesses,
				"runner_alive":     res.RunnerStillAlive,
				"stopped_by":       stop.By,
				"cancelled":        res.Cancelled,
			})
		}
		InvalidateActivityCache()
		return res, http.StatusOK, nil
	}

	// CancelFlip kinds: steps 5-12.
	base := CancelResult{
		Tool:          kind.Key,
		ScanID:        runID,
		ScopeTargetID: targetID,
		Stops:         kind.Stops.String(),
		Results:       kind.CancelResultsWord(),
	}

	// Step 5: already cancelled -> idempotent re-kill path. Do NOT re-record stop (first writer wins).
	if strings.EqualFold(status, "cancelled") {
		killed, killErr := 0, error(nil)
		if len(kind.Containers) > 0 || kind.UsesImage {
			killed, killErr = stopScanProcesses(ctx, kind, runID)
		}
		CancelScanRun(runID, stop)
		alive := ScanRunAlive(runID)
		if alive && (len(kind.Containers) > 0 || kind.UsesImage) {
			go reapScanRun(kind, runID)
		}
		res := base
		res.Status = "cancelled"
		res.State = cancelResultState("cancelled", alive)
		res.Cancelled = true
		res.KilledProcesses = killed
		res.RunnerStillAlive = alive
		res.StoppedBy = readExistingStoppedBy(ctx, kind.Key, runID)
		if killErr != nil {
			res.KillError = killErr.Error()
			res.Message = "Already cancelled, but stopping its processes FAILED again. Check the tool's container."
		} else {
			res.Message = fmt.Sprintf("Already cancelled; stopped %d more process(es) carrying its tag.", killed)
		}
		if user != nil {
			RecordSecurityAudit(ctx, user.ID, "scan_cancelled", "scan_run", kind.Key+":"+runID, clientIP, map[string]interface{}{
				"scope_target_id":  targetID,
				"killed_processes": killed,
				"runner_alive":     alive,
				"stopped_by":       stop.By,
				"idempotent_retry": true,
			})
		}
		return res, http.StatusOK, nil
	}

	// Step 6: already finished -> no-op.
	if !isFlipLiveStatus(status) {
		res := base
		res.Status = status
		res.State = cancelResultState(status, false)
		res.Cancelled = false
		res.AlreadyFinished = true
		res.Message = fmt.Sprintf("This scan already finished (status %q), so there is nothing to cancel.", status)
		return res, http.StatusOK, nil
	}

	// Step 7: mark cancelled in one transaction + record stop (first writer wins).
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return CancelResult{}, http.StatusInternalServerError, err
	}
	defer tx.Rollback(ctx)

	updateQ := fmt.Sprintf(
		`UPDATE %s SET %s = 'cancelled', %s = COALESCE(NULLIF(%s, ''), 'Cancelled by operator') WHERE %s = $1::uuid AND %s IN ('pending','queued','starting','running','processing')`,
		kind.Table, kind.statusCol(), kind.errorCol(), kind.errorCol(), kind.idCol(), kind.statusCol(),
	)
	tag, err := tx.Exec(ctx, updateQ, runID)
	if err != nil {
		return CancelResult{}, http.StatusInternalServerError, err
	}
	if tag.RowsAffected() == 0 {
		_ = tx.Rollback(ctx)
		var latest string
		_ = dbPool.QueryRow(ctx, fmt.Sprintf(`SELECT COALESCE(%s, '') FROM %s WHERE %s = $1::uuid`,
			kind.statusCol(), kind.Table, kind.idCol()), runID).Scan(&latest)
		res := base
		res.Status = latest
		res.State = cancelResultState(latest, false)
		if strings.EqualFold(latest, "cancelled") {
			res.Cancelled = true
			res.StoppedBy = readExistingStoppedBy(ctx, kind.Key, runID)
			res.Message = "Already cancelled."
		} else {
			res.Cancelled = false
			res.AlreadyFinished = true
			res.Message = fmt.Sprintf("This scan finished (status %q) before it could be cancelled.", latest)
		}
		return res, http.StatusOK, nil
	}

	_, metaErr := tx.Exec(ctx, `
		INSERT INTO scan_run_meta (
			kind, run_id, scope_target_id, stopped_by, stopped_by_user_id, stop_reason, stop_detail
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (kind, run_id) DO UPDATE SET
			scope_target_id    = COALESCE(scan_run_meta.scope_target_id, EXCLUDED.scope_target_id),
			stopped_by         = EXCLUDED.stopped_by,
			stopped_by_user_id = EXCLUDED.stopped_by_user_id,
			stop_reason        = EXCLUDED.stop_reason,
			stop_detail        = EXCLUDED.stop_detail,
			updated_at         = NOW()
		WHERE scan_run_meta.stopped_by IS NULL`,
		kind.Key, runID, nullableUUIDParam(targetID),
		nullableTextParam(stop.By), nullableUUIDParam(stop.UserID),
		nullableTextParam(stop.Reason), nullableTextParam(stop.Detail),
	)
	if metaErr != nil {
		log.Printf("[WARN] scan_run_meta upsert during cancel of %s/%s failed: %v", kind.Key, runID, metaErr)
	}

	if err := tx.Commit(ctx); err != nil {
		return CancelResult{}, http.StatusInternalServerError, err
	}

	// Step 8: kill sweep (containerized / image-based kinds).
	killed := 0
	var killErr error
	hasDocker := len(kind.Containers) > 0 || kind.UsesImage
	if hasDocker {
		killed, killErr = stopScanProcesses(ctx, kind, runID)
	}

	// Step 9: cancel in-process run context with StopCause.
	CancelScanRun(runID, stop)

	// Step 10: reap late spawns while runner goroutine is alive.
	alive := ScanRunAlive(runID)
	if alive && hasDocker {
		go reapScanRun(kind, runID)
	}

	recordedBy := readExistingStoppedBy(ctx, kind.Key, runID)
	if recordedBy == "" {
		recordedBy = stop.By
	}

	// Step 11: security audit log for every cancel.
	if user != nil {
		RecordSecurityAudit(ctx, user.ID, "scan_cancelled", "scan_run", kind.Key+":"+runID, clientIP, map[string]interface{}{
			"scope_target_id":  targetID,
			"killed_processes": killed,
			"runner_alive":     alive,
			"stopped_by":       recordedBy,
		})
	}

	// Step 12: build CancelResult.
	res := base
	res.Status = "cancelled"
	res.State = cancelResultState("cancelled", alive)
	res.Cancelled = true
	res.KilledProcesses = killed
	res.RunnerStillAlive = alive
	res.StoppedBy = recordedBy
	switch {
	case killErr != nil:
		res.KillError = killErr.Error()
		res.Message = fmt.Sprintf("Marked cancelled, but stopping the tool's process FAILED, so it may still be sending requests. Check container(s): %s.",
			strings.Join(kind.Containers, ", "))
		log.Printf("[WARN] Cancelled %s scan %s but could not stop its process: %v", kind.Key, runID, killErr)
	case !hasDocker && kind.InProcess:
		res.Message = "Marked cancelled and aborted the in-flight request."
	case killed > 0:
		if kind.OnCancel == "discard" {
			res.Message = fmt.Sprintf("Marked cancelled and stopped %d process(es). Results it had not stored are discarded.", killed)
		} else {
			res.Message = fmt.Sprintf("Marked cancelled and stopped %d process(es). Results found so far are kept.", killed)
		}
	case alive:
		res.Message = "Marked cancelled. No tagged process was running at this instant (the runner may be between commands or still pulling its image); it will not start another, and anything it does start is stopped."
	default:
		res.Message = "Marked cancelled. No runner or tagged process was found: it had already exited, or it was started by an older build that did not tag its processes."
	}

	log.Printf("[INFO] Cancelled %s scan %s (stopped_by=%s, processes stopped=%d, runner alive=%v)", kind.Key, runID, recordedBy, killed, alive)
	InvalidateActivityCache()
	return res, http.StatusOK, nil
}

// stopScanProcesses stops every tagged process or ephemeral container for kind/runID, retrying briefly
// to cover the window between row INSERT and process spawn.
func stopScanProcesses(ctx context.Context, kind ScanKind, runID string) (int, error) {
	total := 0
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, 500*time.Millisecond); err != nil {
				return total, err
			}
		}
		n, err := stopKindTaggedOnce(ctx, kind, runID)
		if err != nil {
			return total, err
		}
		total += n
		if total > 0 {
			return total, nil
		}
	}
	return total, nil
}

func stopKindTaggedOnce(ctx context.Context, kind ScanKind, runID string) (int, error) {
	total := 0
	var firstErr error
	for _, container := range kind.Containers {
		n, err := killTaggedInContainer(ctx, container, runID)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		total += n
	}
	if kind.UsesImage {
		n, err := removeLabelledContainers(ctx, runID)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		total += n
	}
	return total, firstErr
}

// reapScanRun keeps stopping tagged processes while a cancelled run's runner goroutine is alive,
// capped at 30 minutes so a wedged runner cannot pin a goroutine indefinitely.
func reapScanRun(kind ScanKind, runID string) {
	done, ok := ScanRunDone(runID)
	if !ok {
		return
	}
	deadline := time.After(30 * time.Minute)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-deadline:
			log.Printf("[WARN] Stopped reaping cancelled %s scan %s after 30 minutes; its runner is still alive", kind.Key, runID)
			return
		case <-tick.C:
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if n, err := stopKindTaggedOnce(ctx, kind, runID); err != nil {
				log.Printf("[WARN] Reaping cancelled %s scan %s: %v", kind.Key, runID, err)
			} else if n > 0 {
				log.Printf("[INFO] Reaped %d process(es) started after %s scan %s was cancelled", n, kind.Key, runID)
			}
			cancel()
		}
	}
}

// ---- Cooperative CancelAdapter implementations (completed and wired into legacy routes in 5b-3) ----

func cancelMetadataAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM metadata_scans WHERE scan_id = $1::uuid`,
		runID).Scan(&status, &targetID); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       strings.EqualFold(status, "cancelled"),
			AlreadyFinished: !strings.EqualFold(status, "cancelled"),
			Message:         fmt.Sprintf("Metadata scan is already in status %q.", status),
		}, nil
	}
	_, err := dbPool.Exec(ctx, `UPDATE metadata_scans SET cancel_requested = TRUE WHERE scan_id = $1::uuid`, runID)
	if err != nil {
		return CancelResult{}, err
	}
	RecordScanStop(ctx, "metadata", runID, opts.Stop)
	killed := 0
	for _, container := range []string{"ars0n-framework-v2-nuclei-1", "ars0n-framework-v2-katana-1", "ars0n-framework-v2-ffuf-1"} {
		if n, kerr := KillTaggedProcess(ctx, container, runID); kerr == nil {
			killed += n
		}
	}
	CancelScanRun(runID, opts.Stop)
	alive := ScanRunAlive(runID)
	return CancelResult{
		ScopeTargetID:    targetID,
		Status:           status,
		State:            "cancelling",
		Cancelled:        true,
		KilledProcesses:  killed,
		RunnerStillAlive: alive,
		Message:          "Cancellation requested for metadata scan.",
	}, nil
}

// wafProbeAbortGrace is how long a probe may take after SIGTERM to finish the request it is in and
// print its full document. One request may take 15 seconds and wafw00f 45.
var wafProbeAbortGrace = 60 * time.Second

// wafProbeWaits holds the scan ids whose abort still waits for the probe's document.
var wafProbeWaits sync.Map

// stopWAFProbeRunner ends the runner of an aborted probe. The probe answers SIGTERM with its verdict,
// findings and recommendations on stdout, and cancelling the run context kills the docker client that
// carries them. So the context is cancelled at once only when no probe process was signalled. A second
// cancel finds no process either once the probe has ended, while its document is still on the way: the
// first cancel's wait goes on then.
func stopWAFProbeRunner(scanID string, signalled int, stop *StopCause) {
	if _, waiting := wafProbeWaits.Load(scanID); waiting {
		return
	}
	done, alive := ScanRunDone(scanID)
	if !alive || signalled == 0 {
		CancelScanRun(scanID, stop)
		return
	}
	if _, waiting := wafProbeWaits.LoadOrStore(scanID, struct{}{}); waiting {
		return
	}
	grace := time.NewTimer(wafProbeAbortGrace)
	go func() {
		defer wafProbeWaits.Delete(scanID)
		defer grace.Stop()
		select {
		case <-done:
		case <-grace.C:
			log.Printf("[WARN] Aborted WAF probe %s sent no result in time; stopping its runner", scanID)
			CancelScanRun(scanID, stop)
		}
	}()
}

// wafProbeStopping reports whether an aborted probe is still finishing its document. A second cancel
// signals it again instead of answering that there is nothing to stop.
func wafProbeStopping(scanID, status string) bool {
	return (status == "aborted" || status == "cancelled") && ScanRunAlive(scanID)
}

func cancelWAFProbeAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM waf_probe_scans WHERE scan_id = $1::uuid`,
		runID).Scan(&status, &targetID); err != nil {
		return CancelResult{}, err
	}
	if !isFlipLiveStatus(status) && !wafProbeStopping(runID, status) {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "aborted" || status == "cancelled",
			AlreadyFinished: status != "aborted" && status != "cancelled",
			Message:         fmt.Sprintf("WAF probe scan is already in status %q.", status),
		}, nil
	}
	// Mark the row first: a probe that dies before it can print anything must not end as "error".
	_, err := dbPool.Exec(ctx, `UPDATE waf_probe_scans SET status = 'aborted' WHERE scan_id = $1::uuid AND status IN ('pending','running')`, runID)
	if err != nil {
		return CancelResult{}, err
	}
	killed, killErr := killTaggedInContainer(ctx, "ars0n-framework-v2-waf-probe-1", runID)
	RecordScanStop(ctx, "waf_probe", runID, opts.Stop)
	stopWAFProbeRunner(runID, killed, opts.Stop)
	alive := ScanRunAlive(runID)
	res := CancelResult{
		ScopeTargetID:    targetID,
		Status:           "aborted",
		State:            cancelResultState("aborted", alive),
		Cancelled:        true,
		KilledProcesses:  killed,
		RunnerStillAlive: alive,
		Message:          "WAF probe aborted.",
	}
	if killErr != nil {
		res.KillError = killErr.Error()
	}
	return res, nil
}

func cancelWAFProbeRunAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	rows, err := dbPool.Query(ctx,
		`SELECT scan_id::text, COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM waf_probe_scans WHERE run_id = $1::uuid`,
		runID)
	if err != nil {
		return CancelResult{}, err
	}
	defer rows.Close()

	var targetID string
	var queuedIDs, runningIDs []string
	liveCount := 0
	for rows.Next() {
		var sid, st, tid string
		if err := rows.Scan(&sid, &st, &tid); err != nil {
			continue
		}
		if targetID == "" {
			targetID = tid
		}
		if isFlipLiveStatus(st) || wafProbeStopping(sid, st) {
			liveCount++
			if st == "pending" {
				queuedIDs = append(queuedIDs, sid)
			} else {
				runningIDs = append(runningIDs, sid)
			}
		}
	}
	if liveCount == 0 {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          "completed",
			Cancelled:       false,
			AlreadyFinished: true,
			Message:         "This WAF probe batch already finished.",
		}, nil
	}
	_, err = dbPool.Exec(ctx,
		`UPDATE waf_probe_scans SET status = 'aborted' WHERE run_id = $1::uuid AND status IN ('pending','running')`,
		runID)
	if err != nil {
		return CancelResult{}, err
	}
	// The batch may have moved on to its next probe since the rows were read.
	for _, sid := range queuedIDs {
		if ScanRunAlive(sid) {
			runningIDs = append(runningIDs, sid)
		}
	}
	killed := 0
	var killErr error
	alive := false
	for _, sid := range runningIDs {
		n, kerr := killTaggedInContainer(ctx, "ars0n-framework-v2-waf-probe-1", sid)
		killed += n
		if kerr != nil && killErr == nil {
			killErr = kerr
		}
		stopWAFProbeRunner(sid, n, opts.Stop)
		alive = alive || ScanRunAlive(sid)
	}
	RecordScanStop(ctx, "waf_probe_run", runID, opts.Stop)
	res := CancelResult{
		ScopeTargetID:    targetID,
		Status:           "aborted",
		State:            cancelResultState("aborted", alive),
		Cancelled:        true,
		KilledProcesses:  killed,
		RunnerStillAlive: alive,
		Message:          fmt.Sprintf("Aborted WAF probe batch (%d queued/running probe(s)).", liveCount),
	}
	if killErr != nil {
		res.KillError = killErr.Error()
	}
	return res, nil
}

func cancelFlowDetectionAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM flow_detection_runs WHERE id = $1::uuid`,
		runID).Scan(&status, &targetID); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" && status != "cancelling" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "cancelled" || status == "aborted",
			AlreadyFinished: status != "cancelled" && status != "aborted",
			Message:         fmt.Sprintf("Flow detection run already finished (status %q).", status),
		}, nil
	}
	_, err := dbPool.Exec(ctx,
		`UPDATE flow_detection_runs SET status = 'cancelling', updated_at = NOW() WHERE id = $1::uuid AND status IN ('pending','running')`,
		runID)
	if err != nil {
		return CancelResult{}, err
	}
	cancelFlowRunInMemory(runID)
	RecordScanStop(ctx, "flow_detection", runID, opts.Stop)
	return CancelResult{
		ScopeTargetID: targetID,
		Status:        "cancelling",
		State:         "cancelling",
		Cancelled:     true,
		Message:       "Cancellation requested for flow detection run.",
	}, nil
}

func cancelDetectedFlowRunAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	targetID, ok := detectedFlowRuns.scopeTargetID(runID)
	if !ok {
		return CancelResult{}, pgx.ErrNoRows
	}
	cancelled := detectedFlowRuns.requestCancel(runID)
	if !cancelled {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          "completed",
			Cancelled:       false,
			AlreadyFinished: true,
			Message:         "Flow replay run already finished.",
		}, nil
	}
	detectedFlowRuns.setStopMeta(runID, opts.Stop)
	RecordScanStop(ctx, "detected_flow_run", runID, opts.Stop)
	return CancelResult{
		ScopeTargetID: targetID,
		Status:        "cancelling",
		State:         "cancelling",
		Cancelled:     true,
		Message:       "Cancellation requested for flow replay run.",
	}, nil
}

func cancelSessionRefreshAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM session_refresh_runs WHERE id = $1::uuid`,
		runID).Scan(&status, &targetID); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" && status != "awaiting_input" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "cancelled",
			AlreadyFinished: status != "cancelled",
			Message:         fmt.Sprintf("Session refresh run already finished (status %q).", status),
		}, nil
	}
	if run, err := loadSessionRefreshRun(runID); err == nil && run != nil {
		run.Status = refreshRunCancelled
		run.InputRequest = nil
		saveSessionRefreshRun(run)
	}
	_, err := dbPool.Exec(ctx, `
		UPDATE session_refresh_runs
		   SET status = 'cancelled',
		       input_request = NULL,
		       outcome_status = COALESCE(NULLIF(outcome_status, ''), 'cancelled'),
		       outcome_detail = COALESCE(NULLIF(outcome_detail, ''), 'Cancelled by operator'),
		       updated_at = NOW()
		 WHERE id = $1::uuid AND status IN ('pending','running','awaiting_input')`, runID)
	if err != nil {
		return CancelResult{}, err
	}
	RecordScanStop(ctx, "session_refresh", runID, opts.Stop)
	return CancelResult{
		ScopeTargetID: targetID,
		Status:        "cancelled",
		State:         "cancelled",
		Cancelled:     true,
		Message:       "Session refresh run cancelled.",
	}, nil
}

func cancelEndpointScanAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID, valScanID, invScanID string
	if err := dbPool.QueryRow(ctx, `
		SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, ''),
		       COALESCE(validation_scan_id::text, ''), COALESCE(investigation_scan_id::text, '')
		FROM endpoint_scan_runs WHERE run_id = $1::uuid`, runID).Scan(&status, &targetID, &valScanID, &invScanID); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "cancelled" || status == "aborted",
			AlreadyFinished: status != "cancelled" && status != "aborted",
			Message:         fmt.Sprintf("Endpoint scan already finished (status %q).", status),
		}, nil
	}
	_, err := dbPool.Exec(ctx,
		`UPDATE endpoint_scan_runs SET status = 'cancelled', updated_at = NOW() WHERE run_id = $1::uuid AND status IN ('pending','running')`,
		runID)
	if err != nil {
		return CancelResult{}, err
	}
	if valScanID != "" {
		_, _, _ = CancelScan(ctx, nil, "endpoint_validation", valScanID, "", CancelOptions{Stop: opts.Stop})
	}
	if invScanID != "" {
		_, _, _ = CancelScan(ctx, nil, "endpoint_investigation", invScanID, "", CancelOptions{Stop: opts.Stop})
	}
	RecordScanStop(ctx, "endpoint_scan", runID, opts.Stop)
	return CancelResult{
		ScopeTargetID: targetID,
		Status:        "cancelled",
		State:         "cancelled",
		Cancelled:     true,
		Message:       "Endpoint scan cancelled.",
	}, nil
}

func cancelFuzzRunAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM fuzz_runs WHERE id = $1::uuid`,
		runID).Scan(&status, &targetID); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "cancelled",
			AlreadyFinished: status != "cancelled",
			Message:         fmt.Sprintf("Fuzz run already finished (status %q).", status),
		}, nil
	}
	_, err := dbPool.Exec(ctx, `UPDATE fuzz_runs SET cancel_requested = TRUE WHERE id = $1::uuid`, runID)
	if err != nil {
		return CancelResult{}, err
	}
	RecordScanStop(ctx, "fuzz_run", runID, opts.Stop)
	killed := 0
	if killFfufForRun(runID) {
		killed = 1
	}
	return CancelResult{
		ScopeTargetID:   targetID,
		Status:          status,
		State:           "cancelling",
		Cancelled:       true,
		KilledProcesses: killed,
		Message:         "Cancellation requested for fuzz run.",
	}, nil
}

func cancelReflectionProbeAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM vector_reflection_runs WHERE id = $1::uuid`,
		runID).Scan(&status, &targetID); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "cancelled",
			AlreadyFinished: status != "cancelled",
			Message:         fmt.Sprintf("Reflection probe already finished (status %q).", status),
		}, nil
	}
	_, err := dbPool.Exec(ctx, `UPDATE vector_reflection_runs SET cancel_requested = TRUE WHERE id = $1::uuid AND status IN ('pending','running')`, runID)
	if err != nil {
		return CancelResult{}, err
	}
	RecordScanStop(ctx, "reflection_probe", runID, opts.Stop)
	return CancelResult{
		ScopeTargetID: targetID,
		Status:        status,
		State:         "cancelling",
		Cancelled:     true,
		Message:       "Cancellation requested for reflection probe.",
	}, nil
}

func cancelTriageRunAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM triage_runs WHERE id = $1::uuid`,
		runID).Scan(&status, &targetID); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "cancelled",
			AlreadyFinished: status != "cancelled",
			Message:         fmt.Sprintf("Triage run already finished (status %q).", status),
		}, nil
	}
	_, err := dbPool.Exec(ctx, `UPDATE triage_runs SET cancel_requested = TRUE WHERE id = $1::uuid AND status IN ('pending','running')`, runID)
	if err != nil {
		return CancelResult{}, err
	}
	RecordScanStop(ctx, "triage_run", runID, opts.Stop)
	return CancelResult{
		ScopeTargetID: targetID,
		Status:        status,
		State:         "cancelling",
		Cancelled:     true,
		Message:       "Cancellation requested for triage run.",
	}, nil
}

func cancelVectorScanAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID, toolKey string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, ''), COALESCE(tool, '') FROM vector_scans WHERE id = $1::uuid`,
		runID).Scan(&status, &targetID, &toolKey); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "cancelled",
			AlreadyFinished: status != "cancelled",
			Message:         fmt.Sprintf("Vector scan already finished (status %q).", status),
		}, nil
	}
	_, err := dbPool.Exec(ctx, `UPDATE vector_scans SET cancel_requested = TRUE WHERE id = $1::uuid`, runID)
	if err != nil {
		return CancelResult{}, err
	}
	RecordScanStop(ctx, "vector_scan", runID, opts.Stop)
	killed := 0
	if vt, ok := VectorToolByKey(toolKey); ok && vt.Container != "" {
		if n, kerr := KillTaggedProcess(ctx, vt.Container, runID); kerr == nil {
			killed = n
		}
	}
	return CancelResult{
		ScopeTargetID:   targetID,
		Status:          status,
		State:           "cancelling",
		Cancelled:       true,
		KilledProcesses: killed,
		Message:         "Cancellation requested for vector scan.",
	}, nil
}

func cancelAutoScanAdapter(ctx context.Context, runID string, opts CancelOptions) (CancelResult, error) {
	var status, targetID string
	if err := dbPool.QueryRow(ctx,
		`SELECT COALESCE(status, ''), COALESCE(scope_target_id::text, '') FROM auto_scan_sessions WHERE id = $1::uuid`,
		runID).Scan(&status, &targetID); err != nil {
		return CancelResult{}, err
	}
	if status != "pending" && status != "running" && status != "paused" {
		return CancelResult{
			ScopeTargetID:   targetID,
			Status:          status,
			Cancelled:       status == "cancelled",
			AlreadyFinished: status != "cancelled",
			Message:         fmt.Sprintf("Auto scan session already finished (status %q).", status),
		}, nil
	}
	if targetID != "" {
		_, _ = dbPool.Exec(ctx, `UPDATE auto_scan_state SET is_cancelled = TRUE, is_paused = FALSE, updated_at = NOW() WHERE scope_target_id = $1::uuid`, targetID)
	}
	CancelAutoScanOrchestrator(runID)
	_, err := dbPool.Exec(ctx,
		`UPDATE auto_scan_sessions SET status = 'cancelled', ended_at = COALESCE(ended_at, NOW()) WHERE id = $1::uuid AND status IN ('pending','running','paused')`,
		runID)
	if err != nil {
		return CancelResult{}, err
	}
	RecordScanStop(ctx, "auto_scan", runID, opts.Stop)
	return CancelResult{
		ScopeTargetID: targetID,
		Status:        "cancelled",
		State:         "cancelled",
		Cancelled:     true,
		Message:       "Auto scan cancelled; it stops after the current step.",
	}, nil
}
