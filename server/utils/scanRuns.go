package utils

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

var (
	// ErrCancelledByOperator marks a stop requested by a user or an AI agent.
	ErrCancelledByOperator = errors.New("cancelled by operator")
	// ErrTargetDeleted marks a stop triggered because the owning scope target was deleted.
	ErrTargetDeleted = errors.New("scope target deleted")
)

const (
	// scanStatusGuardParam is appended to parameterized runner status UPDATEs where $1 is the new
	// status: a runner can write 'cancelled' (e.g. salvaged results), while no other status can
	// overwrite a row that has already been marked 'cancelled'.
	scanStatusGuardParam = " AND (status IS DISTINCT FROM 'cancelled' OR $1 = 'cancelled')"
	// scanStatusGuardLiteral is appended to literal runner status UPDATEs (e.g. SET status = 'running').
	scanStatusGuardLiteral = " AND status IS DISTINCT FROM 'cancelled'"
)

// StopCause is the context cause of every stop that is not a tool error. It satisfies
// errors.Is(err, ErrCancelledByOperator) when By is "user" or "agent".
type StopCause struct {
	By     string // "user" | "agent" | "limit"
	UserID string // who, for "user" and "agent" (for an agent, the token's owner)
	Reason string // "run_time_limit" | "safety_limit" | "approval_timeout" | "declined" | ""
	Detail string // limit detail: whole seconds for run_time_limit, budget rule for safety_limit
}

func (c *StopCause) Error() string {
	if c == nil {
		return "scan stopped"
	}
	switch c.By {
	case "user":
		if c.Reason == "declined" {
			return "declined by operator"
		}
		return "cancelled by operator"
	case "agent":
		return "cancelled by AI agent"
	case "limit":
		if c.Reason != "" && c.Detail != "" {
			return fmt.Sprintf("stopped by limit (%s: %s)", c.Reason, c.Detail)
		}
		if c.Reason != "" {
			return fmt.Sprintf("stopped by limit (%s)", c.Reason)
		}
		return "stopped by limit"
	default:
		return "scan stopped"
	}
}

// Is lets errors.Is(cause, ErrCancelledByOperator) match operator/agent stops while keeping
// limit stops distinct (ScanRunCancelled returns false for limit stops).
func (c *StopCause) Is(target error) bool {
	if c == nil {
		return false
	}
	if target == ErrCancelledByOperator {
		return c.By == "user" || c.By == "agent"
	}
	return false
}

// StartInfo describes who started a scan run and which placement it belongs to.
type StartInfo struct {
	Via           string // "browser" | "mcp" | "api" | "extension" | "auto_scan"
	UserID        string
	ScopeTargetID string
	Placement     string
}

// ScanRunInfo describes one live runner tracked in this API process.
type ScanRunInfo struct {
	Kind          string
	RunID         string
	ScopeTargetID string
	StartedAt     time.Time
}

type scanRunEntry struct {
	kind          string
	runID         string
	scopeTargetID string
	ctx           context.Context
	cancel        context.CancelCauseFunc
	live          int
	done          chan struct{}
	startedAt     time.Time
}

var (
	scanRunsMu       sync.Mutex
	scanRuns         = map[string]*scanRunEntry{}
	scanRunsByTarget = map[string]map[string]struct{}{}

	scanProgressMu   sync.Mutex
	scanProgressLast = map[string]time.Time{}

	// scanRunRowFn reads a run's current status and scope_target_id for BeginScanRun.
	// Replaced in unit tests so run-registry tests need no database.
	scanRunRowFn = defaultScanRunRow
)

func defaultScanRunRow(ctx context.Context, kindKey, runID string) (status string, scopeTargetID string, err error) {
	if dbPool == nil || strings.TrimSpace(runID) == "" {
		return "", "", nil
	}
	kind, ok := ScanKindByKey(kindKey)
	if !ok || kind.MemoryOnly || kind.Table == "" {
		return "", "", nil
	}
	if _, parseErr := uuid.Parse(strings.TrimSpace(runID)); parseErr != nil {
		return "", "", nil
	}
	q := fmt.Sprintf(
		`SELECT COALESCE(%s, ''), COALESCE(%s::text, '') FROM %s WHERE %s = $1::uuid LIMIT 1`,
		kind.statusCol(), kind.targetCol(), kind.Table, kind.idCol(),
	)
	err = dbPool.QueryRow(ctx, q, strings.TrimSpace(runID)).Scan(&status, &scopeTargetID)
	return status, scopeTargetID, err
}

// BeginScanRun registers a live runner for runID and returns the context every piece of work in
// the run must derive from, plus the function that unregisters it. Reference counted: CeWL starts
// one runner per URL under one scan id, and the run stays alive until the last one ends.
//
// Inserts the entry first and reads the row second; CancelScan updates the row first and cancels
// the entry second. Under any interleaving, a cancel-before-start returns a context born cancelled
// with ErrCancelledByOperator.
func BeginScanRun(kind, runID string) (context.Context, func()) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return context.Background(), func() {}
	}
	if k, ok := ScanKindByKey(kind); ok {
		kind = k.Key
	}

	scanRunsMu.Lock()
	e := scanRuns[runID]
	if e == nil {
		ctx, cancel := context.WithCancelCause(withRunTargetHTTP(context.Background(), kind, runID))
		e = &scanRunEntry{
			kind:      kind,
			runID:     runID,
			ctx:       ctx,
			cancel:    cancel,
			done:      make(chan struct{}),
			startedAt: time.Now().UTC(),
		}
		scanRuns[runID] = e
	}
	e.live++
	scanRunsMu.Unlock()

	if status, targetID, err := scanRunRowFn(context.Background(), kind, runID); err == nil {
		if targetID != "" {
			scanRunsMu.Lock()
			if scanRuns[runID] == e && e.scopeTargetID == "" {
				e.scopeTargetID = targetID
				if scanRunsByTarget[targetID] == nil {
					scanRunsByTarget[targetID] = map[string]struct{}{}
				}
				scanRunsByTarget[targetID][runID] = struct{}{}
			}
			scanRunsMu.Unlock()
		}
		if strings.EqualFold(strings.TrimSpace(status), "cancelled") {
			e.cancel(ErrCancelledByOperator)
		}
	}

	var once sync.Once
	return e.ctx, func() {
		once.Do(func() {
			scanRunsMu.Lock()
			e.live--
			if e.live == 0 {
				if scanRuns[runID] == e {
					delete(scanRuns, runID)
				}
				if e.scopeTargetID != "" {
					if m := scanRunsByTarget[e.scopeTargetID]; m != nil {
						delete(m, runID)
						if len(m) == 0 {
							delete(scanRunsByTarget, e.scopeTargetID)
						}
					}
				}
				e.cancel(nil)
				close(e.done)
				scanRunsMu.Unlock()

				scanProgressMu.Lock()
				delete(scanProgressLast, runID)
				scanProgressMu.Unlock()
				go closeRowLeftOpen(kind, runID)
				return
			}
			scanRunsMu.Unlock()
		})
	}
}

// RunWithTimeLimit bounds a whole-run wall clock so hitting the limit ends with a limit StopCause
// (Reason: "run_time_limit", Detail: whole seconds) instead of an opaque deadline error.
func RunWithTimeLimit(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	secs := int64(math.Round(d.Seconds()))
	if secs < 0 {
		secs = 0
	}
	return context.WithTimeoutCause(ctx, d, &StopCause{
		By:     "limit",
		Reason: "run_time_limit",
		Detail: strconv.FormatInt(secs, 10),
	})
}

// resultsAtTimeLimit reports whether runCtx ended at its own time limit and, if so, records that and
// returns the whole lines the tool had printed by then. The last line is dropped when the stop cut it
// short: half a hostname still looks like a hostname. When it was not the limit, output comes back
// unchanged.
func resultsAtTimeLimit(ctx, runCtx context.Context, kindKey, runID, output string) (string, bool) {
	sc, ok := ScanStopCauseOf(runCtx)
	if !ok || sc.By != "limit" {
		return output, false
	}
	RecordScanStop(ctx, kindKey, runID, sc)
	kept := output[:strings.LastIndex(output, "\n")+1]
	if strings.TrimSpace(kept) == "" {
		kept = ""
	}
	log.Printf("[WARN] %s scan %s stopped at its time limit, keeping %d bytes of results", kindKey, runID, len(kept))
	return kept, true
}

// CancelScanRun cancels a live run's context with cause. Returns true if a live runner was found.
func CancelScanRun(runID string, cause error) bool {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return false
	}
	if cause == nil {
		cause = ErrCancelledByOperator
	}
	scanRunsMu.Lock()
	e, ok := scanRuns[runID]
	scanRunsMu.Unlock()
	if !ok {
		return false
	}
	e.cancel(cause)
	return true
}

// ScanRunAlive reports whether at least one runner goroutine is still active for runID in this process.
func ScanRunAlive(runID string) bool {
	scanRunsMu.Lock()
	defer scanRunsMu.Unlock()
	_, ok := scanRuns[strings.TrimSpace(runID)]
	return ok
}

// ScanRunDone returns a channel closed when the last runner for runID exits, or false if none is live.
func ScanRunDone(runID string) (<-chan struct{}, bool) {
	scanRunsMu.Lock()
	defer scanRunsMu.Unlock()
	e, ok := scanRuns[strings.TrimSpace(runID)]
	if !ok {
		return nil, false
	}
	return e.done, true
}

// ScanRunCancelled reports whether ctx ended because an operator/agent cancelled it or the target was deleted.
// Limit stops return false here; use ScanStopCauseOf to inspect limit stops.
func ScanRunCancelled(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	cause := context.Cause(ctx)
	return errors.Is(cause, ErrCancelledByOperator) || errors.Is(cause, ErrTargetDeleted)
}

// ScanStopCauseOf extracts the structured StopCause from ctx's cancellation cause, if any.
func ScanStopCauseOf(ctx context.Context) (*StopCause, bool) {
	if ctx == nil {
		return nil, false
	}
	var sc *StopCause
	if errors.As(context.Cause(ctx), &sc) && sc != nil {
		return sc, true
	}
	return nil, false
}

// ScanStopped reports whether the run has been stopped either via ctx cancellation or via a
// 'cancelled' status written to its database row. It waits while the database is away.
func ScanStopped(ctx context.Context, kindKey, runID string) bool {
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	runID = strings.TrimSpace(runID)
	if runID == "" || dbPool == nil {
		return false
	}
	kind, ok := ScanKindByKey(kindKey)
	if !ok || kind.MemoryOnly || kind.Table == "" {
		return false
	}
	if _, err := uuid.Parse(runID); err != nil {
		return false
	}
	var cancelled bool
	if ctx == nil {
		ctx = context.Background()
	}
	err := readRunValue(ctx, fmt.Sprintf(
		`SELECT %s = 'cancelled' FROM %s WHERE %s = $1::uuid`,
		kind.statusCol(), kind.Table, kind.idCol(),
	), runID, &cancelled)
	if err != nil {
		return ctx.Err() != nil
	}
	if cancelled {
		log.Printf("[INFO] %s scan %s was cancelled; stopping before the next step", kind.Key, runID)
	}
	return cancelled
}

// CancelScanRunsForTarget cancels every live run belonging to scopeTargetID with cause and returns
// the number of live runs signalled.
func CancelScanRunsForTarget(scopeTargetID string, cause error) int {
	scopeTargetID = strings.TrimSpace(scopeTargetID)
	if scopeTargetID == "" {
		return 0
	}
	if cause == nil {
		cause = ErrTargetDeleted
	}
	scanRunsMu.Lock()
	ids := scanRunsByTarget[scopeTargetID]
	entries := make([]*scanRunEntry, 0, len(ids))
	for id := range ids {
		if e := scanRuns[id]; e != nil {
			entries = append(entries, e)
		}
	}
	delete(scanRunsByTarget, scopeTargetID)
	scanRunsMu.Unlock()

	for _, e := range entries {
		e.cancel(cause)
	}
	return len(entries)
}

// LiveScanRuns returns a snapshot of every live runner currently registered in this process.
func LiveScanRuns() []ScanRunInfo {
	scanRunsMu.Lock()
	defer scanRunsMu.Unlock()
	out := make([]ScanRunInfo, 0, len(scanRuns))
	for _, e := range scanRuns {
		out = append(out, ScanRunInfo{
			Kind:          e.kind,
			RunID:         e.runID,
			ScopeTargetID: e.scopeTargetID,
			StartedAt:     e.startedAt,
		})
	}
	return out
}

func nullableUUIDParam(raw string) interface{} {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if _, err := uuid.Parse(raw); err != nil {
		return nil
	}
	return raw
}

func nullableTextParam(raw string) interface{} {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	return raw
}

// RecordScanStop records who or what stopped a run in scan_run_meta. First writer wins: an
// existing non-NULL stopped_by is never overwritten.
func RecordScanStop(ctx context.Context, kindKey, runID string, c *StopCause) {
	runID = strings.TrimSpace(runID)
	if dbPool == nil || c == nil || runID == "" || strings.TrimSpace(kindKey) == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	writeCtx := context.WithoutCancel(ctx)
	var targetID string
	if kind, ok := ScanKindByKey(kindKey); ok {
		kindKey = kind.Key
		if !kind.MemoryOnly && kind.Table != "" {
			if tid, err := ResolveScanTargetID(writeCtx, kind, runID); err == nil {
				targetID = tid
			}
		}
	}
	_, err := dbPool.Exec(writeCtx, `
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
		kindKey,
		runID,
		nullableUUIDParam(targetID),
		nullableTextParam(c.By),
		nullableUUIDParam(c.UserID),
		nullableTextParam(c.Reason),
		nullableTextParam(c.Detail),
	)
	if err != nil {
		log.Printf("[WARN] RecordScanStop(%s, %s) failed: %v", kindKey, runID, err)
	}
}

// RecordScanStart records who started a run and its placement in scan_run_meta.
// Failures are logged and never fail the start.
func RecordScanStart(ctx context.Context, kindKey, runID string, s StartInfo) {
	runID = strings.TrimSpace(runID)
	if dbPool == nil || runID == "" || strings.TrimSpace(kindKey) == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	writeCtx := context.WithoutCancel(ctx)
	targetID := strings.TrimSpace(s.ScopeTargetID)
	if kind, ok := ScanKindByKey(kindKey); ok {
		kindKey = kind.Key
		if targetID == "" && !kind.MemoryOnly && kind.Table != "" {
			if tid, err := ResolveScanTargetID(writeCtx, kind, runID); err == nil {
				targetID = tid
			}
		}
	}
	_, err := dbPool.Exec(writeCtx, `
		INSERT INTO scan_run_meta (
			kind, run_id, scope_target_id, placement, started_via, started_by_user_id
		) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (kind, run_id) DO UPDATE SET
			scope_target_id    = COALESCE(scan_run_meta.scope_target_id, EXCLUDED.scope_target_id),
			placement          = COALESCE(scan_run_meta.placement, EXCLUDED.placement),
			started_via        = COALESCE(scan_run_meta.started_via, EXCLUDED.started_via),
			started_by_user_id = COALESCE(scan_run_meta.started_by_user_id, EXCLUDED.started_by_user_id),
			updated_at         = NOW()`,
		kindKey,
		runID,
		nullableUUIDParam(targetID),
		nullableTextParam(s.Placement),
		nullableTextParam(s.Via),
		nullableUUIDParam(s.UserID),
	)
	if err != nil {
		log.Printf("[WARN] RecordScanStart(%s, %s) failed: %v", kindKey, runID, err)
	}
}

// ReportScanProgress writes progress_done, progress_total, progress_label and progress_item on the
// kind's run table, throttled to at most one write per second per run (the final step is never dropped).
func ReportScanProgress(ctx context.Context, kindKey, runID string, done, total int, label, item string) {
	runID = strings.TrimSpace(runID)
	if dbPool == nil || runID == "" {
		return
	}
	kind, ok := ScanKindByKey(kindKey)
	if !ok || kind.MemoryOnly || kind.Table == "" {
		return
	}
	if _, err := uuid.Parse(runID); err != nil {
		return
	}

	now := time.Now()
	isFinal := total > 0 && done >= total
	scanProgressMu.Lock()
	if !isFinal {
		if last, seen := scanProgressLast[runID]; seen && now.Sub(last) < time.Second {
			scanProgressMu.Unlock()
			return
		}
	}
	scanProgressLast[runID] = now
	scanProgressMu.Unlock()

	var totalVal interface{}
	if total > 0 {
		totalVal = total
	}
	if ctx == nil {
		ctx = context.Background()
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	q := fmt.Sprintf(
		`UPDATE %s SET progress_done = $1, progress_total = $2, progress_label = $3, progress_item = $4 WHERE %s = $5::uuid`,
		kind.Table, kind.idCol(),
	)
	if _, err := dbPool.Exec(writeCtx, q, done, totalVal, nullableTextParam(label), nullableTextParam(item), runID); err != nil {
		log.Printf("[WARN] ReportScanProgress(%s, %s) failed: %v", kind.Key, runID, err)
	}
}

// ReportScanStep is ReportScanProgress without the limit of one write per second. It is for scans with
// few, long steps that run side by side: two can end in the same second, and the count would then stay
// wrong until the next one ends.
func ReportScanStep(ctx context.Context, kindKey, runID string, done, total int, label, item string) {
	scanProgressMu.Lock()
	delete(scanProgressLast, strings.TrimSpace(runID))
	scanProgressMu.Unlock()
	ReportScanProgress(ctx, kindKey, runID, done, total, label, item)
}

// sleepCtx sleeps for d or returns early with ctx.Err() if ctx is cancelled.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		if ctx != nil {
			return ctx.Err()
		}
		return nil
	}
	if ctx == nil {
		time.Sleep(d)
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// scanHousekeepingCtx returns a bounded context decoupled from run cancellation (RC3) for
// cleanup, temp-file removal, and output-file salvage commands.
func scanHousekeepingCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
}
