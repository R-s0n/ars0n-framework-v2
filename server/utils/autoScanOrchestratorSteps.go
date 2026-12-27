package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// The individual steps, and the plumbing that starts a handler in process and waits for its row.

// scanPollInterval matches the browser's 5s poll. Not tuned down: several of these tools take
// minutes and the interval only decides how quickly the run notices, not how fast the tool goes.
// A variable only so a test does not have to wait it out.
var scanPollInterval = 5 * time.Second

// callHandler runs one of the existing HTTP handlers in process and returns its status and body.
//
// This is how the orchestrator avoids owning a second copy of thirteen handlers' row-insert logic.
// mux.SetURLVars is required because several handlers read path variables.
func callHandler(h http.HandlerFunc, method, path string, vars map[string]string, body interface{}) (int, []byte) {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if len(vars) > 0 {
		req = mux.SetURLVars(req, vars)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// scanIDFrom pulls the scan id out of a handler response. The handlers are not consistent about
// the key, so both spellings are accepted rather than silently returning "".
func scanIDFrom(body []byte) string {
	var out map[string]interface{}
	if json.Unmarshal(body, &out) != nil {
		return ""
	}
	for _, key := range []string{"scan_id", "scanID", "id"} {
		if v, ok := out[key].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// isAutoScanStepFinished reports whether a scan row status means the step has reached a terminal
// state so Auto scan can advance to the next step. Unknown/interim statuses (such as 'pending',
// 'running', 'processing') stay non-terminal.
func isAutoScanStepFinished(status string) bool {
	switch status {
	case "success", "completed", "failed", "error", "cancelled", "partial", "aborted", "timeout":
		return true
	}
	return false
}

func (r *autoScanRun) starterUserID() string {
	if dbPool == nil || r.sessionID == "" {
		return ""
	}
	var uid string
	_ = dbPool.QueryRow(context.Background(),
		`SELECT COALESCE(started_by_user_id::text, '') FROM scan_run_meta WHERE kind = 'auto_scan' AND run_id = $1`,
		r.sessionID).Scan(&uid)
	return uid
}

func (r *autoScanRun) recordStepStart(kind, step, scanID string) {
	if scanID == "" {
		return
	}
	RecordScanStart(context.Background(), kind, scanID, StartInfo{
		Via:           "auto_scan",
		UserID:        r.starterUserID(),
		ScopeTargetID: r.targetID,
		Placement:     placementForAutoScanStep(step),
	})
}

// waitForScanRow blocks until a scan row reaches a terminal status, and returns why when the scan
// did not finish its work.
//
// Keyed on scan_id, unlike the browser, which took the NEWEST row of that type by created_at
// (wildcardAutoScan.js:118). That was wrong in a way that only showed up on a second run: httpx
// rounds 2 and 3 could resolve against round 1's already-completed row and return immediately.
//
// The terminal set is deliberately wide. Different tools end differently -- nuclei writes 'failed'
// rather than 'error', metadata writes an interim 'running', gau writes an interim 'processing' --
// and treating an unknown status as terminal would end a step early.
//
// A row that no runner works on will never change by itself, so it is closed after abandonedAfter.
func (r *autoScanRun) waitForScanRow(table, scanID string) error {
	if scanID == "" {
		return errors.New("It started without a scan id, so its result is unknown.")
	}
	query := fmt.Sprintf(`SELECT status, COALESCE(error, ''), COALESCE(stderr, '') FROM %s WHERE scan_id = $1`, table)
	seen := false
	misses := 0
	var idleSince time.Time
	for {
		select {
		case <-r.ctx.Done():
			return errAutoScanStopped
		case <-time.After(scanPollInterval):
		}

		// Cancel is checked while waiting as well as between steps. The browser could not do this:
		// its waiter never looked at the flag, so a cancel was not noticed until the running tool
		// finished. Honouring it here stops the SEQUENCE promptly; the tool already running is
		// still left to finish and store its results, which is what cancel has always meant.
		if r.cancelled() {
			return errAutoScanStopped
		}

		var status, scanError, stderr string
		if err := dbPool.QueryRow(r.ctx, query, scanID).Scan(&status, &scanError, &stderr); err != nil {
			if r.ctx.Err() != nil {
				return errAutoScanStopped
			}
			// A row that is not there yet is normal immediately after the insert. A row that WAS
			// there and is now gone was deleted (DELETE /scans/{tool}/{id}, normally right after a
			// cancel, possibly inside one poll interval), and waiting for it would hang the session
			// forever, so it counts as finished.
			// The run handlers insert the row before they return its id, so a row missing on three
			// polls running, never having been seen, was deleted before the first poll, not "not yet
			// inserted".
			if errors.Is(err, pgx.ErrNoRows) {
				misses++
				if seen || misses >= 3 {
					log.Printf("[INFO] Auto-scan: %s row %s was deleted while waiting for it; treating it as finished", table, scanID)
					return nil
				}
			}
			continue
		}
		seen = true
		if isAutoScanStepFinished(status) {
			return autoScanRowFailure(status, scanError, stderr)
		}
		idleSince = r.closeIfAbandoned(table, scanID, idleSince)
	}
}

// closeIfAbandoned looks at a row that still reads as live. It returns since when no runner has worked
// on it, and closes the row when that is too long ago, so the next poll reads why the step failed.
func (r *autoScanRun) closeIfAbandoned(table, scanID string, idleSince time.Time) time.Time {
	if ScanRunAlive(scanID) {
		return time.Time{}
	}
	if idleSince.IsZero() {
		return time.Now()
	}
	if kind, ok := ScanKindByTable(table); ok && time.Since(idleSince) >= abandonedAfter {
		if err := closeAbandonedScanRow(r.ctx, kind, scanID); err != nil {
			log.Printf("[AUTO-SCAN] %s could not close %s row %s: %v", r.sessionID, table, scanID, err)
		}
	}
	return idleSince
}

// runTool is the shape thirteen of the nineteen steps share: call the handler, wait for the row.
func (r *autoScanRun) runTool(tool, table string) error {
	h, body, path, vars := autoScanToolRequest(tool, r)
	if h == nil {
		return fmt.Errorf("no handler wired for %s", tool)
	}
	code, resp := callHandler(h, "POST", path, vars, body)
	if code < 200 || code > 299 {
		return AutoScanRefusal(code, resp)
	}
	scanID := scanIDFrom(resp)
	r.recordStepStart(tool, tool, scanID)
	return r.waitForScanRow(table, scanID)
}

// autoScanToolRequest maps a step to the handler and body the browser sent it.
func autoScanToolRequest(tool string, r *autoScanRun) (http.HandlerFunc, interface{}, string, map[string]string) {
	session := r.sessionID
	fqdnBody := map[string]interface{}{"scope_target_id": r.targetID, "fqdn": r.domain, "auto_scan_session_id": session}

	switch tool {
	case "amass":
		return RunAmassScan, fqdnBody, "/amass/run", nil
	case "sublist3r":
		return RunSublist3rScan, fqdnBody, "/sublist3r/run", nil
	case "assetfinder":
		return RunAssetfinderScan, fqdnBody, "/assetfinder/run", nil
	case "gau":
		return RunGauScan, fqdnBody, "/gau/run", nil
	case "ctl":
		return RunCTLScan, fqdnBody, "/ctl/run", nil
	case "subfinder":
		return RunSubfinderScan, fqdnBody, "/subfinder/run", nil
	case "shuffledns":
		return RunShuffleDNSScan, fqdnBody, "/shuffledns/run", nil
	case "gospider":
		return RunGoSpiderScan, fqdnBody, "/gospider/run", nil
	case "subdomainizer":
		return RunSubdomainizerScan, fqdnBody, "/subdomainizer/run", nil
	case "metadata":
		// The one handler here that finds its target by id. With the fqdn body it answered 400 and the
		// step never ran.
		return RunMetaDataScan, map[string]interface{}{"scope_target_id": r.targetID, "auto_scan_session_id": session}, "/metadata/run", nil
	}
	return nil, nil, "", nil
}

// ---------------------------------------------------------------- the special steps

// consolidate folds the sources into consolidated_subdomains, then applies the subdomain cap.
func (r *autoScanRun) consolidate(stepName string) error {
	// The 3s pause before consolidating is not padding. Consolidation reads rows the previous tool
	// is still committing, and without it a consolidation can run short and read as "the tools
	// found nothing". autoScanSteps.js:531, :849, :1121.
	if !r.sleep(3 * time.Second) {
		return errAutoScanStopped
	}

	code, resp := callHandler(HandleConsolidateSubdomains, "GET",
		"/consolidate-subdomains/"+r.targetID, map[string]string{"id": r.targetID}, nil)
	if code < 200 || code > 299 {
		return fmt.Errorf("The subdomains could not be merged: %s", autoScanAnswerText(code, resp))
	}

	count, err := autoScanCount(r.ctx, `SELECT count(*) FROM consolidated_subdomains WHERE scope_target_id = $1`, r.targetID)
	if err != nil {
		return err
	}
	// `cap > 0 &&` reproduces the client's falsy check (autoScanSteps.js:560). A bare count > cap
	// would arm a brake that is currently OFF whenever the cap is 0, which is a behaviour change
	// disguised as a bug fix.
	if r.config.MaxConsolidatedSubdomains > 0 && count > r.config.MaxConsolidatedSubdomains {
		log.Printf("[AUTO-SCAN] %s pausing at %s: %d consolidated subdomains exceeds the cap of %d",
			r.sessionID, stepName, count, r.config.MaxConsolidatedSubdomains)
		pauseAutoScanAtStep(r.targetID, stepName)
		return errAutoScanPaused
	}
	return nil
}

// liveServerCountQuery counts the servers of a target that answered when they were last asked.
const liveServerCountQuery = `SELECT count(*) FROM target_urls WHERE scope_target_id = $1 AND NOT COALESCE(no_longer_live, false)`

// httpx probes the consolidated set, then applies the live-server cap.
func (r *autoScanRun) httpx(stepName string) error {
	// RunHttpxScan uses the settings saved for the target when the body names none.
	body := map[string]interface{}{"scope_target_id": r.targetID, "fqdn": r.domain, "auto_scan_session_id": r.sessionID}
	code, resp := callHandler(RunHttpxScan, "POST", "/httpx/run", nil, body)
	if code < 200 || code > 299 {
		return AutoScanRefusal(code, resp)
	}
	httpxScanID := scanIDFrom(resp)
	r.recordStepStart("httpx", stepName, httpxScanID)
	if err := r.waitForScanRow("httpx_scans", httpxScanID); err == errAutoScanStopped {
		return err
	} else if err != nil {
		// Recorded here rather than returned: the cap below still has to hold back the later steps,
		// which run on the servers found so far.
		r.recordFailure(stepName, err)
	}

	// 1s settle before counting, matching autoScanSteps.js:630, :944, :1216.
	if !r.sleep(time.Second) {
		return errAutoScanStopped
	}

	count, err := autoScanCount(r.ctx, liveServerCountQuery, r.targetID)
	if err != nil {
		return err
	}
	if r.config.MaxLiveWebServers > 0 && count > r.config.MaxLiveWebServers {
		log.Printf("[AUTO-SCAN] %s pausing at %s: %d live web servers exceeds the cap of %d",
			r.sessionID, stepName, count, r.config.MaxLiveWebServers)
		pauseAutoScanAtStep(r.targetID, stepName)
		return errAutoScanPaused
	}
	return nil
}

// cewl runs CeWL and then waits for the shufflednscustom scan the server chains off it.
//
// This step needs its own waiter and must NOT be folded into runTool. UpdateCeWLScanStatus marks
// the CeWL row 'success' at bruteForceUtils.go:767 BEFORE the shufflednscustom row is inserted
// and before the brute force runs at all. A generic wait-for-terminal-status therefore returns
// while shuffledns is still resolving, and the next consolidation deletes and re-inserts
// consolidated_subdomains against a half-written result set.
func (r *autoScanRun) cewl() error {
	// Snapshot the latest shufflednscustom scan_id BEFORE starting CeWL so a repeat run on this
	// target never matches an older already-completed row before CeWL inserts its new chained row.
	var prevShuffleID string
	_ = autoScanRead(r.ctx, `
		SELECT scan_id::text FROM shufflednscustom_scans
		WHERE scope_target_id = $1 ORDER BY created_at DESC LIMIT 1`, r.targetID, &prevShuffleID)

	code, resp := callHandler(RunCeWLScan, "POST", "/cewl/run",
		nil, map[string]interface{}{"scope_target_id": r.targetID, "fqdn": r.domain, "auto_scan_session_id": r.sessionID})
	if code < 200 || code > 299 {
		return AutoScanRefusal(code, resp)
	}
	cewlScanID := scanIDFrom(resp)
	r.recordStepStart("cewl", "shuffledns_cewl", cewlScanID)
	if err := r.waitForScanRow("cewl_scans", cewlScanID); err != nil {
		return err
	}

	// The brute force below is chained only from a CeWL run that finished 'success'. A cancelled,
	// deleted, or failed CeWL never inserts a shufflednscustom row, so return early rather than
	// sitting out the deadline.
	var cewlStatus string
	if err := autoScanRead(r.ctx, `SELECT status FROM cewl_scans WHERE scan_id = $1`, cewlScanID, &cewlStatus); err != nil || cewlStatus != "success" {
		log.Printf("[AUTO-SCAN] %s cewl finished with status %q (err=%v); skipping shufflednscustom wait", r.sessionID, cewlStatus, err)
		return nil
	}

	// Wait for the NEW chained custom-wordlist brute force row (excluding prevShuffleID). If no new
	// row appears within 2 minutes after CeWL finishes, stop waiting rather than hanging 2 hours.
	spawnDeadline := time.Now().Add(2 * time.Minute)
	deadline := time.Now().Add(2 * time.Hour)
	seenNew := false
	var idleSince time.Time
	for time.Now().Before(deadline) {
		if !r.sleep(scanPollInterval) {
			return errAutoScanStopped
		}
		var newScanID, status, scanError, stderr string
		err := dbPool.QueryRow(r.ctx, `
			SELECT scan_id::text, status, COALESCE(error, ''), COALESCE(stderr, '') FROM shufflednscustom_scans
			WHERE scope_target_id = $1
			  AND ($2 = '' OR scan_id::text <> $2)
			ORDER BY created_at DESC LIMIT 1`, r.targetID, prevShuffleID).Scan(&newScanID, &status, &scanError, &stderr)
		if err != nil {
			if r.ctx.Err() != nil {
				return errAutoScanStopped
			}
			if !seenNew && errors.Is(err, pgx.ErrNoRows) && time.Now().After(spawnDeadline) {
				log.Printf("[AUTO-SCAN] %s no chained shufflednscustom row appeared after cewl; continuing", r.sessionID)
				return nil
			}
			continue
		}
		seenNew = true
		if isAutoScanStepFinished(status) {
			// 5s trailing buffer, autoScanSteps.js:828.
			if !r.sleep(5 * time.Second) {
				return errAutoScanStopped
			}
			return autoScanRowFailure(status, scanError, stderr)
		}
		idleSince = r.closeIfAbandoned("shufflednscustom_scans", newScanID, idleSince)
	}
	return errors.New("The brute force with the CeWL word list did not finish within 2 hours.")
}

func (r *autoScanRun) nucleiScreenshot() error {
	code, resp := callHandler(RunNucleiScreenshotScan, "POST",
		"/scopetarget/"+r.targetID+"/nuclei-screenshot/run",
		map[string]string{"id": r.targetID},
		map[string]interface{}{"fqdn": r.domain, "auto_scan_session_id": r.sessionID})
	if code < 200 || code > 299 {
		return AutoScanRefusal(code, resp)
	}
	screenshotScanID := scanIDFrom(resp)
	r.recordStepStart("nuclei_screenshot", "nuclei-screenshot", screenshotScanID)
	return r.waitForScanRow("nuclei_screenshots", screenshotScanID)
}

// AutoScanNucleiStep is set by package main at startup. It prepares the nuclei config exactly as
// the browser did and starts the scan, returning the scan id to wait on.
var AutoScanNucleiStep func(targetID, sessionID string) (string, error)

// nuclei is last and has its own shape: it skips entirely when there is nothing to scan.
func (r *autoScanRun) nuclei() error {
	targets, err := autoScanCount(r.ctx, liveServerCountQuery, r.targetID)
	if err != nil {
		return err
	}
	if targets == 0 {
		// The client returns early here rather than starting a scan with no targets
		// (autoScanSteps.js:1420). Starting one would record a scan that could not have found
		// anything, which reads later as "nuclei found nothing".
		log.Printf("[AUTO-SCAN] %s: no nuclei targets, skipping", r.sessionID)
		return nil
	}
	// startNucleiScan and the nuclei-config handlers live in package main, which imports utils, so
	// utils cannot call them. main registers the step here at startup instead. The hook also does
	// the config write the browser did (merge the stored config with the default templates and
	// severities, force target_mode "httpx", save it back) -- startNucleiScan re-reads that row
	// rather than using the caller's values, so skipping the write would silently run nuclei
	// against whatever mode was last stored.
	if AutoScanNucleiStep == nil {
		return fmt.Errorf("nuclei step is not registered")
	}
	scanID, err := AutoScanNucleiStep(r.targetID, r.sessionID)
	if err != nil {
		return err
	}
	if scanID == "" {
		log.Printf("[AUTO-SCAN] %s: no live web server for nuclei, skipping", r.sessionID)
		return nil
	}
	r.recordStepStart("nuclei", "nuclei", scanID)
	return r.waitForScanRow("nuclei_scans", scanID)
}

// ---------------------------------------------------------------- run helpers

// sleep waits, but returns false the moment the run is stopping, so a cancel does not have to wait
// out a five second pause.
func (r *autoScanRun) sleep(d time.Duration) bool {
	select {
	case <-r.ctx.Done():
		return false
	case <-time.After(d):
		return !r.cancelled()
	}
}

func (r *autoScanRun) cancelled() bool {
	var cancelled bool
	err := dbPool.QueryRow(context.Background(),
		`SELECT COALESCE(is_cancelled, false) FROM auto_scan_state WHERE scope_target_id = $1`,
		r.targetID).Scan(&cancelled)
	return err == nil && cancelled
}

// paused waits for the database, because a run that cannot read the flag must not go on.
func (r *autoScanRun) paused() bool {
	var paused bool
	err := autoScanRead(r.ctx,
		`SELECT COALESCE(is_paused, false) FROM auto_scan_state WHERE scope_target_id = $1`,
		r.targetID, &paused)
	return err == nil && paused
}

func (r *autoScanRun) shouldStop() (bool, string) {
	if r.ctx.Err() != nil {
		return true, "run cancelled"
	}
	if r.cancelled() {
		return true, "cancelled by operator"
	}
	return false, ""
}

// waitWhilePaused holds the sequence while is_paused is set, returning false if the run should end
// instead of resuming. The browser polled every 2s for the same purpose.
func (r *autoScanRun) waitWhilePaused(stepName string) bool {
	log.Printf("[AUTO-SCAN] %s paused before %s", r.sessionID, stepName)
	for {
		if !r.sleep(2 * time.Second) {
			return false
		}
		if r.cancelled() {
			return false
		}
		if !r.paused() && r.ctx.Err() == nil {
			log.Printf("[AUTO-SCAN] %s resumed at %s", r.sessionID, stepName)
			return true
		}
	}
}

// maxAutoScanReason keeps a reason short enough for one line of the run panel.
const maxAutoScanReason = 200

// shortReason turns tool output into one short line. The last line is the one that says why a tool
// gave up, so that is the one kept.
func shortReason(s string) string {
	line := ""
	for _, l := range strings.FieldsFunc(stripANSI(s), func(c rune) bool { return c == '\n' || c == '\r' }) {
		if l = strings.TrimSpace(l); l != "" {
			line = l
		}
	}
	if runes := []rune(line); len(runes) > maxAutoScanReason {
		line = strings.TrimSpace(string(runes[:maxAutoScanReason])) + "..."
	}
	return line
}

// autoScanAnswerText is the sentence inside a handler's refusal, which is plain text from some
// handlers and {"error": ..., "message": ...} from others.
func autoScanAnswerText(code int, resp []byte) string {
	var body struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	text := string(resp)
	if json.Unmarshal(resp, &body) == nil {
		if body.Message != "" {
			text = body.Message
		} else if body.Error != "" {
			text = body.Error
		}
	}
	if text = shortReason(text); text == "" {
		text = fmt.Sprintf("the api answered %d.", code)
	}
	return text
}

// AutoScanRefusal is the reason recorded for a step whose tool would not start.
func AutoScanRefusal(code int, resp []byte) error {
	return fmt.Errorf("Could not start: %s", autoScanAnswerText(code, resp))
}

// autoScanRowFailure says why a finished scan row counts as a failed step, or nil when it does not.
// A partial scan kept its results, so it is not a failure.
func autoScanRowFailure(status, scanError, stderr string) error {
	var plain string
	switch status {
	case "failed", "error":
		plain = "The scan failed. Open its log for the reason."
	case "aborted":
		plain = "The scan was stopped before it finished."
	case "timeout":
		plain = "The scan ran out of time."
	case "cancelled":
		return errors.New("The scan was cancelled before it finished.")
	default:
		return nil
	}
	if reason := shortReason(scanError); reason != "" {
		return errors.New(reason)
	}
	if reason := shortReason(stderr); reason != "" {
		return errors.New(reason)
	}
	return errors.New(plain)
}

// autoScanStepLabels are the names the client shows for the steps (autoScanConstants.js).
var autoScanStepLabels = map[string]string{
	"amass": "Amass Enum", "sublist3r": "Passive OSINT", "assetfinder": "Assetfinder", "gau": "GAU",
	"ctl": "CTL", "subfinder": "Subfinder",
	"consolidate": "Consolidate (round 1)", "httpx": "httpx (round 1)",
	"shuffledns": "ShuffleDNS", "shuffledns_cewl": "CeWL and ShuffleDNS",
	"consolidate_round2": "Consolidate (round 2)", "httpx_round2": "httpx (round 2)",
	"gospider": "GoSpider", "subdomainizer": "Subdomainizer",
	"consolidate_round3": "Consolidate (round 3)", "httpx_round3": "httpx (round 3)",
	"nuclei-screenshot": "Screenshots", "metadata": "Metadata", "nuclei": "Nuclei",
}

// recordFailure keeps the reason a step failed on the session.
func (r *autoScanRun) recordFailure(stepName string, err error) {
	log.Printf("[AUTO-SCAN] %s step %s failed: %v (continuing)", r.sessionID, stepName, err)
	reason := shortReason(err.Error())
	if reason == "" {
		reason = "It failed without a reason."
	}
	if r.failedSteps == nil {
		r.failedSteps = map[string]string{}
	}
	r.failedSteps[stepName] = reason
	recordAutoScanFailedSteps(r.sessionID, r.failedSteps)
}

// failureSummary is the session's error message, such as "2 of 14 steps failed: Nuclei, Metadata",
// or "" when every step that ran worked.
func (r *autoScanRun) failureSummary() string {
	var names []string
	for _, step := range autoScanSequence() {
		if _, failed := r.failedSteps[step.Name]; failed {
			names = append(names, autoScanStepLabels[step.Name])
		}
	}
	if len(names) == 0 {
		return ""
	}
	unit := "steps"
	if len(r.stepsRun) == 1 {
		unit = "step"
	}
	return fmt.Sprintf("%d of %d %s failed: %s", len(names), len(r.stepsRun), unit, strings.Join(names, ", "))
}
