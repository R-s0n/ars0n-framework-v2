package utils

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// ScreenshotLogWriter is a custom writer that logs each line with a prefix
type ScreenshotLogWriter struct {
	prefix string
}

func (slw *ScreenshotLogWriter) Write(p []byte) (n int, err error) {
	output := string(p)
	lines := strings.Split(strings.TrimRight(output, "\n\r"), "\n")
	for _, line := range lines {
		if line != "" {
			log.Printf("%s %s", slw.prefix, line)
		}
	}
	return len(p), nil
}

// NucleiScreenshotStatus represents the status of a Nuclei screenshot scan
type NucleiScreenshotStatus struct {
	ID                string         `json:"id"`
	ScanID            string         `json:"scan_id"`
	Domain            string         `json:"domain"`
	Status            string         `json:"status"`
	Result            sql.NullString `json:"result"`
	Error             sql.NullString `json:"error"`
	StdOut            sql.NullString `json:"stdout"`
	StdErr            sql.NullString `json:"stderr"`
	Command           sql.NullString `json:"command"`
	ExecTime          sql.NullString `json:"execution_time"`
	CreatedAt         time.Time      `json:"created_at"`
	ScopeTargetID     string         `json:"scope_target_id"`
	AutoScanSessionID sql.NullString `json:"auto_scan_session_id"`
}

// RunNucleiScreenshotScan handles the HTTP request to start a new Nuclei screenshot scan
func RunNucleiScreenshotScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID     string  `json:"scope_target_id,omitempty"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	_ = json.NewDecoder(r.Body).Decode(&payload)

	// The same run is served with the id in the path and with the id in the body.
	scopeTargetID := mux.Vars(r)["id"]
	if scopeTargetID == "" {
		if payload.ScopeTargetID == "" {
			http.Error(w, "Scope target ID is required", http.StatusBadRequest)
			return
		}
		var ok bool
		if scopeTargetID, _, ok = wildcardRunTarget(w, r, payload.ScopeTargetID, ""); !ok {
			return
		}
	}

	log.Printf("[INFO] Starting Nuclei screenshot scan for scope target ID: %s", scopeTargetID)

	scanID := uuid.New().String()
	log.Printf("[INFO] Generated scan ID: %s", scanID)

	var domain string
	err := dbPool.QueryRow(context.Background(),
		`SELECT TRIM(LEADING '*.' FROM scope_target) FROM scope_targets WHERE id = $1`,
		scopeTargetID).Scan(&domain)
	if err != nil {
		log.Printf("[ERROR] Failed to get domain: %v", err)
		http.Error(w, "Failed to get domain", http.StatusInternalServerError)
		return
	}

	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO nuclei_screenshots (scan_id, domain, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO nuclei_screenshots (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to insert scan record for scope target %s: %v", scopeTargetID, err)
		http.Error(w, fmt.Sprintf("Failed to insert scan record: %v", err), http.StatusInternalServerError)
		return
	}
	log.Printf("[INFO] Successfully inserted initial scan record for scan ID: %s", scanID)

	go ExecuteAndParseNucleiScreenshotScan(scanID, domain)

	json.NewEncoder(w).Encode(map[string]string{
		"scan_id": scanID,
	})
}

var nucleiScreenshotBaseArity = map[string]int{
	"-t": 1, "-list": 1, "-headless": 0, "-rl": 1,
	"-timeout": 1, "-retries": 1, "-hbs": 1, "-H": 1, "-sc": 0,
}

// buildNucleiScreenshotCommand builds the screenshot argument vector.
//
// PURE, and argv rather than a shell string, which is what makes wiring this step safe at all: the
// values below now travel as separate process arguments instead of being interpolated into a
// `bash -c` command. The default command is pinned by TestNucleiScreenshotDefaultCommand. -c and -bs
// are left out because they do nothing here: the pages open at once are -hbs alone, as measured.
func buildNucleiScreenshotCommand(tool WildcardTool, settings map[string]any) ([]string, []string) {
	return buildNucleiScreenshotCommandWithList("/urls.txt", tool, settings)
}

func buildNucleiScreenshotCommandWithList(listPath string, tool WildcardTool, settings map[string]any) ([]string, []string) {

	base := []string{
		"-t", "/root/nuclei-templates/headless/screenshot.yaml",
		"-list", listPath,
		"-headless",
		"-hbs", strconv.Itoa(screenshotPages()),
		"-timeout", "10",
		"-retries", "1",
	}

	overlay := wildcardOverlay{
		tool:      tool,
		settings:  settings,
		baseArity: nucleiScreenshotBaseArity,
	}
	args, notes := overlay.apply(base)
	if at := wildcardFlagIndex(args, nucleiScreenshotBaseArity, "-hbs"); at >= 0 &&
		flagNumber(args, nucleiScreenshotBaseArity, "-hbs", defaultScreenshotPages) > maxHeadlessPages {
		args[at+1] = strconv.Itoa(maxHeadlessPages)
		notes = append(notes, fmt.Sprintf("Pages at once was lowered to %d, the most the Nuclei container can hold.", maxHeadlessPages))
	}

	argv := append([]string{"docker", "exec", "ars0n-framework-v2-nuclei-1", "nuclei"}, args...)
	return argv, notes
}

// tryAgain opens the pages without an image once more, one at a time, because a page that did not load
// beside others often loads alone. argv is the command of the first run and listPath its list of pages.
func (s nucleiScreenshotRun) tryAgain(ctx context.Context, scanID, scopeTargetID string, argv []string, listPath string, missing []string) (results, stillMissing []string) {
	if len(missing) == 0 || ctx.Err() != nil {
		return nil, missing
	}
	again := nucleiScreenshotRun{id: s.id + "-again", rowOf: s.rowOf}
	defer again.cleanup(ctx)
	writeCtx, writeCancel := scanHousekeepingCtx(ctx)
	err := writeContainerFile(writeCtx, nucleiContainer, listPath, strings.Join(missing, "\n")+"\n")
	writeCancel()
	if err != nil {
		log.Printf("[WARN] The pages without a screenshot could not be tried again: %v", err)
		return nil, missing
	}
	argv = slices.Clone(argv)
	for i, arg := range argv {
		if i > 0 && argv[i-1] == "-hbs" {
			argv[i] = "1"
		} else if arg == s.templateArgs()[1] {
			argv[i] = again.templateArgs()[1]
		}
	}
	log.Printf("[INFO] Scan %s tries %d pages without a screenshot again", scanID, len(missing))
	limit := screenshotTimeLimit(len(missing), 1)
	if limit > maxScreenshotRetryTime {
		limit = maxScreenshotRetryTime
	}
	runCtx, runCancel := RunWithTimeLimit(ctx, limit)
	defer runCancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, argv)
	out, err := cmd.CombinedOutput()
	stopWatch()
	if err != nil {
		log.Printf("[WARN] The second try for screenshots of scan %s ended early: %v %s", scanID, err, nucleiFailureReason(err, string(out)))
	}
	results, stillMissing, err = again.collect(ctx, scopeTargetID, missing)
	if err != nil {
		return nil, missing
	}
	return results, stillMissing
}

// ExecuteAndParseNucleiScreenshotScan runs the Nuclei screenshot scan and processes its results
func ExecuteAndParseNucleiScreenshotScan(scanID, domain string) {
	log.Printf("[INFO] Starting Nuclei screenshot scan execution for scan ID: %s", scanID)
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("nuclei_screenshot", scanID)
	defer finishRun()
	if ScanStopped(ctx, "nuclei_screenshot", scanID) {
		return
	}

	// Get scope target ID and latest httpx results
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target_id FROM nuclei_screenshots WHERE scan_id = $1`,
		scanID).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scope target ID: %v", err)
		UpdateNucleiScreenshotScanStatus(scanID, "error", "", fmt.Sprintf("Failed to get scope target ID: %v", err), "", time.Since(startTime).String())
		return
	}

	// Get latest httpx results
	urls, leftOut, err := LiveWebServersInScope(context.Background(), scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get httpx results: %v", err)
		UpdateNucleiScreenshotScanStatus(scanID, "error", "", noLiveServersReason(err), "", time.Since(startTime).String())
		return
	}

	defer NoteLeftOut("nuclei_screenshot", scanID, leftOut)

	log.Printf("[INFO] Processed %d URLs for scan ID: %s", len(urls), scanID)

	// Write the target list to a unique per-scan temp file over stdin so concurrent screenshot
	// scans cannot overwrite each other's /urls.txt.
	urlsFileID := scanID
	if !IsSafeIdentifier(urlsFileID) {
		urlsFileID = uuid.New().String()
	}
	urlsPath := fmt.Sprintf("/tmp/screenshot_urls_%s.txt", urlsFileID)

	hkWriteCtx, hkWriteCancel := scanHousekeepingCtx(ctx)
	writeURLs := exec.CommandContext(hkWriteCtx, "docker", "exec", "-i", "ars0n-framework-v2-nuclei-1", "sh", "-c", `cat > "$1"`, "_", urlsPath)
	writeURLs.Stdin = strings.NewReader(strings.Join(urls, "\n") + "\n")
	var writeErrOut bytes.Buffer
	writeURLs.Stderr = &writeErrOut
	writeErr := writeURLs.Run()
	hkWriteCancel()
	if writeErr != nil {
		log.Printf("[ERROR] Failed to write the screenshot target list into the container for scan ID %s: %v", scanID, writeErr)
		UpdateNucleiScreenshotScanStatus(scanID, "error", "",
			fmt.Sprintf("Failed to write %s into the nuclei container: %v\nStderr: %s", urlsPath, writeErr, writeErrOut.String()),
			writeURLs.String(), time.Since(startTime).String())
		return
	}
	defer func() {
		rmCtx, rmCancel := scanHousekeepingCtx(ctx)
		_ = exec.CommandContext(rmCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "rm", "-f", urlsPath).Run()
		rmCancel()
	}()

	if ScanStopped(ctx, "nuclei_screenshot", scanID) {
		return
	}

	screenshotTool, screenshotSettings := wildcardRunnerSettings(scopeTargetID, "nuclei-screenshot")
	if len(screenshotSettings) > 0 {
		log.Printf("[INFO] Nuclei screenshot is running with %d stored Wildcard settings for scope target %s",
			len(screenshotSettings), scopeTargetID)
	}

	argv, settingNotes := buildNucleiScreenshotCommandWithList(urlsPath, screenshotTool, screenshotSettings)
	shots := newNucleiScreenshotRun(scanID)
	defer shots.cleanup(ctx)
	argv = append(argv, shots.templateArgs()...)
	argv = append(argv, nucleiBrowserScopeArgs(LoadScanScope(scopeTargetID))...)
	for _, note := range settingNotes {
		log.Printf("[INFO] Nuclei screenshot settings: %s", note)
	}
	releaseSlot, ok := takeHeadlessSlot(ctx, "nuclei_screenshot", scanID)
	if !ok {
		ScanStopped(ctx, "nuclei_screenshot", scanID)
		return
	}
	defer releaseSlot()
	pages := flagNumber(argv, nucleiScreenshotBaseArity, "-hbs", defaultScreenshotPages)
	runCtx, runCancel := RunWithTimeLimit(ctx, screenshotTimeLimit(len(urls), pages))
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, argv)
	log.Printf("[INFO] Prepared Nuclei command for scan ID %s: %s", scanID, MaskedCommand(cmd.Args))

	var stdout, stderr bytes.Buffer
	stdoutWriter := &ScreenshotLogWriter{prefix: "[NUCLEI-SCREENSHOT]"}
	stderrWriter := &ScreenshotLogWriter{prefix: "[NUCLEI-SCREENSHOT-ERR]"}

	cmd.Stdout = io.MultiWriter(&stdout, stdoutWriter)
	cmd.Stderr = io.MultiWriter(&stderr, stderrWriter)

	// Execute the command
	log.Printf("[INFO] Executing Nuclei screenshot command for scan ID: %s", scanID)
	log.Printf("[INFO] Nuclei screenshot scan started, streaming output...")
	err = cmd.Run()
	stopWatch()
	limitCause, isLimitStop := ScanStopCauseOf(runCtx)
	isLimitStop = isLimitStop && limitCause.By == "limit"
	runCancel()
	if isLimitStop {
		RecordScanStop(context.Background(), "nuclei_screenshot", scanID, limitCause)
	}
	isCancelled := isLimitStop || ScanStopped(ctx, "nuclei_screenshot", scanID)
	// Images that were taken before Nuclei stopped are kept, so a failure is reported further down.
	failure := ""
	if err != nil && !isCancelled {
		log.Printf("[ERROR] Nuclei command failed for scan ID %s: %v", scanID, err)
		failure = fmt.Sprintf("Nuclei stopped: %s", nucleiFailureReason(err, stderr.String()))
	} else if !isCancelled {
		log.Printf("[INFO] Successfully completed Nuclei screenshot scan for scan ID: %s", scanID)
		log.Printf("[INFO] Scan duration for %s: %s", scanID, time.Since(startTime).String())
	} else {
		log.Printf("[INFO] Nuclei screenshot scan %s stopped; salvaging screenshots already written", scanID)
	}

	results, missing, err := shots.collect(ctx, scopeTargetID, urls)
	if err != nil {
		if isCancelled {
			UpdateNucleiScreenshotScanStatus(scanID, "cancelled", "", stderr.String(), MaskedCommand(cmd.Args), time.Since(startTime).String())
			return
		}
		log.Printf("[ERROR] Screenshots of scan %s: %v", scanID, err)
		UpdateNucleiScreenshotScanStatus(scanID, "error", "", strings.TrimSpace(failure+"\n"+err.Error()), MaskedCommand(cmd.Args), time.Since(startTime).String())
		return
	}
	if !isCancelled && failure == "" {
		var more []string
		more, missing = shots.tryAgain(ctx, scanID, scopeTargetID, argv, urlsPath, missing)
		results = append(results, more...)
		isCancelled = ScanStopped(ctx, "nuclei_screenshot", scanID)
	}

	finalStatus := "success"
	report := stderr.String()
	if isCancelled {
		finalStatus = "cancelled"
	} else if note := strings.TrimSpace(failure + "\n" + missingScreenshotsNote(missing, len(urls))); note != "" {
		if len(results) == 0 || failure != "" {
			finalStatus = "error"
		}
		report = strings.TrimSpace(report + "\n" + note)
		if _, err := dbPool.Exec(context.Background(),
			`UPDATE nuclei_screenshots SET error = $1 WHERE scan_id = $2`, note, scanID); err != nil {
			log.Printf("[ERROR] Failed to record the missing screenshots of scan %s: %v", scanID, err)
		}
	}
	// Update scan status with results
	UpdateNucleiScreenshotScanStatus(
		scanID,
		finalStatus,
		strings.Join(results, "\n"),
		report,
		MaskedCommand(cmd.Args),
		time.Since(startTime).String(),
	)
}

// UpdateNucleiScreenshotScanStatus updates the status of a Nuclei screenshot scan
func UpdateNucleiScreenshotScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating Nuclei screenshot scan status for %s to %s", scanID, status)
	query := `UPDATE nuclei_screenshots SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := SaveScanRow(query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update Nuclei screenshot scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated Nuclei screenshot scan status for %s", scanID)
	}
}

// GetNucleiScreenshotScanStatus retrieves the status of a Nuclei screenshot scan
func GetNucleiScreenshotScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	var scan NucleiScreenshotStatus
	query := `SELECT id, scan_id, domain, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM nuclei_screenshots WHERE scan_id = $1`
	err := dbPool.QueryRow(context.Background(), query, scanID).Scan(
		&scan.ID,
		&scan.ScanID,
		&scan.Domain,
		&scan.Status,
		&scan.Result,
		&scan.Error,
		&scan.StdOut,
		&scan.StdErr,
		&scan.Command,
		&scan.ExecTime,
		&scan.CreatedAt,
		&scan.ScopeTargetID,
		&scan.AutoScanSessionID,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			http.Error(w, "Scan not found", http.StatusNotFound)
		} else {
			log.Printf("[ERROR] Failed to get scan status: %v", err)
			http.Error(w, "Failed to get scan status", http.StatusInternalServerError)
		}
		return
	}

	response := map[string]interface{}{
		"id":                   scan.ID,
		"scan_id":              scan.ScanID,
		"domain":               scan.Domain,
		"status":               scan.Status,
		"result":               nullStringToString(scan.Result),
		"error":                nullStringToString(scan.Error),
		"stdout":               nullStringToString(scan.StdOut),
		"stderr":               nullStringToString(scan.StdErr),
		"command":              nullStringToString(scan.Command),
		"execution_time":       nullStringToString(scan.ExecTime),
		"created_at":           scan.CreatedAt.Format(time.RFC3339),
		"scope_target_id":      scan.ScopeTargetID,
		"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// GetNucleiScreenshotScansForScopeTarget retrieves all Nuclei screenshot scans for a scope target
func GetNucleiScreenshotScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	query := `SELECT id, scan_id, domain, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM nuclei_screenshots WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan NucleiScreenshotStatus
		err := rows.Scan(
			&scan.ID,
			&scan.ScanID,
			&scan.Domain,
			&scan.Status,
			&scan.Result,
			&scan.Error,
			&scan.StdOut,
			&scan.StdErr,
			&scan.Command,
			&scan.ExecTime,
			&scan.CreatedAt,
			&scan.ScopeTargetID,
			&scan.AutoScanSessionID,
		)
		if err != nil {
			log.Printf("[ERROR] Failed to scan row: %v", err)
			continue
		}

		scans = append(scans, map[string]interface{}{
			"id":                   scan.ID,
			"scan_id":              scan.ScanID,
			"domain":               scan.Domain,
			"status":               scan.Status,
			"result":               nullStringToString(scan.Result),
			"error":                nullStringToString(scan.Error),
			"stdout":               nullStringToString(scan.StdOut),
			"stderr":               nullStringToString(scan.StdErr),
			"command":              nullStringToString(scan.Command),
			"execution_time":       nullStringToString(scan.ExecTime),
			"created_at":           scan.CreatedAt.Format(time.RFC3339),
			"scope_target_id":      scan.ScopeTargetID,
			"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

// UpdateTargetURLFromScreenshot updates the screenshot for a target URL scoped to scopeTargetID.
func UpdateTargetURLFromScreenshot(scopeTargetID, url, screenshot string) error {
	log.Printf("[DEBUG] Updating screenshot for URL: %s", url)
	log.Printf("[DEBUG] Screenshot data length: %d", len(screenshot))

	// Normalize the URL
	url = NormalizeURL(url)
	log.Printf("[DEBUG] Normalized URL: %s", url)

	// Check if target URL exists (scoped to scopeTargetID when supplied so overlapping targets
	// cannot overwrite each other's screenshots).
	var existingID string
	var err error
	if scopeTargetID != "" {
		err = dbPool.QueryRow(context.Background(),
			`SELECT id FROM target_urls WHERE url = $1 AND scope_target_id = $2`,
			url, scopeTargetID).Scan(&existingID)
	} else {
		err = dbPool.QueryRow(context.Background(),
			`SELECT id FROM target_urls WHERE url = $1`,
			url).Scan(&existingID)
	}

	if err == pgx.ErrNoRows {
		log.Printf("[WARN] No target URL found for %s, cannot update screenshot", url)
		return fmt.Errorf("no target URL found for %s", url)
	} else if err != nil {
		log.Printf("[ERROR] Error checking for existing target URL: %v", err)
		return fmt.Errorf("error checking for existing target URL: %v", err)
	}

	log.Printf("[DEBUG] Found existing target URL with ID: %s", existingID)

	// Decode base64 screenshot into raw bytes and store in target_url_screenshots (BYTEA)
	// while clearing target_urls.screenshot to eliminate base64 TOAST bloat on target_urls.
	contentType := "image/png"
	b64 := strings.TrimSpace(screenshot)
	if idx := strings.Index(b64, "base64,"); idx != -1 {
		prefix := b64[:idx]
		if strings.HasPrefix(prefix, "data:") {
			if semi := strings.Index(prefix, ";"); semi > len("data:") {
				contentType = strings.TrimSpace(prefix[len("data:"):semi])
			}
		}
		b64 = b64[idx+len("base64,"):]
	}
	imgBytes, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(strings.ReplaceAll(b64, "\n", ""), "\r", ""))
	if err != nil {
		log.Printf("[ERROR] Failed to decode base64 screenshot for URL %s: %v", url, err)
		return fmt.Errorf("failed to decode base64 screenshot: %w", err)
	}
	if len(imgBytes) == 0 {
		return fmt.Errorf("screenshot data is empty for %s", url)
	}

	tx, err := dbPool.Begin(context.Background())
	if err != nil {
		return fmt.Errorf("failed to start screenshot transaction: %w", err)
	}
	defer tx.Rollback(context.Background())

	if _, err := tx.Exec(context.Background(),
		`INSERT INTO target_url_screenshots (target_url_id, content_type, data, byte_size, updated_at)
		 VALUES ($1, $2, $3, $4, NOW())
		 ON CONFLICT (target_url_id) DO UPDATE SET
			content_type = EXCLUDED.content_type,
			data = EXCLUDED.data,
			byte_size = EXCLUDED.byte_size,
			updated_at = NOW()`,
		existingID, contentType, imgBytes, len(imgBytes)); err != nil {
		log.Printf("[ERROR] Failed to upsert target_url_screenshots: %v", err)
		return fmt.Errorf("failed to upsert target URL screenshot: %w", err)
	}

	result, err := tx.Exec(context.Background(),
		`UPDATE target_urls SET
			screenshot = NULL,
			updated_at = NOW()
		WHERE id = $1`,
		existingID)
	if err != nil {
		log.Printf("[ERROR] Failed to update target_urls timestamp: %v", err)
		return fmt.Errorf("failed to update target URL timestamp: %w", err)
	}

	if err := tx.Commit(context.Background()); err != nil {
		return fmt.Errorf("failed to commit target URL screenshot: %w", err)
	}

	rowsAffected := result.RowsAffected()
	log.Printf("[DEBUG] Successfully stored %d-byte screenshot for URL: %s (rows affected: %d)", len(imgBytes), url, rowsAffected)
	return nil
}
