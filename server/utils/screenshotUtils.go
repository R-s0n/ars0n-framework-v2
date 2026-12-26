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
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	var payload struct {
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	_ = json.NewDecoder(r.Body).Decode(&payload)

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
	"-t": 1, "-list": 1, "-headless": 0, "-c": 1, "-rl": 1,
	"-timeout": 1, "-retries": 1, "-bs": 1, "-H": 1, "-sc": 0,
}

// buildNucleiScreenshotCommand builds the screenshot argument vector.
//
// PURE, and argv rather than a shell string, which is what makes wiring this step safe at all: the
// values below now travel as separate process arguments instead of being interpolated into a
// `bash -c` command. With an empty settings map the nuclei flag sequence is exactly what it has
// always been, pinned by TestNucleiScreenshotDefaultCommandIsUnchanged.
func buildNucleiScreenshotCommand(customUserAgent, customHeader string,
	tool WildcardTool, settings map[string]any) ([]string, []string) {
	return buildNucleiScreenshotCommandWithList("/urls.txt", customUserAgent, customHeader, tool, settings)
}

func buildNucleiScreenshotCommandWithList(listPath, customUserAgent, customHeader string,
	tool WildcardTool, settings map[string]any) ([]string, []string) {

	base := []string{
		"-t", "/root/nuclei-templates/headless/screenshot.yaml",
		"-list", listPath,
		"-headless",
		"-c", "25",
		"-rl", "150",
		"-timeout", "10",
		"-retries", "1",
		"-bs", "25",
	}
	if customHeader != "" {
		base = append(base, "-H", customHeader)
	}
	if customUserAgent != "" {
		base = append(base, "-H", "User-Agent: "+customUserAgent)
	}

	overlay := wildcardOverlay{
		tool:      tool,
		settings:  settings,
		baseArity: nucleiScreenshotBaseArity,
	}
	args, notes := overlay.apply(base)

	argv := append([]string{"docker", "exec", "ars0n-framework-v2-nuclei-1", "nuclei"}, args...)
	return argv, notes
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

	// Get custom HTTP settings
	customUserAgent, customHeader := GetCustomHTTPSettings()
	log.Printf("[DEBUG] Custom User Agent: %s", customUserAgent)
	log.Printf("[DEBUG] Custom Header: %s", customHeader)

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
	var httpxResults string
	err = dbPool.QueryRow(context.Background(), `
		SELECT result 
		FROM httpx_scans 
		WHERE scope_target_id = $1 
		AND status = 'success' 
		ORDER BY created_at DESC 
		LIMIT 1`, scopeTargetID).Scan(&httpxResults)
	if err != nil {
		log.Printf("[ERROR] Failed to get httpx results: %v", err)
		UpdateNucleiScreenshotScanStatus(scanID, "error", "", fmt.Sprintf("Failed to get httpx results: %v", err), "", time.Since(startTime).String())
		return
	}

	// Process httpx results and get URLs
	var urls []string
	for _, line := range strings.Split(httpxResults, "\n") {
		if line == "" {
			continue
		}
		var result struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			log.Printf("[WARN] Failed to parse httpx result line for scan ID %s: %v", scanID, err)
			continue
		}
		if result.URL != "" {
			urls = append(urls, result.URL)
		}
	}

	log.Printf("[INFO] Processed %d URLs for scan ID: %s", len(urls), scanID)

	if len(urls) == 0 {
		log.Printf("[ERROR] No valid URLs found in httpx results for scan ID: %s", scanID)
		UpdateNucleiScreenshotScanStatus(scanID, "error", "", "No valid URLs found in httpx results", "", time.Since(startTime).String())
		return
	}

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

	argv, settingNotes := buildNucleiScreenshotCommandWithList(urlsPath, customUserAgent, customHeader, screenshotTool, screenshotSettings)
	for _, note := range settingNotes {
		log.Printf("[INFO] Nuclei screenshot settings: %s", note)
	}
	runCtx, runCancel := RunWithTimeLimit(ctx, ScanWallClockTimeout(45*time.Minute))
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, argv)
	log.Printf("[INFO] Prepared Nuclei command for scan ID %s: %s", scanID, cmd.String())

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
	if err != nil && !isCancelled {
		log.Printf("[ERROR] Nuclei command failed for scan ID %s: %v", scanID, err)
		UpdateNucleiScreenshotScanStatus(
			scanID,
			"error",
			stdout.String(),
			fmt.Sprintf("Command failed: %v\nStderr: %s", err, stderr.String()),
			cmd.String(),
			time.Since(startTime).String(),
		)
		return
	}

	if !isCancelled {
		log.Printf("[INFO] Successfully completed Nuclei screenshot scan for scan ID: %s", scanID)
		log.Printf("[INFO] Scan duration for %s: %s", scanID, time.Since(startTime).String())
	} else {
		log.Printf("[INFO] Nuclei screenshot scan %s stopped; salvaging screenshots already written", scanID)
	}

	// Read and process screenshot files (RC3 housekeeping context so salvage works after cancel)
	var results []string
	lsCtx, lsCancel := scanHousekeepingCtx(ctx)
	screenshotFiles, err := exec.CommandContext(lsCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "ls", "/app/screenshots/").Output()
	lsCancel()
	if err != nil {
		if isCancelled {
			UpdateNucleiScreenshotScanStatus(scanID, "cancelled", "", stderr.String(), cmd.String(), time.Since(startTime).String())
			return
		}
		log.Printf("[ERROR] Failed to list screenshot files for scan ID %s: %v", scanID, err)
		UpdateNucleiScreenshotScanStatus(
			scanID,
			"error",
			"",
			fmt.Sprintf("Failed to list screenshot files: %v", err),
			cmd.String(),
			time.Since(startTime).String(),
		)
		return
	}

	log.Printf("[DEBUG] Found screenshot files: %s", string(screenshotFiles))
	fileList := strings.Split(string(screenshotFiles), "\n")
	log.Printf("[DEBUG] Processing %d screenshot files", len(fileList))

	for _, file := range fileList {
		if file == "" || !strings.HasSuffix(file, ".png") {
			log.Printf("[DEBUG] Skipping invalid file: %s", file)
			continue
		}

		log.Printf("[DEBUG] Processing screenshot file: %s", file)

		// Read the screenshot file
		catCtx, catCancel := scanHousekeepingCtx(ctx)
		imgData, err := exec.CommandContext(catCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "cat", "/app/screenshots/"+file).Output()
		catCancel()
		if err != nil {
			log.Printf("[WARN] Failed to read screenshot file %s: %v", file, err)
			continue
		}
		log.Printf("[DEBUG] Read screenshot file, size: %d bytes", len(imgData))

		// Convert the URL-safe filename back to a real URL
		url := strings.TrimSuffix(file, ".png")
		url = strings.ReplaceAll(url, "__", "://")
		url = strings.ReplaceAll(url, "_", ".")

		// Normalize the URL
		url = NormalizeURL(url)

		// Skip URLs with encoded characters that are nuclei test paths
		if strings.Contains(url, "%") {
			log.Printf("[DEBUG] Skipping nuclei test URL with encoded characters: %s", url)
			continue
		}

		log.Printf("[DEBUG] Processing screenshot for URL: %s", url)

		// Update target URL with screenshot scoped to this target
		screenshot := base64.StdEncoding.EncodeToString(imgData)
		log.Printf("[DEBUG] Base64 encoded screenshot size: %d bytes", len(screenshot))
		if err := UpdateTargetURLFromScreenshot(scopeTargetID, url, screenshot); err != nil {
			log.Printf("[WARN] Failed to update target URL screenshot for %s: %v", url, err)
		}

		// Create the result object for the scan results
		result := struct {
			Matched    string `json:"matched"`
			Screenshot string `json:"screenshot"`
			Timestamp  string `json:"timestamp"`
		}{
			Matched:    url,
			Screenshot: screenshot,
			Timestamp:  time.Now().Format(time.RFC3339),
		}

		// Convert to JSON and add to results
		jsonResult, err := json.Marshal(result)
		if err != nil {
			log.Printf("[WARN] Failed to marshal screenshot result for %s: %v", url, err)
			continue
		}
		results = append(results, string(jsonResult))
	}

	finalStatus := "success"
	if isCancelled {
		finalStatus = "cancelled"
	}
	// Update scan status with results
	UpdateNucleiScreenshotScanStatus(
		scanID,
		finalStatus,
		strings.Join(results, "\n"),
		stderr.String(),
		cmd.String(),
		time.Since(startTime).String(),
	)

	// Clean up screenshots in the container without relying on shell glob expansion.
	cleanCtx, cleanCancel := scanHousekeepingCtx(ctx)
	_ = exec.CommandContext(cleanCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "find", "/app/screenshots", "-mindepth", "1", "-delete").Run()
	cleanCancel()
}

// UpdateNucleiScreenshotScanStatus updates the status of a Nuclei screenshot scan
func UpdateNucleiScreenshotScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating Nuclei screenshot scan status for %s to %s", scanID, status)
	query := `UPDATE nuclei_screenshots SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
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
