package utils

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type ShuffleDNSScanStatus struct {
	ID                string         `json:"id"`
	ScanID            string         `json:"scan_id"`
	Domain            string         `json:"domain"`
	Status            string         `json:"status"`
	Result            sql.NullString `json:"result,omitempty"`
	Error             sql.NullString `json:"error,omitempty"`
	StdOut            sql.NullString `json:"stdout,omitempty"`
	StdErr            sql.NullString `json:"stderr,omitempty"`
	Command           sql.NullString `json:"command,omitempty"`
	ExecTime          sql.NullString `json:"execution_time,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	ScopeTargetID     string         `json:"scope_target_id"`
	AutoScanSessionID sql.NullString `json:"auto_scan_session_id"`
}

type CeWLScanStatus struct {
	ID                string         `json:"id"`
	ScanID            string         `json:"scan_id"`
	URL               string         `json:"url"`
	Status            string         `json:"status"`
	Result            sql.NullString `json:"result,omitempty"`
	Error             sql.NullString `json:"error,omitempty"`
	StdOut            sql.NullString `json:"stdout,omitempty"`
	StdErr            sql.NullString `json:"stderr,omitempty"`
	Command           sql.NullString `json:"command,omitempty"`
	ExecTime          sql.NullString `json:"execution_time,omitempty"`
	CreatedAt         time.Time      `json:"created_at"`
	ScopeTargetID     string         `json:"scope_target_id"`
	AutoScanSessionID sql.NullString `json:"auto_scan_session_id"`
}

func RunShuffleDNSScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID     string  `json:"scope_target_id,omitempty"`
		FQDN              string  `json:"fqdn"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	scopeTargetID, domain, ok := wildcardRunTarget(w, r, payload.ScopeTargetID, payload.FQDN)
	if !ok {
		return
	}

	scanID := uuid.New().String()
	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO shuffledns_scans (scan_id, domain, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO shuffledns_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID}
	}
	_, err := dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseShuffleDNSScan(scanID, domain)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func RunCeWLScansForUrls(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		URLs []string `json:"urls" binding:"required"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload.URLs) == 0 {
		http.Error(w, "Invalid request body. `urls` is required and must contain at least one URL.", http.StatusBadRequest)
		return
	}

	scanID := uuid.New().String()
	insertQuery := `INSERT INTO cewl_scans (scan_id, url, status, scope_target_id) VALUES ($1, $2, $3, $4)`
	_, err := dbPool.Exec(context.Background(), insertQuery, scanID, payload.URLs, "pending", nil)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseCeWLScansForUrls(scanID, payload.URLs)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func RunShuffleDNSWithWordlist(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Domain        string  `json:"domain"`
		FQDN          string  `json:"fqdn"`
		Wordlist      string  `json:"wordlist" binding:"required"`
		ScopeTargetID *string `json:"scope_target_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || strings.TrimSpace(payload.Wordlist) == "" {
		http.Error(w, "Invalid request body. `wordlist` is required.", http.StatusBadRequest)
		return
	}

	domain := strings.TrimSpace(payload.Domain)
	if domain == "" {
		domain = strings.TrimSpace(payload.FQDN)
	}
	domain = strings.TrimPrefix(domain, "*.")
	if domain == "" && payload.ScopeTargetID != nil && *payload.ScopeTargetID != "" {
		_ = dbPool.QueryRow(r.Context(),
			`SELECT TRIM(LEADING '*.' FROM scope_target) FROM scope_targets WHERE id = $1`,
			*payload.ScopeTargetID).Scan(&domain)
	}
	if domain == "" {
		http.Error(w, "Invalid request body. `domain` (or `fqdn` / `scope_target_id`) is required.", http.StatusBadRequest)
		return
	}

	scanID := uuid.New().String()
	insertQuery := `INSERT INTO shuffledns_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
	_, err := dbPool.Exec(r.Context(), insertQuery, scanID, domain, "pending", payload.ScopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseShuffleDNSWithWordlist(scanID, domain, payload.Wordlist)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAndParseShuffleDNSWithWordlist(scanID, domain, wordlist string) {
	ctx, end := BeginScanRun("shuffledns", scanID)
	defer end()
	log.Printf("[INFO] Starting ShuffleDNS scan with custom wordlist for domain %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()

	if ScanStopped(ctx, "shuffledns", scanID) {
		return
	}

	// Get the rate limit from settings
	rateLimit := GetShuffleDNSRateLimit()
	log.Printf("[INFO] Using ShuffleDNS rate limit: %d", rateLimit)

	tempDir := "/tmp/shuffledns-" + scanID
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		log.Printf("[ERROR] Failed to create temp directory: %v", err)
		UpdateShuffleDNSScanStatus(scanID, "error", "", fmt.Sprintf("Failed to create temp directory: %v", err), "", time.Since(startTime).String())
		return
	}
	defer os.RemoveAll(tempDir)

	wordlistFile := filepath.Join(tempDir, "wordlist.txt")
	if err := os.WriteFile(wordlistFile, []byte(wordlist), 0644); err != nil {
		log.Printf("[ERROR] Failed to write wordlist file: %v", err)
		UpdateShuffleDNSScanStatus(scanID, "error", "", fmt.Sprintf("Failed to write wordlist file: %v", err), "", time.Since(startTime).String())
		return
	}

	containerWordlist := "/tmp/shuffledns-" + scanID + ".txt"
	cpCtx, cpCancel := scanHousekeepingCtx(ctx)
	cpCmd := exec.CommandContext(cpCtx, "docker", "cp", wordlistFile, "ars0n-framework-v2-shuffledns-1:"+containerWordlist)
	cpOut, cpErr := cpCmd.CombinedOutput()
	cpCancel()
	if cpErr != nil {
		log.Printf("[ERROR] Failed to copy wordlist into shuffledns container: %v (%s)", cpErr, string(cpOut))
		UpdateShuffleDNSScanStatus(scanID, "error", "", fmt.Sprintf("Failed to copy wordlist into container: %v", cpErr), "", time.Since(startTime).String())
		return
	}
	defer func() {
		rmCtx, rmCancel := scanHousekeepingCtx(ctx)
		defer rmCancel()
		_ = exec.CommandContext(rmCtx, "docker", "exec", "ars0n-framework-v2-shuffledns-1", "rm", "-f", containerWordlist).Run()
	}()

	if ScanStopped(ctx, "shuffledns", scanID) {
		return
	}

	scope := shuffleDNSScope(ctx, scanID)
	allowedNames := "/tmp/shuffledns-" + scanID + "-in-scope.txt"
	wordlistInScope, leftOut, err := shuffleDNSWordlistInScope(ctx, scope, domain, containerWordlist, allowedNames)
	if err != nil {
		UpdateShuffleDNSScanStatus(scanID, "error", "", err.Error(), "", time.Since(startTime).String())
		return
	}
	defer removeShuffleDNSFile(ctx, allowedNames)
	defer noteOnRun("shuffledns", scanID, namesLeftOut(leftOut))

	runCtx, runCancel := RunWithTimeLimit(ctx, ScanWallClockTimeout(60*time.Minute))
	defer runCancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, []string{
		"docker",
		"exec",
		"ars0n-framework-v2-shuffledns-1",
		"shuffledns",
		"-duc", // runner-owned: no update check (phone-home) on any run
		"-d", domain,
		"-w", wordlistInScope,
		"-r", "/app/wordlists/resolvers.txt",
		"-silent",
		"-massdns", "/usr/local/bin/massdns",
		"-t", fmt.Sprintf("%d", rateLimit),
		"-mode", "bruteforce",
	})

	log.Printf("[INFO] Executing command: %s", cmd.String())

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	stopWatch()
	execTime := time.Since(startTime).String()

	result := stdout.String()
	limited := false
	if err != nil {
		if ScanRunCancelled(ctx) {
			return
		}
		result, limited = resultsAtTimeLimit(ctx, runCtx, "shuffledns", scanID, result)
		if limited && result == "" {
			UpdateShuffleDNSScanStatus(scanID, "cancelled", "", stderr.String(), cmd.String(), execTime)
			return
		}
	}
	if err != nil && !limited {
		log.Printf("[ERROR] ShuffleDNS scan failed for wordlist: %v", err)
		log.Printf("[ERROR] stderr output: %s", stderr.String())
		UpdateShuffleDNSScanStatus(scanID, "error", "", stderr.String(), cmd.String(), execTime)
		return
	}

	if ScanStopped(ctx, "shuffledns", scanID) {
		return
	}

	log.Printf("[INFO] ShuffleDNS scan completed in %s for wordlist", execTime)
	log.Printf("[DEBUG] Raw output length: %d bytes", len(result))

	if result == "" {
		log.Printf("[WARN] No output from ShuffleDNS scan")
		UpdateShuffleDNSScanStatus(scanID, "completed", "", "No results found", cmd.String(), execTime)
	} else {
		log.Printf("[DEBUG] ShuffleDNS output: %s", result)
		UpdateShuffleDNSScanStatus(scanID, "success", result, stderr.String(), cmd.String(), execTime)
	}

	log.Printf("[INFO] Scan status updated for scan %s", scanID)
}

func ExecuteAndParseCeWLScansForUrls(scanID string, urls []string) {
	log.Printf("[INFO] Starting CeWL scans for URLs (scan ID: %s)", scanID)
	startTime := time.Now()

	for _, url := range urls {
		go ExecuteAndParseCeWLScan(scanID, url)
	}

	execTime := time.Since(startTime).String()
	log.Printf("[INFO] CeWL scans completed in %s", execTime)
}

func ExecuteAndParseShuffleDNSScan(scanID, domain string) {
	ctx, end := BeginScanRun("shuffledns", scanID)
	defer end()
	log.Printf("[INFO] Starting ShuffleDNS scan for domain %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()

	if ScanStopped(ctx, "shuffledns", scanID) {
		return
	}

	// Get the rate limit from settings
	rateLimit := GetShuffleDNSRateLimit()
	log.Printf("[INFO] Using ShuffleDNS rate limit: %d", rateLimit)

	tempDir := "/tmp/shuffledns-" + scanID
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		log.Printf("[ERROR] Failed to create temp directory: %v", err)
		UpdateShuffleDNSScanStatus(scanID, "error", "", fmt.Sprintf("Failed to create temp directory: %v", err), "", time.Since(startTime).String())
		return
	}
	defer os.RemoveAll(tempDir)

	domainFile := filepath.Join(tempDir, "domain.txt")
	if err := os.WriteFile(domainFile, []byte(domain), 0644); err != nil {
		log.Printf("[ERROR] Failed to write domain file: %v", err)
		UpdateShuffleDNSScanStatus(scanID, "error", "", fmt.Sprintf("Failed to write domain file: %v", err), "", time.Since(startTime).String())
		return
	}

	shuffleSettings := wildcardStoredSettings(ctx,
		wildcardScopeTargetID(ctx,
			`SELECT scope_target_id::text FROM shuffledns_scans WHERE scan_id = $1`, scanID),
		"shuffledns")

	baseArgv := []string{
		"docker", "exec",
		"ars0n-framework-v2-shuffledns-1",
		"shuffledns",
		"-duc", // runner-owned: no update check (phone-home) on any run
		"-d", domain,
		"-w", "/app/wordlists/all.txt",
		"-r", "/app/wordlists/resolvers.txt",
		"-silent",
		"-massdns", "/usr/local/bin/massdns",
		"-t", fmt.Sprintf("%d", rateLimit),
		"-mode", "bruteforce",
	}

	argv, configNotes := wildcardCommandWithSettings(baseArgv, "shuffledns", shuffleSettings)

	if _, ok := shuffleSettings["concurrency"]; ok {
		configNotes = append(configNotes, fmt.Sprintf(
			"This target's own concurrency was used instead of the limit of %d from Settings.", rateLimit))
	}
	for _, note := range configNotes {
		log.Printf("[WARN] [ShuffleDNS config] %s", note)
	}

	if ScanStopped(ctx, "shuffledns", scanID) {
		return
	}
	allowedNames := "/tmp/shuffledns-" + scanID + "-in-scope.txt"
	leftOut, err := keepShuffleDNSInScope(ctx, shuffleDNSScope(ctx, scanID), domain, argv, allowedNames)
	if err != nil {
		UpdateShuffleDNSScanStatus(scanID, "error", "", err.Error(), "", time.Since(startTime).String())
		return
	}
	defer removeShuffleDNSFile(ctx, allowedNames)
	defer noteOnRun("shuffledns", scanID, namesLeftOut(leftOut))
	runCtx, runCancel := RunWithTimeLimit(ctx, ScanWallClockTimeout(60*time.Minute))
	defer runCancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, argv)

	log.Printf("[INFO] Executing command: %s", cmd.String())

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	stopWatch()
	execTime := time.Since(startTime).String()

	result := stdout.String()
	limited := false
	if err != nil {
		if ScanRunCancelled(ctx) {
			return
		}
		result, limited = resultsAtTimeLimit(ctx, runCtx, "shuffledns", scanID, result)
		if limited && result == "" {
			UpdateShuffleDNSScanStatus(scanID, "cancelled", "", wildcardAnnotatedStderr(stderr.String(), configNotes), cmd.String(), execTime)
			return
		}
	}
	if err != nil && !limited {
		log.Printf("[ERROR] ShuffleDNS scan failed for %s: %v", domain, err)
		log.Printf("[ERROR] stderr output: %s", stderr.String())
		UpdateShuffleDNSScanStatus(scanID, "error", "", wildcardAnnotatedStderr(stderr.String(), configNotes), cmd.String(), execTime)
		return
	}

	if ScanStopped(ctx, "shuffledns", scanID) {
		return
	}

	log.Printf("[INFO] ShuffleDNS scan completed in %s for domain %s", execTime, domain)
	log.Printf("[DEBUG] Raw output length: %d bytes", len(result))

	if result == "" {
		log.Printf("[WARN] No output from ShuffleDNS scan")
		UpdateShuffleDNSScanStatus(scanID, "completed", "", wildcardAnnotatedStderr("No results found", configNotes), cmd.String(), execTime)
	} else {
		log.Printf("[DEBUG] ShuffleDNS output: %s", result)
		UpdateShuffleDNSScanStatus(scanID, "success", result, wildcardAnnotatedStderr(stderr.String(), configNotes), cmd.String(), execTime)
	}

	log.Printf("[INFO] Scan status updated for scan %s", scanID)
}

func UpdateShuffleDNSScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating ShuffleDNS scan status for %s to %s", scanID, status)
	query := `UPDATE shuffledns_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update ShuffleDNS scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated ShuffleDNS scan status for %s", scanID)
	}
}

func GetShuffleDNSScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	var scan ShuffleDNSScanStatus
	query := `SELECT id, scan_id, domain, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM shuffledns_scans WHERE scan_id = $1`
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

func GetShuffleDNSScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, domain, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM shuffledns_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan ShuffleDNSScanStatus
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

func RunCeWLScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID     string  `json:"scope_target_id,omitempty"`
		FQDN              string  `json:"fqdn"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	scopeTargetID, domain, ok := wildcardRunTarget(w, r, payload.ScopeTargetID, payload.FQDN)
	if !ok {
		return
	}

	scanID := uuid.New().String()
	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO cewl_scans (scan_id, url, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO cewl_scans (scan_id, url, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID}
	}
	_, err := dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseCeWLScan(scanID, domain)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

// cewlArgs crawls exactly the address httpx found. A site that sends the bare domain to its www name
// gives no words when it is crawled without the www, because CeWL does not leave the host it was given.
func cewlArgs(siteURL, userAgent string) []string {
	args := []string{
		"docker", "exec",
		"ars0n-framework-v2-cewl-1",
		"timeout", "600",
		"ruby", "/app/cewl.rb",
		siteURL,
		"-d", "2",
		"-m", "5",
		"-c",
		"--with-numbers",
	}
	if userAgent != "" {
		args = append(args, "--ua", userAgent)
	}
	return args
}

// cewlWords reads the usable words out of CeWL's output. message is what CeWL printed besides words:
// it exits normally and says so there when it could not reach a site.
func cewlWords(output string) (words []string, message string) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.Split(line, ",")
		if message == "" && !strings.HasPrefix(line, "CeWL ") {
			if _, err := strconv.Atoi(strings.TrimSpace(parts[len(parts)-1])); err != nil {
				message = line
			}
		}

		word := strings.ToLower(strings.TrimSpace(parts[0]))
		word = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				return r
			}
			return -1
		}, word)

		if len(word) >= 3 && len(word) <= 20 &&
			!strings.Contains(word, "http") &&
			!strings.Contains(word, "www") {
			words = append(words, word)
		}
	}
	return words, message
}

// cewlCrawls keeps one line for each site CeWL was started on, so a run without words says why.
type cewlCrawls struct {
	lines  []string
	failed int
}

func (c *cewlCrawls) addWords(siteURL string, count int, message string) {
	switch {
	case count > 0:
		c.lines = append(c.lines, fmt.Sprintf("%s: %d words", siteURL, count))
	case message != "":
		c.failed++
		c.lines = append(c.lines, siteURL+": failed. "+message)
	default:
		c.lines = append(c.lines, siteURL+": no words found")
	}
}

func (c *cewlCrawls) addFailure(siteURL string, err error, stderr string) {
	c.failed++
	var exit *exec.ExitError
	if errors.As(err, &exit) && (exit.ExitCode() == 124 || exit.ExitCode() == 143) {
		c.lines = append(c.lines, siteURL+": stopped at the 10 minute limit for one site")
		return
	}
	reason := shortReason(stderr)
	if reason == "" {
		reason = err.Error()
	}
	c.lines = append(c.lines, siteURL+": failed. "+reason)
}

func (c *cewlCrawls) report() string { return strings.Join(c.lines, "\n") }

// emptyOutcome is the status and text of a run that found no words. It is a failure when no site
// could be read.
func (c *cewlCrawls) emptyOutcome() (status, message string) {
	if len(c.lines) > 0 && c.failed == len(c.lines) {
		return "error", "CeWL could not read any of the web servers, so there are no words to brute force with.\n" + c.report()
	}
	return "completed", "CeWL found no words, so there was nothing to brute force with.\n" + c.report()
}

func ExecuteAndParseCeWLScan(scanID, domain string) {
	ctx, end := BeginScanRun("cewl", scanID)
	defer end()
	log.Printf("[DEBUG] ====== Starting CeWL + ShuffleDNS Process ======")
	log.Printf("[DEBUG] ScanID: %s, Domain: %s", scanID, domain)
	startTime := time.Now()

	if ScanStopped(ctx, "cewl", scanID) {
		return
	}

	// Get custom HTTP settings
	customUserAgent, _ := GetCustomHTTPSettings() // CeWL only supports user agent
	log.Printf("[DEBUG] Custom User Agent: %s", customUserAgent)

	scopeTargetID := wildcardScopeTargetID(ctx,
		`SELECT scope_target_id::text FROM cewl_scans WHERE scan_id = $1`, scanID)
	cewlSettings := wildcardStoredSettings(ctx, scopeTargetID, "cewl")
	shuffleSettings := wildcardStoredSettings(ctx, scopeTargetID, "shuffledns")

	// First, get all live web servers from the latest httpx scan
	urls, leftOut, err := LiveWebServersInScope(ctx, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get httpx results: %v", err)
		UpdateCeWLScanStatus(scanID, "error", "", noLiveServersReason(err), "", time.Since(startTime).String())
		return
	}

	defer NoteLeftOut("cewl", scanID, leftOut)
	scope := LoadScanScope(scopeTargetID)
	typedPaths, _ := cewlSettings["allowed"].(string)

	log.Printf("[DEBUG] Processing %d URLs from httpx results", len(urls))

	tempDir := "/tmp/cewl-" + scanID
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		log.Printf("[ERROR] Failed to create temp directory: %v", err)
		UpdateCeWLScanStatus(scanID, "error", "", fmt.Sprintf("Failed to create temp directory: %v", err), "", time.Since(startTime).String())
		return
	}
	defer os.RemoveAll(tempDir)

	wordlistFile := filepath.Join(tempDir, "combined-wordlist.txt")
	wordSet := make(map[string]bool)

	var configNotes []string
	var excludeArgs []string
	if raw, ok := cewlSettings["excludePaths"]; ok {
		if paths, valid := listSetting(raw); valid && len(paths) > 0 {
			excludeFile := filepath.Join(tempDir, "cewl-exclude.txt")
			containerExclude := "/tmp/cewl-exclude-" + scanID + ".txt"
			if err := os.WriteFile(excludeFile, []byte(strings.Join(paths, "\n")+"\n"), 0644); err != nil {
				configNotes = append(configNotes, "The paths to leave out could not be saved ("+err.Error()+"), so they were crawled too.")
			} else {
				cpCtx, cpCancel := scanHousekeepingCtx(ctx)
				copyExclude := exec.CommandContext(cpCtx, "docker", "cp", excludeFile,
					"ars0n-framework-v2-cewl-1:"+containerExclude)
				cpErr := copyExclude.Run()
				cpCancel()
				if cpErr != nil {
					configNotes = append(configNotes, "The paths to leave out could not be passed to CeWL ("+cpErr.Error()+"), so they were crawled too.")
				} else {
					excludeArgs = []string{"--exclude", containerExclude}
					log.Printf("[DEBUG] CeWL exclusion list written with %d paths", len(paths))
				}
			}
		}
	}

	var executedCommands []string
	var crawls cewlCrawls

	// Process each URL
	for _, siteURL := range urls {
		if ScanStopped(ctx, "cewl", scanID) {
			return
		}

		baseArgs := append(cewlArgs(siteURL, customUserAgent), excludeArgs...)

		cmdArgs, urlNotes := wildcardCommandWithSettings(baseArgs, "cewl", cewlSettings)
		cmdArgs = append(cmdArgs, cewlScopeArgs(scope, siteURL, typedPaths)...)
		if len(executedCommands) == 0 {
			for _, note := range urlNotes {
				log.Printf("[WARN] [CeWL config] %s", note)
			}
			configNotes = append(configNotes, urlNotes...)
		}
		executedCommands = append(executedCommands, strings.Join(cmdArgs, " "))

		cewlCtx, cewlCancel := context.WithTimeout(ctx, 15*time.Minute)
		cmd, stopCewl := NewTaggedDockerCommand(cewlCtx, scanID, cmdArgs)

		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		log.Printf("[DEBUG] Running CeWL on URL: %s", siteURL)
		err := cmd.Run()
		stopCewl()
		cewlCancel()
		if err != nil {
			if ScanRunCancelled(ctx) {
				return
			}
			log.Printf("[WARN] CeWL failed for URL %s: %v", siteURL, err)
			log.Printf("[WARN] stderr: %s", stderr.String())
			crawls.addFailure(siteURL, err, stderr.String())
			continue
		}

		words, message := cewlWords(stdout.String())
		for _, word := range words {
			wordSet[word] = true
		}
		crawls.addWords(siteURL, len(words), message)

		log.Printf("[DEBUG] Processed %d words from URL %s", len(words), siteURL)
	}

	var wordlist []string
	for word := range wordSet {
		wordlist = append(wordlist, word)
	}
	sort.Strings(wordlist)

	// Without words there is nothing to brute force, so the run ends here and says why.
	if len(wordlist) == 0 {
		if ScanStopped(ctx, "cewl", scanID) {
			return
		}
		status, message := crawls.emptyOutcome()
		UpdateCeWLScanStatus(scanID, status, "", wildcardAnnotatedStderr(message, configNotes),
			strings.Join(executedCommands, "\n"), time.Since(startTime).String())
		return
	}

	previewSize := 10
	if len(wordlist) < previewSize {
		previewSize = len(wordlist)
	}
	log.Printf("[DEBUG] First %d words: %v", previewSize, wordlist[:previewSize])

	if err := os.WriteFile(wordlistFile, []byte(strings.Join(wordlist, "\n")), 0644); err != nil {
		log.Printf("[ERROR] Failed to write combined wordlist: %v", err)
		UpdateCeWLScanStatus(scanID, "error", "", fmt.Sprintf("Failed to write wordlist: %v", err), "", time.Since(startTime).String())
		return
	}

	log.Printf("[DEBUG] Wordlist file written to: %s", wordlistFile)

	if content, err := os.ReadFile(wordlistFile); err == nil {
		log.Printf("[DEBUG] Wordlist file size: %d bytes", len(content))
	}

	containerWordlist := "/tmp/wordlist-" + scanID + ".txt"

	cpCtx, cpCancel := scanHousekeepingCtx(ctx)
	copyCmd := exec.CommandContext(cpCtx,
		"docker", "cp",
		wordlistFile,
		"ars0n-framework-v2-shuffledns-1:"+containerWordlist)
	cpErr := copyCmd.Run()
	cpCancel()
	if cpErr != nil {
		log.Printf("[ERROR] Failed to copy wordlist to container: %v", cpErr)
		UpdateCeWLScanStatus(scanID, "error", "", fmt.Sprintf("Failed to copy wordlist to container: %v", cpErr), "", time.Since(startTime).String())
		return
	}

	log.Printf("[DEBUG] Wordlist copied to ShuffleDNS container")

	chkCtx, chkCancel := scanHousekeepingCtx(ctx)
	checkCmd := exec.CommandContext(chkCtx,
		"docker", "exec",
		"ars0n-framework-v2-shuffledns-1",
		"cat", containerWordlist,
	)
	var checkOutput bytes.Buffer
	checkCmd.Stdout = &checkOutput
	if err := checkCmd.Run(); err == nil {
		log.Printf("[DEBUG] Wordlist in container size: %d bytes", len(checkOutput.String()))
	}
	chkCancel()

	if ScanStopped(ctx, "cewl", scanID) {
		return
	}

	UpdateCeWLScanStatus(scanID, "success", strings.Join(wordlist, "\n"),
		wildcardAnnotatedStderr(crawls.report(), configNotes), strings.Join(executedCommands, "\n"),
		time.Since(startTime).String())

	// Start ShuffleDNS custom scan
	shuffleDNSScanID := uuid.New().String()
	log.Printf("[DEBUG] Starting ShuffleDNS custom scan with ID: %s", shuffleDNSScanID)

	if scopeTargetID == "" {
		log.Printf("[ERROR] Failed to get scope target ID for CeWL scan %s", scanID)
		return
	}

	log.Printf("[DEBUG] Found scope target ID: %s", scopeTargetID)

	_, err = dbPool.Exec(context.Background(),
		`INSERT INTO shufflednscustom_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`,
		shuffleDNSScanID, domain, "pending", scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to create ShuffleDNS custom scan record: %v", err)
		return
	}
	// The brute force is its own scan with its own id, and the CeWL row is already 'success' by now,
	// so a cancel during this phase names the shufflednscustom id.
	shuffleBaseCtx, endShuffle := BeginScanRun("shufflednscustom", shuffleDNSScanID)
	defer endShuffle()

	resCtx, resCancel := scanHousekeepingCtx(shuffleBaseCtx)
	resolversCmd := exec.CommandContext(resCtx,
		"docker", "exec",
		"ars0n-framework-v2-shuffledns-1",
		"cat", "/app/wordlists/resolvers.txt",
	)
	var resolversOutput bytes.Buffer
	resolversCmd.Stdout = &resolversOutput
	if err := resolversCmd.Run(); err == nil {
		log.Printf("[DEBUG] Resolvers file size: %d bytes", len(resolversOutput.String()))
	} else {
		log.Printf("[ERROR] Failed to read resolvers file: %v", err)
	}
	resCancel()

	cewlShuffleSettings := shuffleSettings
	var shuffleNotes []string
	if _, ok := cewlShuffleSettings["wordlist"]; ok {
		trimmed := make(map[string]any, len(cewlShuffleSettings))
		for k, v := range cewlShuffleSettings {
			if k == "wordlist" {
				continue
			}
			trimmed[k] = v
		}
		cewlShuffleSettings = trimmed
		shuffleNotes = append(shuffleNotes, "This run tries the words that CeWL collected, so the word list from the ShuffleDNS settings was not used.")
	}

	baseShuffleArgv := []string{
		"docker", "exec",
		"ars0n-framework-v2-shuffledns-1",
		"shuffledns",
		"-duc",
		"-d", domain,
		"-w", containerWordlist,
		"-r", "/app/wordlists/resolvers.txt",
		"-silent",
		"-massdns", "/usr/local/bin/massdns",
		"-mode", "bruteforce",
	}
	shuffleArgv, composedShuffleNotes := wildcardCommandWithSettings(baseShuffleArgv, "shuffledns", cewlShuffleSettings)
	shuffleNotes = append(shuffleNotes, composedShuffleNotes...)
	for _, note := range shuffleNotes {
		log.Printf("[WARN] [ShuffleDNS config] CeWL-fed run: %s", note)
	}
	allowedNames := "/tmp/shuffledns-" + shuffleDNSScanID + "-in-scope.txt"
	namesOut, err := keepShuffleDNSInScope(shuffleBaseCtx, scope, domain, shuffleArgv, allowedNames)
	if err != nil {
		UpdateShuffleDNSCustomScanStatus(shuffleDNSScanID, "error", "", err.Error(), "", time.Since(startTime).String())
		return
	}
	defer removeShuffleDNSFile(shuffleBaseCtx, allowedNames)
	defer noteOnRun("shufflednscustom", shuffleDNSScanID, namesLeftOut(namesOut))

	if ScanStopped(shuffleBaseCtx, "shufflednscustom", shuffleDNSScanID) {
		return
	}
	shuffleCtx, shuffleCancel := RunWithTimeLimit(shuffleBaseCtx, ScanWallClockTimeout(60*time.Minute))
	defer shuffleCancel()
	shuffleCmd, stopShuffle := NewTaggedDockerCommand(shuffleCtx, shuffleDNSScanID, shuffleArgv)

	var shuffleStdout, shuffleStderr bytes.Buffer
	shuffleCmd.Stdout = &shuffleStdout
	shuffleCmd.Stderr = &shuffleStderr

	log.Printf("[DEBUG] Running ShuffleDNS command: %s", shuffleCmd.String())
	err = shuffleCmd.Run()
	stopShuffle()
	shuffleExecTime := time.Since(startTime).String()

	shuffleResult := shuffleStdout.String()
	limited := false
	if err != nil {
		if ScanRunCancelled(shuffleBaseCtx) {
			return
		}
		shuffleResult, limited = resultsAtTimeLimit(shuffleBaseCtx, shuffleCtx, "shufflednscustom", shuffleDNSScanID, shuffleResult)
		if limited && shuffleResult == "" {
			UpdateShuffleDNSCustomScanStatus(shuffleDNSScanID, "cancelled", "", wildcardAnnotatedStderr(shuffleStderr.String(), shuffleNotes), shuffleCmd.String(), shuffleExecTime)
			return
		}
	}
	if err != nil && !limited {
		log.Printf("[ERROR] ShuffleDNS custom scan failed: %v", err)
		log.Printf("[DEBUG] ShuffleDNS stderr: %s", shuffleStderr.String())
		log.Printf("[DEBUG] ShuffleDNS stdout: %s", shuffleStdout.String())
		UpdateShuffleDNSCustomScanStatus(shuffleDNSScanID, "error", "", wildcardAnnotatedStderr(shuffleStderr.String(), shuffleNotes), shuffleCmd.String(), shuffleExecTime)
		return
	}

	if ScanStopped(shuffleBaseCtx, "shufflednscustom", shuffleDNSScanID) {
		return
	}

	log.Printf("[DEBUG] ShuffleDNS stdout length: %d bytes", len(shuffleResult))
	if len(shuffleResult) > 0 {
		log.Printf("[DEBUG] ShuffleDNS results: %s", shuffleResult)
	}

	if shuffleResult == "" {
		log.Printf("[WARN] No results found from ShuffleDNS scan")
		UpdateShuffleDNSCustomScanStatus(shuffleDNSScanID, "completed", "", wildcardAnnotatedStderr("No results found", shuffleNotes), shuffleCmd.String(), shuffleExecTime)
	} else {
		log.Printf("[INFO] ShuffleDNS found results")
		UpdateShuffleDNSCustomScanStatus(shuffleDNSScanID, "success", shuffleResult, wildcardAnnotatedStderr(shuffleStderr.String(), shuffleNotes), shuffleCmd.String(), shuffleExecTime)
	}

	log.Printf("[DEBUG] ====== Completed CeWL + ShuffleDNS Process ======")
}

func UpdateCeWLScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating CeWL scan status for %s to %s", scanID, status)
	query := `UPDATE cewl_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update CeWL scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated CeWL scan status for %s", scanID)
	}
}

func GetCeWLScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	var scan CeWLScanStatus
	query := `SELECT id, scan_id, url, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM cewl_scans WHERE scan_id = $1`
	err := dbPool.QueryRow(context.Background(), query, scanID).Scan(
		&scan.ID,
		&scan.ScanID,
		&scan.URL,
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
		"url":                  scan.URL,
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

func GetCeWLScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, url, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM cewl_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan CeWLScanStatus
		err := rows.Scan(
			&scan.ID,
			&scan.ScanID,
			&scan.URL,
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
			"url":                  scan.URL,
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

func UpdateShuffleDNSCustomScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating ShuffleDNS custom scan status for %s to %s", scanID, status)
	query := `UPDATE shufflednscustom_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update ShuffleDNS custom scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated ShuffleDNS custom scan status for %s", scanID)
	}
}

func GetShuffleDNSCustomScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, domain, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM shufflednscustom_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan ShuffleDNSScanStatus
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
