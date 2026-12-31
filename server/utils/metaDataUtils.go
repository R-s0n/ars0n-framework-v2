package utils

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type MetaDataStatus struct {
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
	Config            []byte         `json:"config,omitempty"`
	CancelRequested   bool           `json:"cancel_requested"`
	CurrentStep       sql.NullString `json:"current_step,omitempty"`
	TotalURLs         sql.NullInt32  `json:"total_urls,omitempty"`
	ProcessedURLs     sql.NullInt32  `json:"processed_urls,omitempty"`
	CurrentURL        sql.NullString `json:"current_url,omitempty"`
}

type NucleiLogWriter struct {
	prefix string
}

func (nlw *NucleiLogWriter) Write(p []byte) (n int, err error) {
	output := string(p)
	lines := strings.Split(strings.TrimRight(output, "\n\r"), "\n")
	for _, line := range lines {
		if line != "" {
			log.Printf("%s %s", nlw.prefix, line)
		}
	}
	return len(p), nil
}

type DNSResults struct {
	ARecords     []string
	AAAARecords  []string
	CNAMERecords []string
	MXRecords    []string
	TXTRecords   []string
	NSRecords    []string
	PTRRecords   []string
	SRVRecords   []string
}

type FfufResult struct {
	Input struct {
		FUZZ string `json:"FUZZ"`
	} `json:"input"`
	Position         int    `json:"position"`
	Status           int    `json:"status"`
	Length           int    `json:"length"`
	Words            int    `json:"words"`
	Lines            int    `json:"lines"`
	ContentType      string `json:"content-type"`
	RedirectLocation string `json:"redirectlocation"`
	Url              string `json:"url"`
	Duration         int64  `json:"duration"`
}

func NormalizeURL(url string) string {
	// Fix double colon issue
	url = strings.ReplaceAll(url, "https:://", "https://")
	url = strings.ReplaceAll(url, "http:://", "http://")

	// Ensure URL has proper scheme
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "https://" + url
	}

	return url
}

// SanitizeResponse prepares a fetched page body for a Postgres text column, and removes nothing a
// text column can hold.
//
// It used to also drop every C0 control character except newline, carriage return and tab.
// Postgres stores those perfectly well, and dropping them silently rewrote the bytes the target
// sent: a response carrying an ESC sequence, a form feed, or a payload that is not really text
// came back shorter than the wire, with no second copy to compare against. Only the NUL byte,
// which a text column genuinely cannot hold, and invalid UTF-8, which Postgres rejects outright,
// are touched. That is the same rule sanitizeForPostgres applies to captured bodies.
func SanitizeResponse(input []byte) string {
	return sanitizeForPostgres(string(input))
}

var (
	htmlTitleTagRe = regexp.MustCompile(`(?is)<title(?:\s[^>]*)?>(.*?)</title>`)
	htmlInnerTagRe = regexp.MustCompile(`<[^>]+>`)
)

func extractTitle(htmlContent string) string {
	matches := htmlTitleTagRe.FindStringSubmatch(htmlContent)
	if len(matches) > 1 {
		title := htmlInnerTagRe.ReplaceAllString(matches[1], " ")
		title = html.UnescapeString(title)
		title = strings.Join(strings.Fields(title), " ")
		return cutText(title, 255)
	}
	return ""
}

// cutText shortens text to at most max bytes without leaving half a letter at the end. PostgreSQL
// refuses the whole row for text that is not valid UTF-8.
func cutText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}

func CancelMetaDataScan(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]
	if scanID == "" {
		http.Error(w, "scan_id is required", http.StatusBadRequest)
		return
	}

	res, statusCode, err := CancelScan(
		r.Context(),
		AuthUserFromContext(r.Context()),
		"metadata",
		scanID,
		ClientIPFromRequest(r),
		CancelOptions{},
	)
	if err != nil {
		_, msg := cancelErrInfo(err)
		if statusCode >= 500 {
			log.Printf("[ERROR] Failed to cancel metadata scan %s: %v", scanID, err)
		}
		http.Error(w, msg, statusCode)
		return
	}

	log.Printf("[INFO] Cancel requested for metadata scan %s (killed %d active process(es))", scanID, res.KilledProcesses)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message":          "Scan cancellation requested",
		"killed_processes": res.KilledProcesses,
	})
}

func checkIfCancelled(scanID string) bool {
	var cancelRequested bool
	err := readRunValue(context.Background(),
		`SELECT cancel_requested FROM metadata_scans WHERE scan_id = $1`, scanID, &cancelRequested)
	if err != nil {
		log.Printf("[ERROR] Failed to check cancellation status for scan %s: %v", scanID, err)
		return false
	}
	return cancelRequested
}

func updateScanProgress(scanID, currentStep, currentURL string, totalURLs, processedURLs int) {
	query := `UPDATE metadata_scans SET current_step = $1, total_urls = $2, processed_urls = $3, current_url = $4 WHERE scan_id = $5`
	_, err := dbPool.Exec(context.Background(), query, currentStep, totalURLs, processedURLs, currentURL, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update scan progress for %s: %v", scanID, err)
	}
}

func RunMetaDataScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID     string  `json:"scope_target_id" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
		Config            *struct {
			URLIds []string        `json:"url_ids,omitempty"`
			Steps  map[string]bool `json:"steps,omitempty"`
		} `json:"config,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.ScopeTargetID == "" {
		http.Error(w, "Invalid request body. `scope_target_id` is required.", http.StatusBadRequest)
		return
	}

	var domain string
	err := dbPool.QueryRow(context.Background(),
		`SELECT TRIM(LEADING '*.' FROM scope_target) FROM scope_targets WHERE id = $1`,
		payload.ScopeTargetID).Scan(&domain)
	if err != nil {
		log.Printf("[ERROR] Failed to get domain: %v", err)
		http.Error(w, "Failed to get domain", http.StatusInternalServerError)
		return
	}

	scanID := uuid.New().String()
	var insertQuery string
	var args []interface{}

	var configJSON []byte
	if payload.Config != nil {
		configJSON, _ = json.Marshal(payload.Config)
	}

	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		if configJSON != nil {
			insertQuery = `INSERT INTO metadata_scans (scan_id, domain, status, scope_target_id, auto_scan_session_id, config) VALUES ($1, $2, $3, $4, $5, $6)`
			args = []interface{}{scanID, domain, "pending", payload.ScopeTargetID, *payload.AutoScanSessionID, configJSON}
		} else {
			insertQuery = `INSERT INTO metadata_scans (scan_id, domain, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
			args = []interface{}{scanID, domain, "pending", payload.ScopeTargetID, *payload.AutoScanSessionID}
		}
	} else {
		if configJSON != nil {
			insertQuery = `INSERT INTO metadata_scans (scan_id, domain, status, scope_target_id, config) VALUES ($1, $2, $3, $4, $5)`
			args = []interface{}{scanID, domain, "pending", payload.ScopeTargetID, configJSON}
		} else {
			insertQuery = `INSERT INTO metadata_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
			args = []interface{}{scanID, domain, "pending", payload.ScopeTargetID}
		}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseMetaDataScan(scanID, domain)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAndParseMetaDataScan(scanID, domain string) {
	log.Printf("[INFO] Starting metadata scan for domain %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()
	runCtx, finishRun := BeginScanRun("metadata", scanID)
	defer finishRun()
	if ScanStopped(runCtx, "metadata", scanID) || checkIfCancelled(scanID) {
		UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
		return
	}

	// Get scope target ID and config
	var scopeTargetID string
	var configJSON []byte
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target_id, config FROM metadata_scans WHERE scan_id = $1`,
		scanID).Scan(&scopeTargetID, &configJSON)
	if err != nil {
		log.Printf("[ERROR] Failed to get scope target ID: %v", err)
		UpdateMetaDataScanStatus(scanID, "error", "", fmt.Sprintf("Failed to get scope target ID: %v", err), "", time.Since(startTime).String())
		return
	}

	// Parse config if exists
	type ScanConfig struct {
		URLIds []string        `json:"url_ids"`
		Steps  map[string]bool `json:"steps"`
	}
	var config *ScanConfig
	if len(configJSON) > 0 {
		config = &ScanConfig{}
		if err := json.Unmarshal(configJSON, config); err != nil {
			log.Printf("[WARN] Failed to parse config, using defaults: %v", err)
			config = nil
		}
	}

	_, savedSettings := wildcardRunnerSettings(scopeTargetID, "metadata")

	// Get target URLs - either from config or from httpx results
	var urls []string
	if config != nil && len(config.URLIds) > 0 {
		log.Printf("[INFO] Using %d configured URL IDs", len(config.URLIds))
		for _, urlID := range config.URLIds {
			var url string
			err := dbPool.QueryRow(context.Background(),
				`SELECT url FROM target_urls WHERE id = $1 AND scope_target_id = $2`, urlID, scopeTargetID).Scan(&url)
			if err != nil {
				log.Printf("[WARN] Failed to get URL for ID %s: %v", urlID, err)
				continue
			}
			if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") {
				urls = append(urls, url)
			} else {
				log.Printf("[WARN] Skipping invalid URL (no http/https prefix): %s", url)
			}
		}
	} else {
		liveServers, err := LatestLiveWebServers(context.Background(), scopeTargetID)
		if err != nil {
			log.Printf("[ERROR] Failed to get httpx results: %v", err)
			UpdateMetaDataScanStatus(scanID, "error", "", noLiveServersReason(err), "", time.Since(startTime).String())
			return
		}

		for _, address := range liveServers {
			if strings.HasPrefix(address, "http://") || strings.HasPrefix(address, "https://") {
				urls = append(urls, address)
			}
		}
		if len(urls) > 0 {
			if urls = withoutSkippedURLs(urls, savedSettings); len(urls) == 0 {
				UpdateMetaDataScanStatus(scanID, "error", "", "Every live web server is left out in the settings of Metadata. Select at least one there.", "", time.Since(startTime).String())
				return
			}
		}
	}

	if len(urls) == 0 {
		log.Printf("[ERROR] No valid URLs found for scan ID: %s", scanID)
		UpdateMetaDataScanStatus(scanID, "error", "", "No valid HTTP/HTTPS URLs found", "", time.Since(startTime).String())
		return
	}

	scope := LoadScanScope(scopeTargetID)
	urls, leftOut := scope.Keep(urls)
	if len(urls) == 0 {
		UpdateMetaDataScanStatus(scanID, "error", "", scope.NothingInScope(), "", time.Since(startTime).String())
		return
	}
	defer NoteLeftOut("metadata", scanID, leftOut)

	log.Printf("[INFO] Processing %d URLs for scan ID: %s", len(urls), scanID)

	// Update status to running and initialize progress
	_, err = dbPool.Exec(context.Background(),
		`UPDATE metadata_scans SET status = 'running', current_step = 'initializing', total_urls = $1, processed_urls = 0 WHERE scan_id = $2`,
		len(urls), scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update scan status to running: %v", err)
	}

	// Check which steps to run: this run's own config first, then the settings saved for the target.
	var requestedSteps map[string]bool
	if config != nil {
		requestedSteps = config.Steps
	}
	options := metadataRunOptionsFrom(savedSettings, requestedSteps)
	runScreenshots := options.Screenshots
	runKatana := options.Katana
	runFfuf := options.Ffuf
	runTech := options.Tech
	runSSL := options.SSL

	// Check for cancellation before starting
	if checkIfCancelled(scanID) {
		log.Printf("[INFO] Scan %s cancelled before starting screenshots", scanID)
		UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
		return
	}

	// A step that fails no longer ends the scan: the other steps still run, and the reasons are
	// stored together at the end.
	var failedSteps []string
	stepFailed := func(step, reason string) {
		failedSteps = append(failedSteps, step+": "+reason)
	}
	var shotNote string

	// Who the servers are comes first: the other steps ask some of them by name.
	var known map[string]*serverIdentity
	answered := map[string]bool{}
	asked := runSSL
	if runSSL {
		updateScanProgress(scanID, "names", "", len(urls), 0)
		known = identifyServers(runCtx, scopeTargetID, urls, scope, func(done int, address string) {
			updateScanProgress(scanID, "names", address, len(urls), done)
		})
		for address := range known {
			answered[address] = true
		}
		if checkIfCancelled(scanID) {
			UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
			return
		}
	}

	// Run screenshots if enabled
	if runScreenshots {
		updateScanProgress(scanID, "screenshots", "", len(urls), 0)
		note, failure := screenshotServers(runCtx, "metadata", scanID, scopeTargetID, urls, scope, known)
		if failure != "" {
			stepFailed("screenshots", failure)
		}
		shotNote = note
	} else {
		log.Printf("[INFO] Screenshot capture skipped (disabled in config)")
	}

	// Check for cancellation before starting Katana
	if checkIfCancelled(scanID) {
		log.Printf("[INFO] Scan %s cancelled before starting Katana", scanID)
		UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
		return
	}

	// Run Katana scan if enabled
	katanaResults := make(map[string][]string)
	if runKatana {
		log.Printf("[INFO] Starting Katana scan for scan ID: %s - Total URLs to scan: %d", scanID, len(urls))
		updateScanProgress(scanID, "katana", "", len(urls), 0)
		completedKatana := 0
		for _, url := range urls {
			// Check for cancellation during Katana loop
			if checkIfCancelled(scanID) {
				log.Printf("[INFO] Scan %s cancelled during Katana scan (completed %d/%d URLs)", scanID, completedKatana, len(urls))
				UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
				return
			}

			completedKatana++
			updateScanProgress(scanID, "katana", url, len(urls), completedKatana)
			urlCtx, cancel := context.WithTimeout(askByName(runCtx, url, known), 5*time.Minute)

			start, inScope := katanaInScope(urlCtx, url, scope)
			katanaCmd, stopKatana := NewTaggedDockerCommand(urlCtx, scanID, append([]string{
				"docker", "exec", "ars0n-framework-v2-katana-1",
				"katana",
				"-duc",
				"-u", start,
				"-jc",
				"-d", strconv.Itoa(options.KatanaDepth),
				"-j",
				"-v",
				"-timeout", strconv.Itoa(options.KatanaTimeout),
				"-c", strconv.Itoa(options.KatanaConcurrency),
				"-p", "15",
			}, inScope...))

			katanaCmd.WaitDelay = 30 * time.Second

			var stdout, stderr bytes.Buffer
			katanaCmd.Stdout = &stdout
			katanaCmd.Stderr = &stderr

			log.Printf("[DEBUG] Executing Katana command: %s", katanaCmd.String())
			runErr := katanaCmd.Run()
			timedOut := urlCtx.Err() == context.DeadlineExceeded && runCtx.Err() == nil
			stopKatana()
			cancel()
			if runCtx.Err() != nil || checkIfCancelled(scanID) {
				UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
				return
			}
			if runErr != nil {
				if timedOut {
					log.Printf("[WARN] Katana scan timed out for URL %s (%d/%d)", url, completedKatana, len(urls))
					continue
				}
				log.Printf("[WARN] Katana scan failed for URL %s (%d/%d): %v\nStderr: %s", url, completedKatana, len(urls), runErr, stderr.String())
				continue
			}

			var crawledURLs []string
			seenURLs := make(map[string]bool)

			for _, line := range strings.Split(stdout.String(), "\n") {
				if line == "" {
					continue
				}

				var result struct {
					Timestamp string `json:"timestamp"`
					Request   struct {
						Method   string `json:"method"`
						Endpoint string `json:"endpoint"`
						Tag      string `json:"tag"`
						Source   string `json:"source"`
						Raw      string `json:"raw"`
					} `json:"request"`
					Response struct {
						StatusCode    int                    `json:"status_code"`
						Headers       map[string]interface{} `json:"headers"`
						Body          string                 `json:"body"`
						ContentLength int                    `json:"content_length"`
					} `json:"response"`
				}

				if err := json.Unmarshal([]byte(line), &result); err != nil {
					log.Printf("[WARN] Failed to parse Katana output line: %v", err)
					continue
				}

				// Add unique URLs from various sources
				addUniqueURL := func(urlStr string) {
					if urlStr != "" && !seenURLs[urlStr] {
						seenURLs[urlStr] = true
						crawledURLs = append(crawledURLs, urlStr)
					}
				}

				// Process endpoint URL
				addUniqueURL(result.Request.Endpoint)

				// Process source URL
				addUniqueURL(result.Request.Source)

				// Look for URLs in response headers
				for _, headerVals := range result.Response.Headers {
					switch v := headerVals.(type) {
					case string:
						if strings.Contains(v, "http://") || strings.Contains(v, "https://") {
							addUniqueURL(v)
						}
					case []interface{}:
						for _, val := range v {
							if str, ok := val.(string); ok {
								if strings.Contains(str, "http://") || strings.Contains(str, "https://") {
									addUniqueURL(str)
								}
							}
						}
					}
				}
			}

			// Remove any invalid URLs and normalize the rest
			var validURLs []string
			for _, urlStr := range crawledURLs {
				if strings.HasPrefix(urlStr, "http://") || strings.HasPrefix(urlStr, "https://") {
					validURLs = append(validURLs, NormalizeURL(urlStr))
				}
			}
			crawledURLs = validURLs

			log.Printf("[INFO] Katana found %d unique URLs for %s", len(crawledURLs), url)
			if len(crawledURLs) > 0 {
				log.Printf("[DEBUG] First 5 URLs found by Katana for %s:", url)
				for i, crawledURL := range crawledURLs {
					if i >= 5 {
						break
					}
					log.Printf("[DEBUG]   - %s", crawledURL)
				}
				if len(crawledURLs) > 5 {
					log.Printf("[DEBUG]   ... and %d more URLs", len(crawledURLs)-5)
				}
			}
			katanaResults[url] = crawledURLs
		}

		log.Printf("[INFO] Katana scan complete - found %d URLs across %d targets",
			func() int {
				total := 0
				for _, urls := range katanaResults {
					total += len(urls)
				}
				return total
			}(),
			len(katanaResults))

		// Update the target_urls table to include Katana results
		for baseURL, crawledURLs := range katanaResults {
			// First check if the target_url exists
			var exists bool
			err = dbPool.QueryRow(context.Background(),
				`SELECT EXISTS(SELECT 1 FROM target_urls WHERE url = $1 AND scope_target_id = $2)`,
				baseURL, scopeTargetID).Scan(&exists)
			if err != nil {
				log.Printf("[ERROR] Failed to check if target URL exists %s: %v", baseURL, err)
				continue
			}

			// If it doesn't exist, insert it
			if !exists {
				_, err = dbPool.Exec(context.Background(),
					`INSERT INTO target_urls (url, scope_target_id, roi_score) VALUES ($1, $2, 50)`,
					baseURL, scopeTargetID)
				if err != nil {
					log.Printf("[ERROR] Failed to insert target URL %s: %v", baseURL, err)
					continue
				}
				log.Printf("[DEBUG] Inserted new target URL: %s", baseURL)
			} else {
				log.Printf("[DEBUG] Target URL already exists: %s", baseURL)
			}

			// Then update with Katana results
			katanaResultsJSON, err := json.Marshal(crawledURLs)
			if err != nil {
				log.Printf("[ERROR] Failed to marshal Katana results for URL %s: %v", baseURL, err)
				continue
			}

			_, err = dbPool.Exec(context.Background(),
				`UPDATE target_urls 
				 SET katana_results = $1::jsonb 
				 WHERE url = $2 AND scope_target_id = $3`,
				string(katanaResultsJSON), baseURL, scopeTargetID)
			if err != nil {
				log.Printf("[ERROR] Failed to update Katana results for URL %s: %v", baseURL, err)
			}
		}
	}

	// Check for cancellation before starting SSL scan
	if checkIfCancelled(scanID) {
		log.Printf("[INFO] Scan %s cancelled before starting SSL scan", scanID)
		UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
		return
	}

	// Run SSL scan if enabled
	if runSSL {
		updateScanProgress(scanID, "ssl", "", len(urls), 0)
		if err := runMetaDataSSLScan(runCtx, scanID, urls, scopeTargetID); err != nil {
			if runCtx.Err() != nil || checkIfCancelled(scanID) {
				UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
				return
			}
			log.Printf("[ERROR] SSL step of metadata scan %s: %v", scanID, err)
			stepFailed("SSL checks", err.Error())
		} else {
			log.Printf("[INFO] SSL scan completed for scan ID: %s", scanID)
		}
	} else {
		log.Printf("[INFO] SSL scan skipped (disabled in config)")
	}

	// Check for cancellation before starting tech scan
	if checkIfCancelled(scanID) {
		log.Printf("[INFO] Scan %s cancelled before starting technology scan", scanID)
		UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
		return
	}

	// Run the HTTP/technologies scan if enabled
	if runTech {
		log.Printf("[INFO] Starting technology detection scan")
		updateScanProgress(scanID, "technology", "", len(urls), 0)
		if err := executeAndParseNucleiTechScanWithContext(runCtx, scanID, urls, scopeTargetID, answered); err != nil {
			if runCtx.Err() != nil || checkIfCancelled(scanID) {
				UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
				return
			}
			log.Printf("[ERROR] Failed to run HTTP/technologies scan: %v", err)
			stepFailed("technologies", err.Error())
		} else {
			asked = true
			log.Printf("[INFO] Technology detection scan completed")
		}
	} else {
		log.Printf("[INFO] Technology detection scan skipped (disabled in config)")
	}

	// Check for cancellation before starting FFuf scans
	if runCtx.Err() != nil || checkIfCancelled(scanID) {
		log.Printf("[INFO] Scan %s cancelled before starting FFuf scans", scanID)
		UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
		return
	}

	// Run ffuf scan for each URL if enabled
	if runFfuf {
		log.Printf("[INFO] Starting ffuf scans for all URLs")
		updateScanProgress(scanID, "ffuf", "", len(urls), 0)
		for i, url := range urls {
			// Check for cancellation during FFuf loop
			if runCtx.Err() != nil || checkIfCancelled(scanID) {
				log.Printf("[INFO] Scan %s cancelled during FFuf scans (completed %d/%d URLs)", scanID, i, len(urls))
				UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
				return
			}

			updateScanProgress(scanID, "ffuf", url, len(urls), i+1)
			if err := executeFfufScanWithContext(askByName(runCtx, url, known), scanID, url, scopeTargetID); err != nil {
				if runCtx.Err() != nil || checkIfCancelled(scanID) {
					UpdateMetaDataScanStatus(scanID, "cancelled", "", "Scan cancelled by user", "", time.Since(startTime).String())
					return
				}
				log.Printf("[ERROR] Failed to run ffuf scan for URL %s: %v", url, err)
				continue
			}
		}
		log.Printf("[INFO] FFuf scans completed")
	} else {
		log.Printf("[INFO] FFuf scans skipped (disabled in config)")
	}

	// Recompute and persist server-side ROI scores now that SSL, tech, Katana, and FFuf data are stored.
	RecalculateROIScoresForScopeTarget(context.Background(), scopeTargetID)

	var silentNote string
	if asked {
		silentNote = noteSilentServers(runCtx, scopeTargetID, urls, answered, startTime)
	}
	if len(failedSteps) > 0 {
		if silentNote != "" {
			failedSteps = append(failedSteps, silentNote)
		}
		UpdateMetaDataScanStatus(scanID, "error", "", "Some steps failed, the others were saved. "+strings.Join(failedSteps, ". "),
			"", time.Since(startTime).String())
		return
	}

	noteOnRun("metadata", scanID, silentNote)

	// Update final scan status after all scans complete successfully
	UpdateMetaDataScanStatus(
		scanID,
		"success",
		"",
		shotNote,
		"",
		time.Since(startTime).String(),
	)

	log.Printf("[INFO] All enabled scans completed successfully for scan ID: %s", scanID)
}

// screenshotServers takes the screenshots of a metadata scan. A server that only shows its page by name is
// opened under that name, at its own address. Two servers with one name take turns, because the browser
// knows one address for a name at a time.
func screenshotServers(ctx context.Context, kind, scanID, scopeTargetID string, urls []string, scope *ScanScope, known map[string]*serverIdentity) (note, failure string) {
	const turns = 5
	var plain []string
	inDNS := make([]pagesByName, turns)
	onlyOnCertificate := make([]pagesByName, turns)
	for _, address := range urls {
		id := known[address]
		if id == nil || id.ByName == nil {
			plain = append(plain, address)
			continue
		}
		groups := onlyOnCertificate
		if slices.ContainsFunc(id.Names, func(n serverName) bool { return n.Name == id.ByName.Name && len(n.LeadTo) > 0 }) {
			groups = inDNS
		}
		for turn := range groups {
			if groups[turn].add(namedAddress(address, id.ByName.Name), address, id) {
				break
			}
		}
	}
	for turn := range onlyOnCertificate {
		onlyOnCertificate[turn].notInDNS = true
	}
	var notes, failures []string
	run := func(pages []string, named pagesByName) {
		if len(pages) == 0 || ctx.Err() != nil {
			return
		}
		note, failure := runMetaDataScreenshots(ctx, kind, scanID, scopeTargetID, pages, scope, named)
		if note != "" {
			notes = append(notes, note)
		}
		if failure != "" && !slices.Contains(failures, failure) {
			failures = append(failures, failure)
		}
	}
	run(plain, pagesByName{})
	for _, named := range slices.Concat(inDNS, onlyOnCertificate) {
		run(slices.Sorted(maps.Keys(named.rowOf)), named)
	}
	return strings.Join(notes, " "), strings.Join(failures, ". ")
}

// pagesByName are pages that are opened by name at the address of one server.
type pagesByName struct {
	rowOf    map[string]string // the stored address of each page
	ipOf     map[string]string // where each name is
	notInDNS bool
}

// add takes a page, unless one of this group has the same address or the same name on another server.
func (p *pagesByName) add(page, address string, id *serverIdentity) bool {
	name := id.ByName.Name
	if _, taken := p.rowOf[page]; taken || (p.ipOf[name] != "" && p.ipOf[name] != id.IP) {
		return false
	}
	if p.rowOf == nil {
		p.rowOf, p.ipOf = map[string]string{}, map[string]string{}
	}
	p.rowOf[page], p.ipOf[name] = address, id.IP
	return true
}

// browserRules tell the browser where the names are.
func (p pagesByName) browserRules() []string {
	var rules []string
	for _, name := range slices.Sorted(maps.Keys(p.ipOf)) {
		ip := p.ipOf[name]
		if strings.Contains(ip, ":") {
			ip = "[" + ip + "]"
		}
		rules = append(rules, "MAP "+name+" "+ip)
	}
	return rules
}

// screenshotByNameTemplate opens a page with the client of Nuclei. That one can be told where a name is that
// DNS does not know. Nuclei refuses such a name to the browser. See docker/nuclei/Dockerfile.
const screenshotByNameTemplate = "/opt/ars0n-templates/screenshot-by-name.yaml"

// openWithHostsFile changes the screenshot command to that template and gives it the names in a file.
func (p pagesByName) openWithHostsFile(ctx context.Context, nucleiArgs []string, hostsPath string) ([]string, error) {
	var hosts strings.Builder
	for _, name := range slices.Sorted(maps.Keys(p.ipOf)) {
		hosts.WriteString(p.ipOf[name] + " " + name + "\n")
	}
	writeCtx, cancel := scanHousekeepingCtx(ctx)
	defer cancel()
	if err := writeContainerFile(writeCtx, nucleiContainer, hostsPath, hosts.String()); err != nil {
		return nil, err
	}
	nucleiArgs[slices.Index(nucleiArgs, "-t")+1] = screenshotByNameTemplate
	return slices.Insert(nucleiArgs, 1, "-e", "HOSTS_PATH="+hostsPath), nil
}

// runMetaDataScreenshots takes a screenshot of each page and stores it with the page's target URL. failure
// says why the step failed, note names the pages of a good run that gave no image. A stopped scan gives
// neither.
func runMetaDataScreenshots(runCtx context.Context, kind, scanID, scopeTargetID string, urls []string, scope *ScanScope, named pagesByName) (note, failure string) {
	log.Printf("[INFO] Starting screenshot capture - %d URLs", len(urls))
	if named.notInDNS && nucleiBrowserScopeArgs(scope) != nil {
		// Only the browser can keep off the hosts that a rule shuts out.
		return fmt.Sprintf("No picture of %s: the name is only on a certificate, and such a page cannot be opened with your scope rules in force.",
			strings.Join(slices.Sorted(maps.Keys(named.ipOf)), ", ")), ""
	}
	urlsFileID := scanID
	if !IsSafeIdentifier(urlsFileID) {
		urlsFileID = uuid.New().String()
	}
	urlsPath := fmt.Sprintf("/tmp/metadata_urls_%s.txt", urlsFileID)
	nucleiArgs, err := BuildMetaDataScreenshotArgs(urlsPath)
	if err != nil {
		return "", err.Error()
	}
	shots := newNucleiScreenshotRun(scanID)
	shots.rowOf = named.rowOf
	defer shots.cleanup(context.Background())

	writeCtx, writeCancel := scanHousekeepingCtx(runCtx)
	err = writeContainerFile(writeCtx, nucleiContainer, urlsPath, strings.Join(urls, "\n")+"\n")
	writeCancel()
	if err != nil {
		log.Printf("[WARN] Failed to write screenshot URL list %s for scan ID %s: %v", urlsPath, scanID, err)
		return "", fmt.Sprintf("could not send the list of URLs to Nuclei: %v", err)
	}
	hostsPath := fmt.Sprintf("/tmp/metadata_hosts_%s.txt", urlsFileID)
	defer func() {
		rmCtx, rmCancel := scanHousekeepingCtx(runCtx)
		defer rmCancel()
		_ = exec.CommandContext(rmCtx, "docker", "exec", nucleiContainer, "rm", "-f", urlsPath, hostsPath).Run()
	}()
	if named.notInDNS {
		if nucleiArgs, err = named.openWithHostsFile(runCtx, nucleiArgs, hostsPath); err != nil {
			return "", fmt.Sprintf("could not send the names to Nuclei: %v", err)
		}
	}

	releaseSlot, ok := takeHeadlessSlot(runCtx, kind, scanID)
	if !ok {
		return "", ""
	}
	defer releaseSlot()

	shotCtx, shotCancel := RunWithTimeLimit(runCtx, screenshotTimeLimit(len(urls), screenshotPages()))
	nucleiArgs = append(nucleiArgs, shots.templateArgs()...)
	if kind == "company_metadata" {
		// These are the pages a person picks from, and there are few. Their sign-in pages often send the
		// browser on with a script. For the hosts of a Wildcard the wait would add up to hours.
		nucleiArgs = append(nucleiArgs, "-V", "settle=4")
	}
	nucleiArgs = append(nucleiArgs, nucleiBrowserScopeArgs(scope, named.browserRules()...)...)
	shotArgv := append([]string{"docker"}, nucleiArgs...)
	cmd, stopShot := NewTaggedDockerCommand(shotCtx, scanID, shotArgv)
	var stderr bytes.Buffer
	cmd.Stdout = &ScreenshotLogWriter{prefix: "[NUCLEI-SCREENSHOT]"}
	cmd.Stderr = io.MultiWriter(&stderr, &ScreenshotLogWriter{prefix: "[NUCLEI-SCREENSHOT-ERR]"})

	log.Printf("[INFO] Executing screenshot command for scan ID: %s", scanID)
	err = cmd.Run()
	stopShot()
	cause, stopped := ScanStopCauseOf(shotCtx)
	limited := stopped && cause.By == "limit"
	shotCancel()

	// A run that failed or was cut off still left the images it took before that.
	stored, missing, collectErr := shots.collect(context.Background(), scopeTargetID, urls)
	if err == nil && collectErr == nil && !limited {
		var more []string
		more, missing = shots.tryAgain(runCtx, scanID, scopeTargetID, shotArgv, urlsPath, missing)
		stored = append(stored, more...)
	}
	log.Printf("[INFO] Stored %d screenshots for scan ID: %s", len(stored), scanID)
	if err != nil {
		log.Printf("[WARN] Screenshot command failed for scan ID %s: %v (continuing with other steps)", scanID, err)
	}

	note = missingScreenshotsNote(missing, len(urls))
	switch {
	case runCtx.Err() != nil:
		return "", ""
	case limited:
		return "", fmt.Sprintf("stopped at the time limit after %d of %d pages", len(stored), len(urls))
	case err != nil:
		reason := nucleiFailureReason(err, stderr.String())
		if note != "" {
			reason += ". " + strings.TrimSuffix(note, ".")
		}
		return "", reason
	case collectErr != nil:
		return "", collectErr.Error()
	case len(stored) == 0:
		return "", note
	}
	return note, ""
}

// runMetaDataSSLScan checks the certificates and TLS settings of urls and flags the matching rows.
func runMetaDataSSLScan(ctx context.Context, scanID string, urls []string, scopeTargetID string) error {
	listFile := "/tmp/meta-ssl-urls-" + scanID + ".txt"
	outFile := "/tmp/meta-ssl-out-" + scanID + ".json"
	writeCtx, writeCancel := scanHousekeepingCtx(ctx)
	err := writeContainerFile(writeCtx, nucleiContainer, listFile, strings.Join(urls, "\n")+"\n")
	writeCancel()
	if err != nil {
		return fmt.Errorf("could not send the list of URLs to Nuclei: %w", err)
	}
	defer func() {
		rmCtx, rmCancel := scanHousekeepingCtx(ctx)
		defer rmCancel()
		_ = exec.CommandContext(rmCtx, "docker", "exec", nucleiContainer, "rm", "-f", listFile, outFile).Run()
	}()

	sslCtx, sslCancel := context.WithTimeout(ctx, ScanWallClockTimeout(30*time.Minute))
	defer sslCancel()
	cmd, stop := NewTaggedDockerCommand(sslCtx, scanID, []string{
		"docker", "exec", nucleiContainer,
		"nuclei",
		"-t", "/root/nuclei-templates/ssl/",
		"-list", listFile,
		"-j",
		"-o", outFile,
	})
	log.Printf("[INFO] Executing command: %s", cmd.String())
	var stderr bytes.Buffer
	cmd.Stdout = &NucleiLogWriter{prefix: "[NUCLEI-SSL]"}
	cmd.Stderr = io.MultiWriter(&stderr, &NucleiLogWriter{prefix: "[NUCLEI-SSL-ERR]"})
	err = cmd.Run()
	stop()
	if err != nil {
		if sslCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			return fmt.Errorf("stopped at its time limit")
		}
		return errors.New(nucleiFailureReason(err, stderr.String()))
	}

	catCtx, catCancel := scanHousekeepingCtx(ctx)
	output, err := exec.CommandContext(catCtx, "docker", "exec", nucleiContainer, "cat", outFile).Output()
	catCancel()
	if err != nil {
		return fmt.Errorf("could not read Nuclei's results: %w", err)
	}

	columns := map[string]string{
		"deprecated-tls":             "has_deprecated_tls",
		"expired-ssl":                "has_expired_ssl",
		"mismatched-ssl-certificate": "has_mismatched_ssl",
		"revoked-ssl-certificate":    "has_revoked_ssl",
		"self-signed-ssl":            "has_self_signed_ssl",
		"untrusted-root-certificate": "has_untrusted_root_ssl",
	}
	for _, line := range strings.Split(string(output), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var finding struct {
			TemplateID string `json:"template-id"`
			MatchedAt  string `json:"matched-at"`
		}
		if err := json.Unmarshal([]byte(line), &finding); err != nil {
			log.Printf("[ERROR] Failed to parse JSON finding: %v", err)
			continue
		}
		column, known := columns[finding.TemplateID]
		if !known || finding.MatchedAt == "" || strings.Contains(finding.MatchedAt, "%") {
			continue
		}
		tag, err := dbPool.Exec(context.Background(),
			"UPDATE target_urls SET "+column+" = true WHERE url = ANY($1) AND scope_target_id = $2",
			sslFindingURLs(finding.MatchedAt), scopeTargetID)
		if err != nil {
			log.Printf("[ERROR] Failed to store %s for %s: %v", finding.TemplateID, finding.MatchedAt, err)
		} else if tag.RowsAffected() == 0 {
			log.Printf("[WARN] %s was found on %s, which matches no stored URL", finding.TemplateID, finding.MatchedAt)
		}
	}
	return nil
}

func ExecuteAndParseNucleiTechScan(urls []string, scopeTargetID string) error {
	return executeAndParseNucleiTechScanWithContext(context.Background(), "", urls, scopeTargetID, map[string]bool{})
}

// scannedPageOf is the page of this scan that a finding belongs to, or "" when it belongs to none. Nuclei says
// where it matched, such as /graphql, and that address must not become a server of its own.
func scannedPageOf(finding map[string]interface{}, urls []string) string {
	input, _ := finding["url"].(string)
	matched, _ := finding["matched-at"].(string)
	if !strings.Contains(matched, "://") {
		matched = "https://" + matched
	}
	sameServer := ""
	for _, page := range urls {
		if input != "" && NormalizeURL(input) == NormalizeURL(page) {
			return page
		}
		if sameServer == "" && hostPortOf(NormalizeURL(page)) == hostPortOf(matched) {
			sameServer = page
		}
	}
	return sameServer
}

// answered gets the address of every server that sent anything back.
func executeAndParseNucleiTechScanWithContext(parentCtx context.Context, scanID string, urls []string, scopeTargetID string, answered map[string]bool) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	log.Printf("[INFO] Starting Nuclei HTTP/technologies scan")
	startTime := time.Now()
	parentCtx = WithTargetHTTP(parentCtx, scopeTargetID)

	// Track successful/failed requests
	successfulRequests := 0
	failedRequests := 0
	// Its own counter, because a URL that answered a redirect nobody could follow is neither a
	// fetch that worked nor a fetch that failed, and calling it either loses the one fact that
	// makes the stored row readable.
	chainBrokeRequests := 0

	scope := LoadScanScope(scopeTargetID)
	// Create an HTTP client with reasonable timeouts and TLS config
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: scope.FollowInScope(10),
		Transport: &http.Transport{
			DialContext: TargetEgressDialContext(nil),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 100,
		},
	}

	// Process each URL first to get response headers and body
	for _, urlStr := range urls {

		// Make HTTP request
		req, err := http.NewRequest("GET", urlStr, nil)
		if err != nil {
			log.Printf("[ERROR] Failed to create request for URL %s: %v", urlStr, err)
			continue
		}

		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")
		if err := labelRequest(parentCtx, req); err != nil {
			return err
		}

		// DoFollowing, not client.Do. This client follows redirects, and net/http discards the
		// whole response when a hop carries a Location it cannot parse. That counted
		// failedRequests++ and lost the URL's technology fingerprint entirely, for a URL that
		// answered. A missing fingerprint is not an absent technology, but nothing downstream
		// can tell the two apart.
		resp, err := DoFollowing(paceRedirects(parentCtx, client), req)
		if err != nil {
			failedRequests++
			log.Printf("[STATUS_CODE] URL: %s | Failed to fetch: %v", urlStr, err)
			continue
		}
		answered[urlStr] = true
		// AND THE RECOVERY IS NOT A PAGE. redirectChainBreak is in
		// endpointInvestigationUtils.go, where the same defect was measured; see its comment for
		// the three shapes and why the Location never enters the note.
		chainBreak := redirectChainBreak(resp)

		// Read response body
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			log.Printf("[ERROR] Failed to read response body from URL %s: %v", urlStr, err)
			continue
		}

		// Sanitize the response body
		sanitizedBody := SanitizeResponse(body)

		// Convert headers to map for JSON storage
		headers := make(map[string]interface{})
		for k, v := range resp.Header {
			if len(v) == 1 {
				headers[k] = v[0]
			} else {
				headers[k] = v
			}
		}

		// Convert headers to JSON before storing
		headersJSON, err := json.Marshal(headers)
		if err != nil {
			log.Printf("[ERROR] Failed to marshal headers for URL %s: %v", urlStr, err)
			continue
		}

		// Store response data in database using UPSERT.
		//
		// THE COLUMN LIST IS NARROWER WHEN NO PAGE WAS FETCHED, and that narrowness IS the field
		// that says so. target_urls has no column for "the chain broke", so the honest record is
		// the one that writes only what was measured: the hop's status and its real headers.
		// title, content_length and http_response are LEFT UNWRITTEN, which is NULL on an insert
		// and unchanged on a conflict, and NULL is the shape every reader in this tree already
		// models for them (liveWebServers.go scans Title and HTTPResponse as sql.NullString and
		// content_length through nullIntToInt; consolidateAttackSurface.go holds ContentLength as
		// *int). '' and 0 mean A PAGE WAS READ AND IT WAS EMPTY. NULL means nobody read one.
		//
		// This is the round-10 regression and its correction. Before round 10 a broken chain did
		// failedRequests++ and left NO ROW; round 10's DoFollowing conversion turned that into a
		// stored row reading status_code=302, title='', content_length=0, http_response='' for a
		// URL whose page was never fetched, which is strictly worse than an absent row because an
		// absent row is honest about its absence. Keeping the status and the headers keeps what
		// the conversion was actually for, which is that the URL ANSWERED; nothing else about it
		// was observed and nothing else is claimed.
		//
		// A column would be better than an absence and the patch for one is in this round's
		// report; it needs database.go, which this change does not own.
		if chainBreak != "" {
			_, err = dbPool.Exec(context.Background(),
				`INSERT INTO target_urls (url, scope_target_id, status_code, http_response_headers, created_at)
				 VALUES ($1, $2, $3, $4::jsonb, NOW())
				 ON CONFLICT (url, scope_target_id)
				 DO UPDATE SET
				     status_code = EXCLUDED.status_code,
				     http_response_headers = EXCLUDED.http_response_headers,
				     updated_at = NOW()`,
				urlStr, scopeTargetID, resp.StatusCode, string(headersJSON))
			if err != nil {
				failedRequests++
				log.Printf("[ERROR] Failed to store metadata for URL %s: %v", urlStr, err)
				continue
			}
			chainBrokeRequests++
			log.Printf("[STATUS_CODE] URL: %s | Status: %d | NO PAGE FETCHED, no page fields stored. %s",
				urlStr, resp.StatusCode, chainBreak)
			continue
		}

		_, err = dbPool.Exec(context.Background(),
			`INSERT INTO target_urls (url, scope_target_id, status_code, title, content_length, http_response, http_response_headers, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, NOW())
			 ON CONFLICT (url, scope_target_id)
			 DO UPDATE SET 
			     status_code = EXCLUDED.status_code,
			     title = EXCLUDED.title,
			     content_length = EXCLUDED.content_length,
			     http_response = EXCLUDED.http_response,
			     http_response_headers = EXCLUDED.http_response_headers,
			     updated_at = NOW()`,
			urlStr,
			scopeTargetID,
			resp.StatusCode,
			extractTitle(sanitizedBody),
			len(body),
			sanitizedBody,
			string(headersJSON))
		if err != nil {
			failedRequests++
			log.Printf("[ERROR] Failed to store metadata for URL %s: %v", urlStr, err)
			continue
		}
		successfulRequests++
		log.Printf("[STATUS_CODE] URL: %s | Status: %d | Stored successfully", urlStr, resp.StatusCode)
	}

	log.Printf("[INFO] Page fetch complete - Success: %d | Failed: %d | No page fetched: %d | Total: %d",
		successfulRequests, failedRequests, chainBrokeRequests, len(urls))
	if failedRequests > 0 {
		log.Printf("[WARN] %d URLs failed to fetch - these will not have metadata", failedRequests)
	}
	if chainBrokeRequests > 0 {
		// NOT counted as a failure and NOT counted as a success. The target answered and no page
		// was fetched, and folding that into either column is how the row became unreadable in
		// the first place.
		log.Printf("[WARN] %d URL(s) answered a redirect whose chain could not be walked to a page: "+
			"status and headers were stored, no page fields were, and those rows carry NULL rather "+
			"than an empty title, a zero length and an empty body", chainBrokeRequests)
	}

	fileToken := uuid.New().String()
	dockerTag := strings.TrimSpace(scanID)
	if dockerTag == "" {
		dockerTag = fileToken
	}
	techURLsFile := "/tmp/meta-tech-" + fileToken + "-urls.txt"
	techOutFile := "/tmp/meta-tech-" + fileToken + "-output.json"

	writeCtx, writeCancel := scanHousekeepingCtx(parentCtx)
	err := writeContainerFile(writeCtx, nucleiContainer, techURLsFile, strings.Join(urls, "\n")+"\n")
	writeCancel()
	if err != nil {
		return fmt.Errorf("could not send the list of URLs to Nuclei: %w", err)
	}
	defer func() {
		rmCtx, rmCancel := scanHousekeepingCtx(parentCtx)
		_ = exec.CommandContext(rmCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "rm", "-f", techURLsFile, techOutFile,
			"/tmp/meta-tech-"+fileToken+"-skip.txt").Run()
		rmCancel()
	}()

	techSkipFile := "/tmp/meta-tech-" + fileToken + "-skip.txt"
	inScope, _, err := nucleiScopeArgs(parentCtx, scope, scopeTargetID, urls, techSkipFile)
	if err != nil {
		return err
	}

	// Run HTTP/technologies templates
	techCtx, techCancel := context.WithTimeout(parentCtx, ScanWallClockTimeout(30*time.Minute))
	cmd, stopTech := NewTaggedDockerCommand(techCtx, dockerTag, append([]string{
		"docker", "exec", "ars0n-framework-v2-nuclei-1",
		"nuclei",
		"-t", "/root/nuclei-templates/http/technologies/",
		"-list", techURLsFile,
		"-j",
		"-o", techOutFile,
	}, inScope...))
	log.Printf("[INFO] Executing command: %s", cmd.String())

	var stderr bytes.Buffer
	stdoutWriter := &NucleiLogWriter{prefix: "[NUCLEI-TECH]"}
	stderrWriter := &NucleiLogWriter{prefix: "[NUCLEI-TECH-ERR]"}

	cmd.Stdout = stdoutWriter
	cmd.Stderr = io.MultiWriter(&stderr, stderrWriter)

	log.Printf("[INFO] Nuclei tech scan started, streaming output...")
	err = cmd.Run()
	stopTech()
	techCancel()
	if err != nil {
		return errors.New(nucleiFailureReason(err, stderr.String()))
	}
	log.Printf("[INFO] Nuclei tech scan completed")

	// Read the JSON output file
	catCtx, catCancel := scanHousekeepingCtx(parentCtx)
	outputCmd := exec.CommandContext(
		catCtx,
		"docker", "exec", "ars0n-framework-v2-nuclei-1",
		"cat", techOutFile,
	)
	output, err := outputCmd.Output()
	catCancel()
	if err != nil {
		return fmt.Errorf("failed to read output file: %v", err)
	}

	// Process findings and update the database
	findings := strings.Split(string(output), "\n")
	urlFindings := make(map[string][]interface{})

	for _, finding := range findings {
		if finding == "" {
			continue
		}

		var result map[string]interface{}
		if err := json.Unmarshal([]byte(finding), &result); err != nil {
			log.Printf("[ERROR] Failed to parse JSON finding: %v", err)
			continue
		}

		matchedURL, ok := result["matched-at"].(string)
		if !ok {
			continue
		}

		if page := scannedPageOf(result, urls); page != "" {
			matchedURL = page
		} else if strings.Contains(matchedURL, "://") {
			// Already a full URL
			matchedURL = NormalizeURL(matchedURL)
		} else if strings.Contains(matchedURL, ":") {
			// hostname:port format
			host := strings.Split(matchedURL, ":")[0]
			matchedURL = NormalizeURL("https://" + host)
		} else {
			// Just a hostname
			matchedURL = NormalizeURL("https://" + matchedURL)
		}

		// Skip URLs with encoded characters that are nuclei test paths
		if strings.Contains(matchedURL, "%") {
			log.Printf("[DEBUG] Skipping nuclei test URL with encoded characters: %s", matchedURL)
			continue
		}

		// Add finding to the URL's findings array
		urlFindings[matchedURL] = append(urlFindings[matchedURL], storableJSON(result))
	}

	// Update findings and DNS records for each URL
	var notSaved []string
	for urlStr, findings := range urlFindings {
		// Parse URL to get hostname for DNS lookups
		parsedURL, err := url.Parse(urlStr)
		if err != nil {
			log.Printf("[ERROR] Failed to parse URL %s: %v", urlStr, err)
			continue
		}

		// Perform DNS lookups
		dnsResults := PerformDNSLookups(parsedURL.Hostname())

		// Convert findings to proper JSON
		findingsJSON, err := json.Marshal(findings)
		if err != nil {
			log.Printf("[ERROR] Failed to marshal findings for URL %s: %v", urlStr, err)
			notSaved = append(notSaved, urlStr)
			continue
		}

		// Update database with findings and DNS records using UPSERT
		_, err = dbPool.Exec(context.Background(),
			`INSERT INTO target_urls (url, scope_target_id, findings_json, dns_a_records, dns_aaaa_records, dns_cname_records, dns_mx_records, dns_txt_records, dns_ns_records, dns_ptr_records, dns_srv_records, created_at)
			 VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
			 ON CONFLICT (url, scope_target_id)
			 DO UPDATE SET 
			     findings_json = EXCLUDED.findings_json,
			     dns_a_records = EXCLUDED.dns_a_records,
			     dns_aaaa_records = EXCLUDED.dns_aaaa_records,
			     dns_cname_records = EXCLUDED.dns_cname_records,
			     dns_mx_records = EXCLUDED.dns_mx_records,
			     dns_txt_records = EXCLUDED.dns_txt_records,
			     dns_ns_records = EXCLUDED.dns_ns_records,
			     dns_ptr_records = EXCLUDED.dns_ptr_records,
			     dns_srv_records = EXCLUDED.dns_srv_records,
			     updated_at = NOW()`,
			urlStr,
			scopeTargetID,
			findingsJSON,
			dnsResults.ARecords,
			dnsResults.AAAARecords,
			dnsResults.CNAMERecords,
			dnsResults.MXRecords,
			dnsResults.TXTRecords,
			dnsResults.NSRecords,
			dnsResults.PTRRecords,
			dnsResults.SRVRecords)
		if err != nil {
			log.Printf("[ERROR] Failed to update findings and DNS records for URL %s: %v", urlStr, err)
			notSaved = append(notSaved, urlStr)
			continue
		}
		log.Printf("[INFO] Updated findings and DNS records for URL %s", urlStr)
	}
	if len(notSaved) > 0 {
		slices.Sort(notSaved)
		return fmt.Errorf("the findings of %s could not be saved: %s", plural(len(notSaved), "web server"), strings.Join(notSaved, ", "))
	}

	log.Printf("[INFO] HTTP/technologies scan completed in %s", time.Since(startTime))
	return nil
}

func PerformDNSLookups(hostname string) DNSResults {
	log.Printf("[DEBUG] Starting DNS lookups for hostname: %s", hostname)
	var results DNSResults
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Create a custom resolver with shorter timeout
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 500 * time.Millisecond,
			}
			// Try Docker's internal DNS first
			conn, err := d.DialContext(ctx, network, "127.0.0.11:53")
			if err == nil {
				return conn, nil
			}
			// Fall back to Google DNS only
			return d.DialContext(ctx, network, "8.8.8.8:53")
		},
	}

	// A and AAAA records
	log.Printf("[DEBUG] Looking up A/AAAA records for %s", hostname)
	if ips, err := resolver.LookupIPAddr(ctx, hostname); err == nil {
		for _, ip := range ips {
			if ipv4 := ip.IP.To4(); ipv4 != nil {
				results.ARecords = append(results.ARecords, ipv4.String())
				log.Printf("[DEBUG] Found A record: %s", ipv4.String())
			} else {
				results.AAAARecords = append(results.AAAARecords, ip.IP.String())
				log.Printf("[DEBUG] Found AAAA record: %s", ip.IP.String())
			}
		}
	}

	// CNAME lookup
	log.Printf("[DEBUG] Looking up CNAME records for %s", hostname)
	if cname, err := resolver.LookupCNAME(ctx, hostname); err == nil && cname != "" {
		cname = strings.TrimSuffix(cname, ".")
		if cname != hostname {
			record := fmt.Sprintf("%s -> %s", hostname, cname)
			results.CNAMERecords = append(results.CNAMERecords, record)
			log.Printf("[DEBUG] Found CNAME record: %s", record)
		}
	}

	// MX lookup
	log.Printf("[DEBUG] Looking up MX records for %s", hostname)
	if mxRecords, err := resolver.LookupMX(ctx, hostname); err == nil {
		for _, mx := range mxRecords {
			record := fmt.Sprintf("Priority: %d | Server: %s", mx.Pref, strings.TrimSuffix(mx.Host, "."))
			results.MXRecords = append(results.MXRecords, record)
			log.Printf("[DEBUG] Found MX record: %s", record)
		}
	}

	// TXT lookup
	log.Printf("[DEBUG] Looking up TXT records for %s", hostname)
	if txtRecords, err := resolver.LookupTXT(ctx, hostname); err == nil {
		for _, txt := range txtRecords {
			results.TXTRecords = append(results.TXTRecords, txt)
			log.Printf("[DEBUG] Found TXT record: %s", txt)
		}
	}

	// NS lookup
	log.Printf("[DEBUG] Looking up NS records for %s", hostname)
	if nsRecords, err := resolver.LookupNS(ctx, hostname); err == nil {
		for _, ns := range nsRecords {
			record := strings.TrimSuffix(ns.Host, ".")
			results.NSRecords = append(results.NSRecords, record)
			log.Printf("[DEBUG] Found NS record: %s", record)
		}
	}

	// PTR lookup for both IPv4 and IPv6
	lookupPTR := func(ip string) {
		log.Printf("[DEBUG] Looking up PTR records for IP %s", ip)
		if names, err := resolver.LookupAddr(ctx, ip); err == nil {
			for _, name := range names {
				record := fmt.Sprintf("%s -> %s", ip, strings.TrimSuffix(name, "."))
				results.PTRRecords = append(results.PTRRecords, record)
				log.Printf("[DEBUG] Found PTR record: %s", record)
			}
		}
	}

	// Perform PTR lookups for both A and AAAA records
	for _, ip := range results.ARecords {
		lookupPTR(ip)
	}
	for _, ip := range results.AAAARecords {
		lookupPTR(ip)
	}

	// SRV lookup
	services := []string{"_http._tcp", "_https._tcp", "_ldap._tcp", "_kerberos._tcp"}
	for _, service := range services {
		fullService := service + "." + hostname
		log.Printf("[DEBUG] Looking up SRV records for %s", fullService)
		if _, addrs, err := resolver.LookupSRV(ctx, "", "", fullService); err == nil {
			for _, addr := range addrs {
				record := fmt.Sprintf("Service: %s | Target: %s | Port: %d | Priority: %d | Weight: %d",
					service,
					strings.TrimSuffix(addr.Target, "."),
					addr.Port,
					addr.Priority,
					addr.Weight)
				results.SRVRecords = append(results.SRVRecords, record)
				log.Printf("[DEBUG] Found SRV record: %s", record)
			}
		}
	}

	// Deduplicate all record types
	dedup := func(slice []string) []string {
		seen := make(map[string]bool)
		result := []string{}
		for _, item := range slice {
			if !seen[item] {
				seen[item] = true
				result = append(result, item)
			}
		}
		return result
	}

	results.ARecords = dedup(results.ARecords)
	results.AAAARecords = dedup(results.AAAARecords)
	results.CNAMERecords = dedup(results.CNAMERecords)
	results.MXRecords = dedup(results.MXRecords)
	results.TXTRecords = dedup(results.TXTRecords)
	results.NSRecords = dedup(results.NSRecords)
	results.PTRRecords = dedup(results.PTRRecords)
	results.SRVRecords = dedup(results.SRVRecords)

	log.Printf("[DEBUG] Final DNS records for %s:", hostname)
	log.Printf("[DEBUG]   A Records: %d", len(results.ARecords))
	log.Printf("[DEBUG]   AAAA Records: %d", len(results.AAAARecords))
	log.Printf("[DEBUG]   CNAME Records: %d", len(results.CNAMERecords))
	log.Printf("[DEBUG]   MX Records: %d", len(results.MXRecords))
	log.Printf("[DEBUG]   TXT Records: %d", len(results.TXTRecords))
	log.Printf("[DEBUG]   NS Records: %d", len(results.NSRecords))
	log.Printf("[DEBUG]   PTR Records: %d", len(results.PTRRecords))
	log.Printf("[DEBUG]   SRV Records: %d", len(results.SRVRecords))

	return results
}

func extractDNSRecord(line string) string {
	parts := strings.Fields(line)
	for _, part := range parts {
		if strings.Contains(part, ".") && !strings.Contains(part, "(") && !strings.Contains(part, ")") {
			return part
		}
	}
	return ""
}

func UpdateMetaDataScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating Nuclei SSL scan status for %s to %s", scanID, status)
	// error is the reason the window shows; it used to stay empty on every failure. A run that went well
	// keeps what was noted on it, such as the servers that did not answer.
	query := `UPDATE metadata_scans SET status = $1::text, result = $2, stderr = $3, command = $4, execution_time = $5,
		error = CASE $1::text WHEN 'error' THEN $3 WHEN 'success' THEN error END WHERE scan_id = $6`
	_, err := SaveScanRow(query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update Nuclei SSL scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated Nuclei SSL scan status for %s", scanID)
	}
}

func GetMetaDataScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	var scan MetaDataStatus
	query := `SELECT id, scan_id, domain, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id, config, COALESCE(cancel_requested, false), current_step, total_urls, processed_urls, current_url FROM metadata_scans WHERE scan_id = $1`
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
		&scan.Config,
		&scan.CancelRequested,
		&scan.CurrentStep,
		&scan.TotalURLs,
		&scan.ProcessedURLs,
		&scan.CurrentURL,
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

	configStr := ""
	if scan.Config != nil && len(scan.Config) > 0 {
		configStr = string(scan.Config)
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
		"cancel_requested":     scan.CancelRequested,
		"current_step":         nullStringToString(scan.CurrentStep),
		"total_urls":           nullIntToInt(scan.TotalURLs),
		"processed_urls":       nullIntToInt(scan.ProcessedURLs),
		"current_url":          nullStringToString(scan.CurrentURL),
		"config":               configStr,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func GetMetaDataScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	query := `SELECT id, scan_id, domain, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id, config, COALESCE(cancel_requested, false), current_step, total_urls, processed_urls, current_url FROM metadata_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan MetaDataStatus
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
			&scan.Config,
			&scan.CancelRequested,
			&scan.CurrentStep,
			&scan.TotalURLs,
			&scan.ProcessedURLs,
			&scan.CurrentURL,
		)
		if err != nil {
			log.Printf("[ERROR] Failed to scan row: %v", err)
			continue
		}

		configStr := ""
		if scan.Config != nil && len(scan.Config) > 0 {
			configStr = string(scan.Config)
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
			"cancel_requested":     scan.CancelRequested,
			"current_step":         nullStringToString(scan.CurrentStep),
			"total_urls":           nullIntToInt(scan.TotalURLs),
			"processed_urls":       nullIntToInt(scan.ProcessedURLs),
			"current_url":          nullStringToString(scan.CurrentURL),
			"config":               configStr,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

func ExecuteFfufScan(url string, scopeTargetID string) error {
	return executeFfufScanWithContext(context.Background(), "", url, scopeTargetID)
}

var ffufStopLine = regexp.MustCompile(`(?:Getting an unusual amount of \d+ responses|Receiving spurious errors), exiting\.`)

// ffufStoppedEarly is ffuf's own reason for giving up on a server, or "". ffuf ends with exit code 0 then.
// Looking for "403" alone also matched its progress line ("Progress: [2403/5000]").
func ffufStoppedEarly(stderr string) string {
	return ffufStopLine.FindString(stderr)
}

func executeFfufScanWithContext(parentCtx context.Context, scanID string, url string, scopeTargetID string) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	parentCtx = WithTargetHTTP(parentCtx, scopeTargetID)
	log.Printf("[INFO] Starting ffuf scan for URL: %s", url)
	startTime := time.Now()

	fileToken := uuid.New().String()
	dockerTag := strings.TrimSpace(scanID)
	if dockerTag == "" {
		dockerTag = fileToken
	}
	wordlistPath := "/app/wordlists/ffuf-wordlist-5000.txt"
	containerOutput := "/tmp/meta-ffuf-" + fileToken + ".json"
	allowedWords := "/tmp/meta-ffuf-" + fileToken + ".txt"

	// Verify wordlist exists in container (mounted read-only at /app/wordlists)
	lsCtx, lsCancel := scanHousekeepingCtx(parentCtx)
	checkCmd := exec.CommandContext(
		lsCtx,
		"docker", "exec",
		"ars0n-framework-v2-ffuf-1",
		"ls", "-l", wordlistPath,
	)
	out, checkErr := checkCmd.CombinedOutput()
	lsCancel()
	if checkErr != nil {
		log.Printf("[ERROR] Wordlist not found in container. Output: %s, Error: %v", string(out), checkErr)
		return fmt.Errorf("wordlist not found in container: %v", checkErr)
	} else {
		log.Printf("[DEBUG] Wordlist verified in container: %s", string(out))
	}
	defer func() {
		rmCtx, rmCancel := scanHousekeepingCtx(parentCtx)
		_ = exec.CommandContext(rmCtx, "docker", "exec", "ars0n-framework-v2-ffuf-1", "rm", "-f", containerOutput, allowedWords).Run()
		rmCancel()
	}()

	// Run ffuf scan only on the base target URL. Redirects are not followed, because ffuf cannot check
	// them against the scope.
	scope := LoadScanScope(scopeTargetID)
	fuzzyURL := strings.TrimSuffix(siteInScope(parentCtx, url, scope), "/") + "/FUZZ"
	wordlistPath, _, err := ffufWordlistInScope(parentCtx, scope, fuzzyURL, "FUZZ", "", wordlistPath, allowedWords)
	if err != nil {
		return err
	}
	ffufCtx, ffufCancel := context.WithTimeout(parentCtx, ScanWallClockTimeout(20*time.Minute))
	cmd, stopFfuf := NewTaggedDockerCommand(ffufCtx, dockerTag, []string{
		"docker", "exec",
		"ars0n-framework-v2-ffuf-1",
		"ffuf",
		"-w", wordlistPath,
		"-u", fuzzyURL,
		"-mc", "all",
		"-o", containerOutput,
		"-of", "json",
		"-ac",
		"-c",
		"-t", "50",
		"-sa",
	})

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	log.Printf("[DEBUG] Running ffuf command: %s", cmd.String())
	runErr := cmd.Run()
	stopFfuf()
	ffufCancel()
	if runErr != nil {
		stderrOutput := stderr.String()
		log.Printf("[ERROR] ffuf scan failed for URL %s: %v\nStderr: %s", url, runErr, stderrOutput)

		if strings.Contains(stderrOutput, "403 Forbidden") || strings.Contains(stderrOutput, "95%") {
			return fmt.Errorf("ffuf scan stopped: more than 95%% of responses returned 403 Forbidden - target may be blocking requests")
		} else if strings.Contains(stderrOutput, "spurious") {
			return fmt.Errorf("ffuf scan stopped: spurious errors detected - %s", stderrOutput)
		}
		return fmt.Errorf("ffuf scan failed: %v", runErr)
	}

	if reason := ffufStoppedEarly(stderr.String()); reason != "" {
		log.Printf("[WARN] ffuf stopped early for URL %s: %s", url, reason)
	}

	log.Printf("[INFO] Completed ffuf scan for URL: %s", url)

	// Read and parse results
	catCtx, catCancel := scanHousekeepingCtx(parentCtx)
	outputCmd := exec.CommandContext(
		catCtx,
		"docker", "exec",
		"ars0n-framework-v2-ffuf-1",
		"cat", containerOutput,
	)
	resultBytes, err := outputCmd.Output()
	catCancel()
	if err != nil {
		log.Printf("[ERROR] Failed to read ffuf results file: %v", err)
		return fmt.Errorf("failed to read ffuf results: %v", err)
	}
	log.Printf("[DEBUG] Read %d bytes from results file", len(resultBytes))

	var results struct {
		Results []FfufResult `json:"results"`
	}
	if err := json.Unmarshal(resultBytes, &results); err != nil {
		log.Printf("[ERROR] Failed to parse ffuf results JSON: %v\nContent: %s", err, string(resultBytes))
		return fmt.Errorf("failed to parse ffuf results: %v", err)
	}
	log.Printf("[DEBUG] Successfully parsed %d results from JSON", len(results.Results))

	// Filter and format results
	var endpoints []map[string]interface{}
	for _, result := range results.Results {
		endpoint := map[string]interface{}{
			"path":   result.Input.FUZZ,
			"status": result.Status,
			"size":   result.Length,
			"words":  result.Words,
			"lines":  result.Lines,
		}
		endpoints = append(endpoints, endpoint)
	}

	// Store results in database
	ffufResults := map[string]interface{}{
		"endpoints": endpoints,
	}
	ffufResultsJSON, err := json.Marshal(ffufResults)
	if err != nil {
		log.Printf("[ERROR] Failed to marshal ffuf results to JSON: %v", err)
		return fmt.Errorf("failed to marshal ffuf results: %v", err)
	}
	log.Printf("[DEBUG] Storing ffuf results in database: %s", string(ffufResultsJSON))

	tag, err := dbPool.Exec(context.Background(),
		`UPDATE target_urls 
		 SET ffuf_results = $1::jsonb 
		 WHERE url = $2 AND scope_target_id = $3`,
		string(ffufResultsJSON), url, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to store ffuf results in database: %v", err)
		return fmt.Errorf("failed to store ffuf results: %v", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%s is not a stored target URL, so its ffuf results could not be saved", url)
	}
	log.Printf("[INFO] Successfully stored ffuf results in database for URL %s. Scan completed in %s. Found %d endpoints.",
		url, time.Since(startTime), len(endpoints))

	return nil
}

func RunCompanyMetaDataScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID string `json:"scope_target_id" binding:"required"`
		IPPortScanID  string `json:"ip_port_scan_id" binding:"required"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.ScopeTargetID == "" || payload.IPPortScanID == "" {
		http.Error(w, "Invalid request body. `scope_target_id` and `ip_port_scan_id` are required.", http.StatusBadRequest)
		return
	}

	scanID := uuid.New().String()

	// Create scan record in company_metadata_scans table
	_, err := dbPool.Exec(context.Background(),
		`INSERT INTO company_metadata_scans (scan_id, scope_target_id, ip_port_scan_id, status, created_at) 
		 VALUES ($1, $2, $3, $4, NOW())`,
		scanID, payload.ScopeTargetID, payload.IPPortScanID, "pending")
	if err != nil {
		log.Printf("[ERROR] Failed to create Company metadata scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseCompanyMetaDataScan(scanID, payload.ScopeTargetID, payload.IPPortScanID)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAndParseCompanyMetaDataScan(scanID, scopeTargetID, ipPortScanID string) {
	log.Printf("[INFO] Starting Company metadata scan for IP/Port scan ID %s (scan ID: %s)", ipPortScanID, scanID)
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("company_metadata", scanID)
	defer finishRun()
	if ScanStopped(ctx, "company_metadata", scanID) {
		return
	}

	// Update scan status to running
	_, err := dbPool.Exec(context.Background(),
		`UPDATE company_metadata_scans SET status = 'running', updated_at = NOW() WHERE scan_id = $1`+scanStatusGuardLiteral,
		scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update scan status to running: %v", err)
		return
	}

	// Get live web servers from IP/Port scan
	var liveWebServers []string
	rows, err := dbPool.Query(context.Background(), `
		SELECT url 
		FROM live_web_servers 
		WHERE scan_id = $1 
		ORDER BY url`, ipPortScanID)
	if err != nil {
		log.Printf("[ERROR] Failed to get live web servers: %v", err)
		UpdateCompanyMetaDataScanStatus(scanID, "error", fmt.Sprintf("Failed to get live web servers: %v", err), time.Since(startTime).String())
		return
	}
	defer rows.Close()

	for rows.Next() {
		var url string
		if err := rows.Scan(&url); err != nil {
			log.Printf("[WARN] Failed to scan web server URL: %v", err)
			continue
		}
		liveWebServers = append(liveWebServers, url)
	}

	if len(liveWebServers) == 0 {
		log.Printf("[ERROR] No live web servers found for IP/Port scan ID: %s", ipPortScanID)
		UpdateCompanyMetaDataScanStatus(scanID, "error", "No live web servers found", time.Since(startTime).String())
		return
	}

	if ScanStopped(ctx, "company_metadata", scanID) {
		return
	}

	scope := LoadScanScope(scopeTargetID)
	liveWebServers, leftOut := scope.Keep(liveWebServers)
	if len(liveWebServers) == 0 {
		UpdateCompanyMetaDataScanStatus(scanID, "error", scope.NothingInScope(), time.Since(startTime).String())
		return
	}
	defer NoteLeftOut("company_metadata", scanID, leftOut)

	log.Printf("[INFO] Found %d live web servers to scan for metadata", len(liveWebServers))

	// Every step below updates these rows. They used to be created by the last step, so the first run
	// for a server threw its Katana and ffuf results away.
	if _, err := dbPool.Exec(context.Background(), `
		INSERT INTO target_urls (url, scope_target_id, created_at)
		SELECT DISTINCT u, $2::uuid, NOW() FROM unnest($1::text[]) AS u
		ON CONFLICT (url, scope_target_id) DO NOTHING`, liveWebServers, scopeTargetID); err != nil {
		log.Printf("[ERROR] Failed to prepare the target URLs: %v", err)
		UpdateCompanyMetaDataScanStatus(scanID, "error", "The web servers could not be saved as target URLs", time.Since(startTime).String())
		return
	}

	persistKatanaResults := func(results map[string][]string) {
		log.Printf("[INFO] Storing Katana results for %d URLs", len(results))
		for url, crawledURLs := range results {
			if len(crawledURLs) == 0 {
				continue
			}
			katanaJSON, err := json.Marshal(crawledURLs)
			if err != nil {
				log.Printf("[ERROR] Failed to marshal Katana results for URL %s: %v", url, err)
				continue
			}
			_, err = dbPool.Exec(context.Background(),
				`UPDATE target_urls 
				 SET katana_results = $1::jsonb, updated_at = NOW()
				 WHERE url = $2 AND scope_target_id = $3`,
				string(katanaJSON), url, scopeTargetID)
			if err != nil {
				log.Printf("[ERROR] Failed to store Katana results for URL %s: %v", url, err)
				continue
			}
			log.Printf("[INFO] Successfully stored %d Katana results for URL %s", len(crawledURLs), url)
		}
	}

	// A step that fails does not end the scan: the other steps still run, and the reasons are stored
	// together at the end.
	var failedSteps []string
	startStep := func(label string) {
		// Progress is written at most once a second, so an earlier write would be dropped.
		_ = sleepCtx(ctx, 1100*time.Millisecond)
		ReportScanProgress(ctx, "company_metadata", scanID, 0, len(liveWebServers), label, "")
	}

	// Who the servers are comes first: the other steps ask some of them by name.
	startStep("Names and certificates")
	known := identifyServers(ctx, scopeTargetID, liveWebServers, scope, func(done int, address string) {
		ReportScanProgress(ctx, "company_metadata", scanID, done, len(liveWebServers), "Names and certificates", address)
	})
	answered := map[string]bool{}
	for address := range known {
		answered[address] = true
	}
	if ScanStopped(ctx, "company_metadata", scanID) {
		UpdateCompanyMetaDataScanStatus(scanID, "cancelled", "", time.Since(startTime).String())
		return
	}

	startStep("Screenshots")
	// Pages without an image need no note here: the results show which servers have one.
	if _, failure := screenshotServers(ctx, "company_metadata", scanID, scopeTargetID, liveWebServers, scope, known); failure != "" {
		failedSteps = append(failedSteps, "screenshots: "+failure)
	}
	if ScanStopped(ctx, "company_metadata", scanID) {
		UpdateCompanyMetaDataScanStatus(scanID, "cancelled", "", time.Since(startTime).String())
		return
	}

	log.Printf("[INFO] Starting Katana scan for Company metadata - Total URLs to scan: %d", len(liveWebServers))
	completedKatana := 0
	for _, url := range liveWebServers {
		if ScanStopped(ctx, "company_metadata", scanID) {
			break
		}
		completedKatana++
		ReportScanProgress(ctx, "company_metadata", scanID, completedKatana-1, len(liveWebServers), "Katana crawl", url)
		log.Printf("[INFO] Running Katana scan for URL: %s (%d/%d)", url, completedKatana, len(liveWebServers))
		urlCtx, cancel := context.WithTimeout(askByName(ctx, url, known), 5*time.Minute)

		start, inScope := katanaInScope(urlCtx, url, scope)
		katanaCmd, stopKatana := NewTaggedDockerCommand(urlCtx, scanID, append([]string{
			"docker", "exec", "ars0n-framework-v2-katana-1",
			"katana",
			"-duc",
			"-u", start,
			"-jc",
			"-d", "2",
			"-j",
			"-v",
			"-timeout", "30",
			"-c", "15",
			"-p", "15",
		}, inScope...))

		katanaCmd.WaitDelay = 30 * time.Second

		var stdout, stderr bytes.Buffer
		katanaCmd.Stdout = &stdout
		katanaCmd.Stderr = &stderr

		log.Printf("[DEBUG] Executing Katana command: %s", katanaCmd.String())
		runErr := katanaCmd.Run()
		timedOut := urlCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
		stopKatana()
		cancel()
		if ScanStopped(ctx, "company_metadata", scanID) {
			break
		}
		if runErr != nil {
			if timedOut {
				log.Printf("[WARN] Katana scan timed out for URL %s (%d/%d)", url, completedKatana, len(liveWebServers))
				continue
			}
			log.Printf("[WARN] Katana scan failed for URL %s (%d/%d): %v\nStderr: %s", url, completedKatana, len(liveWebServers), runErr, stderr.String())
			continue
		}
		log.Printf("[INFO] Completed Katana scan for URL: %s (%d/%d)", url, completedKatana, len(liveWebServers))

		var crawledURLs []string
		seenURLs := make(map[string]bool)

		for _, line := range strings.Split(stdout.String(), "\n") {
			if line == "" {
				continue
			}

			var result struct {
				Timestamp string `json:"timestamp"`
				Request   struct {
					Method   string `json:"method"`
					Endpoint string `json:"endpoint"`
					Tag      string `json:"tag"`
					Source   string `json:"source"`
					Raw      string `json:"raw"`
				} `json:"request"`
				Response struct {
					StatusCode    int                    `json:"status_code"`
					Headers       map[string]interface{} `json:"headers"`
					Body          string                 `json:"body"`
					ContentLength int                    `json:"content_length"`
				} `json:"response"`
			}

			if err := json.Unmarshal([]byte(line), &result); err != nil {
				log.Printf("[WARN] Failed to parse Katana output line: %v", err)
				continue
			}

			// Add unique URLs from various sources
			addUniqueURL := func(urlStr string) {
				if urlStr != "" && !seenURLs[urlStr] {
					seenURLs[urlStr] = true
					crawledURLs = append(crawledURLs, urlStr)
				}
			}

			// Process endpoint URL
			addUniqueURL(result.Request.Endpoint)

			// Process source URL
			addUniqueURL(result.Request.Source)

			// Look for URLs in response headers
			for _, headerVals := range result.Response.Headers {
				switch v := headerVals.(type) {
				case string:
					if strings.Contains(v, "http://") || strings.Contains(v, "https://") {
						addUniqueURL(v)
					}
				case []interface{}:
					for _, val := range v {
						if str, ok := val.(string); ok {
							if strings.Contains(str, "http://") || strings.Contains(str, "https://") {
								addUniqueURL(str)
							}
						}
					}
				}
			}
		}

		// Remove any invalid URLs and normalize the rest
		var validURLs []string
		for _, urlStr := range crawledURLs {
			if strings.HasPrefix(urlStr, "http://") || strings.HasPrefix(urlStr, "https://") {
				validURLs = append(validURLs, NormalizeURL(urlStr))
			}
		}
		crawledURLs = validURLs

		log.Printf("[INFO] Katana found %d unique URLs for %s", len(crawledURLs), url)
		if len(crawledURLs) > 0 {
			log.Printf("[DEBUG] First 5 URLs found by Katana for %s:", url)
			for i, crawledURL := range crawledURLs {
				if i >= 5 {
					break
				}
				log.Printf("[DEBUG]   - %s", crawledURL)
			}
			if len(crawledURLs) > 5 {
				log.Printf("[DEBUG]   ... and %d more URLs", len(crawledURLs)-5)
			}
		}
		persistKatanaResults(map[string][]string{url: crawledURLs})
		ReportScanProgress(ctx, "company_metadata", scanID, completedKatana, len(liveWebServers), "Katana crawl", url)
	}

	if ScanStopped(ctx, "company_metadata", scanID) {
		UpdateCompanyMetaDataScanStatus(scanID, "cancelled", "", time.Since(startTime).String())
		return
	}

	startStep("TLS certificates")
	err = runMetaDataSSLScan(ctx, scanID, liveWebServers, scopeTargetID)
	if ScanStopped(ctx, "company_metadata", scanID) {
		UpdateCompanyMetaDataScanStatus(scanID, "cancelled", "", time.Since(startTime).String())
		return
	}
	if err != nil {
		log.Printf("[ERROR] SSL step of Company metadata scan %s: %v", scanID, err)
		failedSteps = append(failedSteps, "SSL checks: "+err.Error())
	}

	startStep("Technologies")
	err = executeAndParseNucleiTechScanWithContext(ctx, scanID, liveWebServers, scopeTargetID, answered)
	if ScanStopped(ctx, "company_metadata", scanID) {
		UpdateCompanyMetaDataScanStatus(scanID, "cancelled", "", time.Since(startTime).String())
		return
	}
	if err != nil {
		log.Printf("[ERROR] Failed to execute Nuclei tech scan: %v", err)
		failedSteps = append(failedSteps, "technologies: "+err.Error())
	}

	// ffuf comes last: after its 5,000 requests a slow server stops answering the other steps.
	log.Printf("[INFO] Starting Ffuf scans for Company metadata - Total URLs to scan: %d", len(liveWebServers))
	completedFfuf := 0
	for _, url := range liveWebServers {
		if ScanStopped(ctx, "company_metadata", scanID) {
			break
		}
		completedFfuf++
		ReportScanProgress(ctx, "company_metadata", scanID, completedFfuf-1, len(liveWebServers), "ffuf scan", url)
		log.Printf("[INFO] Running Ffuf scan for URL: %s (%d/%d)", url, completedFfuf, len(liveWebServers))
		if err := executeFfufScanWithContext(askByName(ctx, url, known), scanID, url, scopeTargetID); err != nil {
			log.Printf("[WARN] Ffuf scan failed for URL %s (%d/%d): %v", url, completedFfuf, len(liveWebServers), err)
			continue
		}
		ReportScanProgress(ctx, "company_metadata", scanID, completedFfuf, len(liveWebServers), "ffuf scan", url)
		log.Printf("[INFO] Completed Ffuf scan for URL: %s (%d/%d)", url, completedFfuf, len(liveWebServers))
	}

	if ScanStopped(ctx, "company_metadata", scanID) {
		UpdateCompanyMetaDataScanStatus(scanID, "cancelled", "", time.Since(startTime).String())
		return
	}

	// Recompute and persist server-side ROI scores for all enriched Company target URLs.
	RecalculateROIScoresForScopeTarget(context.Background(), scopeTargetID)

	silentNote := noteSilentServers(ctx, scopeTargetID, liveWebServers, answered, startTime)
	if len(failedSteps) > 0 {
		if silentNote != "" {
			failedSteps = append(failedSteps, silentNote)
		}
		UpdateCompanyMetaDataScanStatus(scanID, "error", "Some steps failed, the others were saved. "+strings.Join(failedSteps, ". "),
			time.Since(startTime).String())
		return
	}

	UpdateCompanyMetaDataScanStatus(scanID, "success", silentNote, time.Since(startTime).String())
	log.Printf("[INFO] Company metadata scan completed successfully for scan ID: %s", scanID)
}

func UpdateCompanyMetaDataScanStatus(scanID, status, errorMsg, execTime string) {
	_, err := SaveScanRow(
		`UPDATE company_metadata_scans 
		 SET status = $1, error_message = $2, execution_time = $3, updated_at = NOW() 
		 WHERE scan_id = $4`+scanStatusGuardParam,
		status, errorMsg, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update Company metadata scan status: %v", err)
	}
}

func GetCompanyMetaDataScansForIPPortScan(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	ipPortScanID := vars["scan_id"]
	if ipPortScanID == "" {
		http.Error(w, "IP/Port scan ID is required", http.StatusBadRequest)
		return
	}

	rows, err := dbPool.Query(context.Background(), `
		SELECT scan_id, scope_target_id, ip_port_scan_id, status, error_message, execution_time, created_at, updated_at,
			COALESCE(progress_done, 0), COALESCE(progress_total, 0), COALESCE(progress_label, ''), COALESCE(progress_item, '')
		FROM company_metadata_scans 
		WHERE ip_port_scan_id = $1 
		ORDER BY created_at DESC`, ipPortScanID)
	if err != nil {
		log.Printf("[ERROR] Failed to get Company metadata scans: %v", err)
		http.Error(w, "Failed to get Company metadata scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan struct {
			ScanID        string         `json:"scan_id"`
			ScopeTargetID string         `json:"scope_target_id"`
			IPPortScanID  string         `json:"ip_port_scan_id"`
			Status        string         `json:"status"`
			ErrorMessage  sql.NullString `json:"error_message"`
			ExecutionTime sql.NullString `json:"execution_time"`
			CreatedAt     time.Time      `json:"created_at"`
			UpdatedAt     time.Time      `json:"updated_at"`
			ProcessedURLs int            `json:"processed_urls"`
			TotalURLs     int            `json:"total_urls"`
			CurrentStep   string         `json:"current_step"`
			CurrentURL    string         `json:"current_url"`
		}

		err := rows.Scan(&scan.ScanID, &scan.ScopeTargetID, &scan.IPPortScanID, &scan.Status,
			&scan.ErrorMessage, &scan.ExecutionTime, &scan.CreatedAt, &scan.UpdatedAt,
			&scan.ProcessedURLs, &scan.TotalURLs, &scan.CurrentStep, &scan.CurrentURL)
		if err != nil {
			log.Printf("[ERROR] Failed to scan Company metadata scan row: %v", err)
			continue
		}

		scanMap := map[string]interface{}{
			"scan_id":         scan.ScanID,
			"scope_target_id": scan.ScopeTargetID,
			"ip_port_scan_id": scan.IPPortScanID,
			"status":          scan.Status,
			"error_message":   nullStringToString(scan.ErrorMessage),
			"execution_time":  nullStringToString(scan.ExecutionTime),
			"created_at":      scan.CreatedAt.Format(time.RFC3339),
			"updated_at":      scan.UpdatedAt.Format(time.RFC3339),
			"processed_urls":  scan.ProcessedURLs,
			"total_urls":      scan.TotalURLs,
			"current_step":    scan.CurrentStep,
			"current_url":     scan.CurrentURL,
		}
		scans = append(scans, scanMap)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

func GetCompanyMetaDataResults(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	ipPortScanID := vars["scan_id"]
	if ipPortScanID == "" {
		http.Error(w, "IP/Port scan ID is required", http.StatusBadRequest)
		return
	}

	// Get the scope target ID from the IP/Port scan
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target_id FROM ip_port_scans WHERE scan_id = $1`, ipPortScanID).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scope target ID: %v", err)
		http.Error(w, "Failed to get scope target ID", http.StatusInternalServerError)
		return
	}

	// Get all target URLs for this scope target that were created during/after the Company metadata scan
	// This will include the metadata results from the live web servers
	screenshotExpr := "COALESCE((SELECT encode(s.data, 'base64') FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id), screenshot, '')"
	if r.URL.Query().Get("screenshot") == "false" {
		screenshotExpr = "''"
	}
	query := `
		SELECT 
			id, 
			url, 
			scope_target_id,
			status_code,
			title,
			web_server,
			technologies,
			content_length, 
			findings_json, 
			katana_results, 
			ffuf_results,
			http_response,
			http_response_headers,
			has_deprecated_tls,
			has_expired_ssl,
			has_mismatched_ssl,
			has_revoked_ssl,
			has_self_signed_ssl,
			has_untrusted_root_ssl,
			dns_a_records,
			dns_aaaa_records,
			dns_cname_records,
			dns_mx_records,
			dns_txt_records,
			dns_ns_records,
			dns_ptr_records,
			dns_srv_records,
			roi_score,
			created_at,
			` + screenshotExpr + ` AS screenshot,
			(EXISTS (SELECT 1 FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id) OR (screenshot IS NOT NULL AND screenshot != '')) AS has_screenshot
		FROM target_urls 
		WHERE scope_target_id = $1 
		AND url IN (
			SELECT url FROM live_web_servers WHERE scan_id = $2
		)
		ORDER BY roi_score DESC, created_at DESC`

	rows, err := dbPool.Query(r.Context(), query, scopeTargetID, ipPortScanID)
	if err != nil {
		log.Printf("[ERROR] Failed to get Company metadata results: %v", err)
		http.Error(w, "Failed to get Company metadata results", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var targetURLs = []map[string]interface{}{}
	for rows.Next() {
		var (
			id                  string
			url                 string
			scopeTargetID       string
			statusCode          sql.NullInt32
			title               sql.NullString
			webServer           sql.NullString
			technologies        []string
			contentLength       sql.NullInt32
			findingsJSON        sql.NullString
			katanaResults       sql.NullString
			ffufResults         sql.NullString
			httpResponse        sql.NullString
			httpResponseHeaders sql.NullString
			hasDeprecatedTLS    bool
			hasExpiredSSL       bool
			hasMismatchedSSL    bool
			hasRevokedSSL       bool
			hasSelfSignedSSL    bool
			hasUntrustedRootSSL bool
			dnsARecords         []string
			dnsAAAARecords      []string
			dnsCNAMERecords     []string
			dnsMXRecords        []string
			dnsTXTRecords       []string
			dnsNSRecords        []string
			dnsPTRRecords       []string
			dnsSRVRecords       []string
			roiScore            float64
			createdAt           time.Time
			screenshot          sql.NullString
			hasScreenshot       bool
		)

		err := rows.Scan(
			&id, &url, &scopeTargetID, &statusCode, &title, &webServer, &technologies,
			&contentLength, &findingsJSON, &katanaResults, &ffufResults,
			&httpResponse, &httpResponseHeaders, &hasDeprecatedTLS, &hasExpiredSSL,
			&hasMismatchedSSL, &hasRevokedSSL, &hasSelfSignedSSL, &hasUntrustedRootSSL,
			&dnsARecords, &dnsAAAARecords, &dnsCNAMERecords, &dnsMXRecords,
			&dnsTXTRecords, &dnsNSRecords, &dnsPTRRecords, &dnsSRVRecords,
			&roiScore, &createdAt, &screenshot, &hasScreenshot,
		)
		if err != nil {
			log.Printf("[ERROR] Failed to scan Company metadata result row: %v", err)
			continue
		}

		targetURL := map[string]interface{}{
			"id":                     id,
			"url":                    url,
			"scope_target_id":        scopeTargetID,
			"status_code":            nullIntToInt(statusCode),
			"title":                  nullStringToString(title),
			"web_server":             nullStringToString(webServer),
			"technologies":           technologies,
			"content_length":         nullIntToInt(contentLength),
			"findings_json":          nullStringToString(findingsJSON),
			"katana_results":         nullStringToString(katanaResults),
			"ffuf_results":           nullStringToString(ffufResults),
			"http_response":          nullStringToString(httpResponse),
			"http_response_headers":  nullStringToString(httpResponseHeaders),
			"has_deprecated_tls":     hasDeprecatedTLS,
			"has_expired_ssl":        hasExpiredSSL,
			"has_mismatched_ssl":     hasMismatchedSSL,
			"has_revoked_ssl":        hasRevokedSSL,
			"has_self_signed_ssl":    hasSelfSignedSSL,
			"has_untrusted_root_ssl": hasUntrustedRootSSL,
			"dns_a_records":          dnsARecords,
			"dns_aaaa_records":       dnsAAAARecords,
			"dns_cname_records":      dnsCNAMERecords,
			"dns_mx_records":         dnsMXRecords,
			"dns_txt_records":        dnsTXTRecords,
			"dns_ns_records":         dnsNSRecords,
			"dns_ptr_records":        dnsPTRRecords,
			"dns_srv_records":        dnsSRVRecords,
			"roi_score":              roiScore,
			"created_at":             createdAt.Format(time.RFC3339),
			"screenshot":             nullStringToString(screenshot),
			"has_screenshot":         hasScreenshot,
		}

		targetURLs = append(targetURLs, targetURL)
	}

	w.Header().Set("Content-Type", "application/json")
	if targetURLs == nil {
		targetURLs = make([]map[string]interface{}, 0)
	}
	addClues(r.Context(), targetURLs)
	json.NewEncoder(w).Encode(targetURLs)
}

func DeleteTargetURL(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]
	if id == "" {
		http.Error(w, "ID is required in the path", http.StatusBadRequest)
		return
	}

	query := `DELETE FROM target_urls WHERE id = $1`
	result, err := dbPool.Exec(context.Background(), query, id)
	if err != nil {
		log.Printf("Error deleting target URL from database: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if result.RowsAffected() == 0 {
		writeJSONError(w, http.StatusNotFound, "unknown_target_url", "There is no target URL with this id.")
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"message": "Target URL deleted successfully"})
}
