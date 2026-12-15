package utils

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"net/url"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type Sublist3rScanStatus struct {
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

type AssetfinderScanStatus struct {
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

type CTLScanStatus struct {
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

type GauScanStatus struct {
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

type SubfinderScanStatus struct {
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

func RunSublist3rScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[INFO] Received request to run Sublist3r scan")
	var requestData struct {
		FQDN              string  `json:"fqdn"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&requestData); err != nil {
		log.Printf("[ERROR] Failed to decode request body: %v", err)
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	domain := requestData.FQDN
	wildcardDomain := "*." + domain
	log.Printf("[INFO] Processing Sublist3r scan request for domain: %s", domain)

	query := `SELECT id FROM scope_targets WHERE type = 'Wildcard' AND scope_target = $1`
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), query, wildcardDomain).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] No matching wildcard scope target found for domain %s: %v", domain, err)
		http.Error(w, "No matching wildcard scope target found.", http.StatusBadRequest)
		return
	}
	log.Printf("[INFO] Found matching scope target ID: %s", scopeTargetID)

	scanID := uuid.New().String()
	log.Printf("[INFO] Generated new scan ID: %s", scanID)

	var insertQuery string
	var args []interface{}
	if requestData.AutoScanSessionID != nil && *requestData.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO sublist3r_scans (scan_id, domain, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID, *requestData.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO sublist3r_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create Sublist3r scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}
	log.Printf("[INFO] Successfully created Sublist3r scan record in database")

	go ExecuteAndParseSublist3rScan(scanID, domain)

	log.Printf("[INFO] Initiated Sublist3r scan with ID: %s for domain: %s", scanID, domain)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

// ExecuteAndParseSublist3rScan - the original Sublist3r tool is obsolete (its search-engine
// scrapers are all blocked, DNSdumpster/Virustotal are broken), so this scan no longer shells out
// to sublist3r.py. It has been repurposed into a native "Passive OSINT" aggregator that unions
// subdomains from working, key-free passive sources (RapidDNS, URLScan.io, OTX AlienVault passive
// DNS, HackerTarget hostsearch). Certificate Transparency is deliberately NOT queried here because
// the CTL scan already covers crt.sh + certspotter. Each source is best-effort: one failing (e.g. a
// rate-limit) doesn't fail the scan as long as another returns data.
func ExecuteAndParseSublist3rScan(scanID, domain string) {
	defer trackDiscoveryRunner(scanID)()
	log.Printf("[PASSIVE-OSINT] Starting passive subdomain enumeration for %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()

	sources := []struct {
		name  string
		fetch func(string) ([]string, error)
	}{
		{"rapiddns", fetchSubdomainsFromRapidDNS},
		{"urlscan", fetchSubdomainsFromURLScan},
		{"otx", fetchSubdomainsFromOTX},
		{"hackertarget", fetchSubdomainsFromHackerTarget},
	}

	unique := make(map[string]bool)
	var usedSources []string
	var errs []string
	for _, s := range sources {
		subs, err := s.fetch(domain)
		if err != nil {
			log.Printf("[PASSIVE-OSINT] source %s failed for %s: %v", s.name, domain, err)
			errs = append(errs, fmt.Sprintf("%s: %v", s.name, err))
			continue
		}
		for _, sub := range subs {
			unique[sub] = true
		}
		usedSources = append(usedSources, fmt.Sprintf("%s(%d)", s.name, len(subs)))
	}

	command := "passive sources: rapiddns, urlscan, otx, hackertarget"
	if len(unique) == 0 {
		msg := "No subdomains found from any passive source."
		if len(errs) > 0 {
			msg += " (" + strings.Join(errs, "; ") + ")"
		}
		log.Printf("[PASSIVE-OSINT] %s", msg)
		UpdateSublist3rScanStatus(scanID, "error", "", msg, command, time.Since(startTime).String())
		return
	}

	out := make([]string, 0, len(unique))
	for s := range unique {
		out = append(out, s)
	}
	sort.Strings(out)
	result := strings.Join(out, "\n")

	log.Printf("[PASSIVE-OSINT] Found %d unique subdomains for %s via %s", len(out), domain, strings.Join(usedSources, ", "))
	UpdateSublist3rScanStatus(scanID, "success", result, strings.Join(errs, "; "), command+" -> "+strings.Join(usedSources, ", "), time.Since(startTime).String())
}

// rapidDNSSubRegex matches host labels; the domain suffix is appended (quoted) per call.
// fetchSubdomainsFromRapidDNS scrapes RapidDNS's free subdomain page (no API key). The response is
// an HTML table of "<subdomain></td><td><ip>"; we regex out every hostname ending in the target
// domain and let filterCTSubdomains validate/dedupe.
func fetchSubdomainsFromRapidDNS(domain string) ([]string, error) {
	requestURL := fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", url.QueryEscape(domain))
	log.Printf("[PASSIVE-OSINT] [DEBUG] Requesting RapidDNS: %s", requestURL)
	client := &http.Client{Timeout: 30 * time.Second}

	req, err := http.NewRequest("GET", requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rapiddns returned status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	re := regexp.MustCompile(`([A-Za-z0-9_-]+\.)+` + regexp.QuoteMeta(domain))
	names := re.FindAllString(string(bodyBytes), -1)
	filtered := filterCTSubdomains(names, domain)
	if len(filtered) == 0 {
		return nil, fmt.Errorf("rapiddns: no subdomains parsed from response")
	}
	return filtered, nil
}

// fetchSubdomainsFromURLScan queries urlscan.io's free search API (no API key for search) and pulls
// hostnames out of the indexed page/task domains for the target.
func fetchSubdomainsFromURLScan(domain string) ([]string, error) {
	requestURL := fmt.Sprintf("https://urlscan.io/api/v1/search/?q=domain:%s&size=100", url.QueryEscape(domain))
	log.Printf("[PASSIVE-OSINT] [DEBUG] Requesting URLScan: %s", requestURL)
	client := &http.Client{Timeout: 30 * time.Second}

	req, err := http.NewRequest("GET", requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ars0n-framework-v2")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("urlscan returned status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var data struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
			Task struct {
				Domain string `json:"domain"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.Unmarshal(bodyBytes, &data); err != nil {
		return nil, fmt.Errorf("failed to decode urlscan response: %v", err)
	}

	var names []string
	for _, r := range data.Results {
		if r.Page.Domain != "" {
			names = append(names, r.Page.Domain)
		}
		if r.Task.Domain != "" {
			names = append(names, r.Task.Domain)
		}
	}
	return filterCTSubdomains(names, domain), nil
}

// fetchSubdomainsFromHackerTarget queries HackerTarget's free hostsearch API (subdomain,ip lines).
func fetchSubdomainsFromHackerTarget(domain string) ([]string, error) {
	requestURL := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", url.QueryEscape(domain))
	log.Printf("[PASSIVE-OSINT] [DEBUG] Requesting HackerTarget: %s", requestURL)
	client := &http.Client{Timeout: 30 * time.Second}

	req, err := http.NewRequest("GET", requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ars0n-framework-v2")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("hackertarget returned status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	body := string(bodyBytes)
	// HackerTarget returns plain text: "subdomain,ip" per line, or an error/rate-limit message.
	if strings.Contains(body, "API count exceeded") || strings.Contains(body, "error check your search") {
		return nil, fmt.Errorf("hackertarget: %s", strings.TrimSpace(body))
	}

	var names []string
	for _, line := range strings.Split(body, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ",", 2)
		if len(parts) >= 1 && parts[0] != "" {
			names = append(names, parts[0])
		}
	}
	return filterCTSubdomains(names, domain), nil
}

// fetchSubdomainsFromOTX queries AlienVault OTX passive DNS (free, but aggressively rate-limited).
func fetchSubdomainsFromOTX(domain string) ([]string, error) {
	requestURL := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", url.QueryEscape(domain))
	log.Printf("[PASSIVE-OSINT] [DEBUG] Requesting OTX: %s", requestURL)
	client := &http.Client{Timeout: 30 * time.Second}

	req, err := http.NewRequest("GET", requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ars0n-framework-v2")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("otx returned status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var data struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(bodyBytes, &data); err != nil {
		return nil, fmt.Errorf("failed to decode otx response: %v", err)
	}

	var names []string
	for _, r := range data.PassiveDNS {
		names = append(names, r.Hostname)
	}
	return filterCTSubdomains(names, domain), nil
}

func UpdateSublist3rScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating Sublist3r scan status for scan ID %s to %s", scanID, status)
	query := `UPDATE sublist3r_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6 AND status IS DISTINCT FROM 'cancelled'`
	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update Sublist3r scan status: %v", err)
		return
	}
	log.Printf("[INFO] Successfully updated Sublist3r scan status for scan ID %s", scanID)
}

func GetSublist3rScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	var scan Sublist3rScanStatus
	query := `SELECT * FROM sublist3r_scans WHERE scan_id = $1`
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

func GetSublist3rScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT * FROM sublist3r_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan Sublist3rScanStatus
		var scopeTargetID string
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
			&scopeTargetID,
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
			"scope_target_id":      scopeTargetID,
			"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

func RunAssetfinderScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		FQDN              string  `json:"fqdn" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.FQDN == "" {
		http.Error(w, "Invalid request body. `fqdn` is required.", http.StatusBadRequest)
		return
	}

	domain := payload.FQDN
	wildcardDomain := fmt.Sprintf("*.%s", domain)

	query := `SELECT id FROM scope_targets WHERE type = 'Wildcard' AND scope_target = $1`
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), query, wildcardDomain).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] No matching wildcard scope target found for domain %s", domain)
		http.Error(w, "No matching wildcard scope target found.", http.StatusBadRequest)
		return
	}

	scanID := uuid.New().String()
	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO assetfinder_scans (scan_id, domain, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO assetfinder_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseAssetfinderScan(scanID, domain)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAndParseAssetfinderScan(scanID, domain string) {
	defer trackDiscoveryRunner(scanID)()
	log.Printf("[INFO] Starting Assetfinder scan for domain %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()

	runCtx, runCancel := context.WithTimeout(context.Background(), ScanWallClockTimeout(30*time.Minute))
	defer runCancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, tagDiscoveryDockerArgs([]string{
		"docker",
		"exec",
		"ars0n-framework-v2-assetfinder-1",
		"assetfinder",
		"--subs-only",
		domain,
	}, scanID))

	if discoveryScanCancelled("assetfinder", scanID) {
		stopWatch()
		return
	}
	log.Printf("[INFO] Executing command: %s", cmd.String())

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	stopWatch()
	execTime := time.Since(startTime).String()

	if err != nil {
		log.Printf("[ERROR] Assetfinder scan failed for %s: %v", domain, err)
		log.Printf("[ERROR] stderr output: %s", stderr.String())
		UpdateAssetfinderScanStatus(scanID, "error", "", stderr.String(), cmd.String(), execTime)
		return
	}

	result := stdout.String()
	log.Printf("[INFO] Assetfinder scan completed in %s for domain %s", execTime, domain)
	log.Printf("[DEBUG] Raw output length: %d bytes", len(result))

	if result == "" {
		log.Printf("[WARN] No output from Assetfinder scan")
		UpdateAssetfinderScanStatus(scanID, "completed", "", "No results found", cmd.String(), execTime)
	} else {
		log.Printf("[DEBUG] Assetfinder output: %s", result)
		UpdateAssetfinderScanStatus(scanID, "success", result, stderr.String(), cmd.String(), execTime)
	}

	log.Printf("[INFO] Scan status updated for scan %s", scanID)
}

func UpdateAssetfinderScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating Assetfinder scan status for %s to %s", scanID, status)
	query := `UPDATE assetfinder_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6 AND status IS DISTINCT FROM 'cancelled'`
	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update Assetfinder scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated Assetfinder scan status for %s", scanID)
	}
}

func GetAssetfinderScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	var scan AssetfinderScanStatus
	query := `SELECT * FROM assetfinder_scans WHERE scan_id = $1`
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

func GetAssetfinderScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT * FROM assetfinder_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan AssetfinderScanStatus
		var scopeTargetID string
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
			&scopeTargetID,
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
			"scope_target_id":      scopeTargetID,
			"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

func RunGauScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		FQDN              string  `json:"fqdn" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.FQDN == "" {
		http.Error(w, "Invalid request body. `fqdn` is required.", http.StatusBadRequest)
		return
	}

	domain := payload.FQDN
	wildcardDomain := fmt.Sprintf("*.%s", domain)

	// Get the scope target ID
	query := `SELECT id FROM scope_targets WHERE type = 'Wildcard' AND scope_target = $1`
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), query, wildcardDomain).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] No matching wildcard scope target found for domain %s", domain)
		http.Error(w, "No matching wildcard scope target found.", http.StatusBadRequest)
		return
	}

	scanID := uuid.New().String()
	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO gau_scans (scan_id, domain, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO gau_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseGauScan(scanID, domain)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAndParseGauScan(scanID, domain string) {
	defer trackDiscoveryRunner(scanID)()
	log.Printf("[INFO] Starting GAU scan for domain %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()

	// Get rate limit and custom HTTP settings
	rateLimit := GetGauRateLimit()
	_, _ = GetCustomHTTPSettings() // GAU doesn't support custom headers or user agent
	log.Printf("[INFO] Using rate limit of %d for GAU scan", rateLimit)
	log.Printf("[DEBUG] Note: GAU does not support custom headers or user agent")

	// The operator's stored Wildcard configuration for gau, if any. Absent is the normal case and
	// leaves the command line below byte-identical to what it was before this store existed.
	gauSettings := wildcardStoredSettings(context.Background(),
		wildcardScopeTargetID(context.Background(),
			`SELECT scope_target_id::text FROM gau_scans WHERE scan_id = $1`, scanID),
		"gau")

	// Build base command
	baseCmd := []string{
		"docker", "run", "--rm",
		// PINNED BY DIGEST, BECAUSE THERE IS NO VERSION TAG TO PIN TO. sxcurity/gau publishes exactly
		// one tag, "latest" (Docker Hub v2 API reports count:1 for the repository, checked 2026-09-08),
		// so `sxcurity/gau:2.2.4` and every other version-shaped tag simply does not exist and would
		// turn this into an unpullable image. A digest is the only pin available.
		//
		// It needs one because the code around this command is written against gau 2.2.4 and not
		// against "gau": the flag names below and the provider vocabulary in wildcardOptions.go were
		// measured in this container, and the reader further down this function parses stdout as one
		// JSON object per line with a "url" key, which is 2.2.4's --json shape. A floating tag lets the
		// binary drift away from the code that reads it, and the failure is silent: docker exits 0, no
		// line parses, and the scan records zero URLs the same way a genuinely empty archive does.
		//
		// This digest is what "latest" points at now (pushed 2024-10-28) and what is installed on this
		// host, so pinning changes nothing about what runs today.
		"sxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862",
		domain,
		"--providers", "wayback",
		"--json",
		"--verbose",
		"--subs",
		"--threads", "10",
		"--timeout", "60",
		"--retries", "2",
	}

	dockerCmd, configNotes := wildcardCommandWithSettings(baseCmd, "gau", gauSettings)
	for _, note := range configNotes {
		log.Printf("[WARN] [GAU config] %s", note)
	}
	// Labelled with the scan id so a cancel can find this run's ephemeral container and nothing else.
	dockerCmd = tagDiscoveryDockerArgs(dockerCmd, scanID)

	if discoveryScanCancelled("gau", scanID) {
		return
	}
	// Note: GAU does not support custom headers or user agent
	gauCtx, gauCancel := context.WithTimeout(context.Background(), ScanWallClockTimeout(45*time.Minute))
	cmd, stopGau := NewTaggedDockerCommand(gauCtx, scanID, dockerCmd)

	log.Printf("[INFO] Executing command: %s", strings.Join(dockerCmd, " "))

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	stopGau()
	gauCancel()
	execTime := time.Since(startTime).String()

	if err != nil {
		log.Printf("[ERROR] GAU scan failed for %s: %v", domain, err)
		log.Printf("[ERROR] stderr output: %s", stderr.String())
		UpdateGauScanStatus(scanID, "error", "", wildcardAnnotatedStderr(stderr.String(), configNotes), strings.Join(dockerCmd, " "), execTime)
		return
	}

	result := stdout.String()
	log.Printf("[INFO] GAU scan completed in %s for domain %s", execTime, domain)
	log.Printf("[DEBUG] Raw output length: %d bytes", len(result))
	if stderr.Len() > 0 {
		log.Printf("[DEBUG] stderr output: %s", stderr.String())
	}

	// Check if we have actual results
	if result == "" {
		// Try a second attempt with different flags.
		//
		// THE OPERATOR'S SETTINGS GOVERN THIS ATTEMPT TOO, and that is a deliberate decision rather
		// than an oversight. This retry hardcodes a DIFFERENT provider list, thread count, timeout and
		// retry count, and gau has four measured ways to return an empty first attempt (an all-invalid
		// provider list, an unreachable proxy, a date window that predates the archive history, and a
		// match filter that matches nothing), so it fires often. Applying the configuration to only
		// the first attempt would mean an operator who set providers=wayback,otx silently got
		// wayback,otx,urlscan at 5 threads whenever it did.
		retryBase := []string{
			"docker", "run", "--rm",
			// The same digest as the first attempt, and it has to be: the retry exists to try
			// different flags against the SAME binary, so if these two references could ever resolve
			// to different images the retry would be testing a second variable and its result would
			// not mean what this comment block says it means. See the first attempt above for why gau
			// is pinned by digest rather than by tag.
			"sxcurity/gau@sha256:e5ad95a6fce296e671b83039d84fc0629afd320cc05ac91972ce83b4ac18b862",
			domain,
			"--providers", "wayback,otx,urlscan",
			"--subs",
			"--threads", "5",
			"--timeout", "30",
			"--retries", "3",
		}
		var retryNotes []string
		dockerCmd, retryNotes = wildcardCommandWithSettings(retryBase, "gau", gauSettings)
		for _, note := range retryNotes {
			log.Printf("[WARN] [GAU config] retry attempt: %s", note)
			configNotes = append(configNotes, "retry attempt: "+note)
		}
		dockerCmd = tagDiscoveryDockerArgs(dockerCmd, scanID)

		// An empty first attempt is also what a cancelled one looks like if its container was removed
		// after it exited cleanly; do not start a second archive sweep for a scan nobody wants.
		if discoveryScanCancelled("gau", scanID) {
			return
		}

		log.Printf("[INFO] No results from first attempt, trying second attempt with command: %s", strings.Join(dockerCmd, " "))

		stdout.Reset()
		stderr.Reset()
		retryCtx, retryCancel := context.WithTimeout(context.Background(), ScanWallClockTimeout(45*time.Minute))
		cmd, stopRetry := NewTaggedDockerCommand(retryCtx, scanID, dockerCmd)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err = cmd.Run()
		stopRetry()
		retryCancel()

		if err == nil {
			result = stdout.String()
		}
	}

	// Process results to limit the number of URLs if necessary
	if result != "" {
		lines := strings.Split(strings.TrimSpace(result), "\n")
		lineCount := len(lines)
		log.Printf("[INFO] GAU scan found %d URLs for domain %s", lineCount, domain)

		// Check if results exceed 1000 URLs
		if lineCount > 1000 {
			log.Printf("[INFO] Results exceed 1000 URLs, setting status to 'processing' while reducing to unique subdomains")

			// Update status to "processing" to let the frontend know we're still working
			UpdateGauScanStatus(scanID, "processing", "", "Processing large result set...", strings.Join(dockerCmd, " "), execTime)

			// Map to store unique subdomains and their representative URL
			uniqueSubdomains := make(map[string]string)

			// Process each URL to extract subdomains
			for _, line := range lines {
				if line == "" {
					continue
				}

				// Extract URL - handle both raw URLs and JSON format
				var urlStr string

				// First try to parse as JSON
				var gauResult struct {
					URL string `json:"url"`
				}

				if err := json.Unmarshal([]byte(line), &gauResult); err == nil && gauResult.URL != "" {
					// Successfully parsed as JSON
					urlStr = gauResult.URL
				} else if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
					// Line appears to be a raw URL
					urlStr = line
				} else {
					log.Printf("[ERROR] Failed to parse GAU result, not valid JSON or URL: %s", line)
					continue
				}

				// Extract subdomain from URL
				parsedURL, err := url.Parse(urlStr)
				if err != nil {
					log.Printf("[ERROR] Failed to parse URL %s: %v", urlStr, err)
					continue
				}

				hostname := parsedURL.Hostname()
				if hostname == "" {
					continue
				}

				// Store the first URL for each unique subdomain
				if _, exists := uniqueSubdomains[hostname]; !exists {
					// If it was raw URL, create proper JSON for storage
					if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
						jsonData, _ := json.Marshal(map[string]string{"url": line})
						uniqueSubdomains[hostname] = string(jsonData)
					} else {
						uniqueSubdomains[hostname] = line
					}
				}
			}

			// Build a new result string with only unique subdomain URLs
			var uniqueResults []string
			for _, jsonLine := range uniqueSubdomains {
				uniqueResults = append(uniqueResults, jsonLine)
			}

			// Replace the original result with the reduced set
			result = strings.Join(uniqueResults, "\n")
			log.Printf("[INFO] Reduced %d URLs to %d unique subdomain URLs", lineCount, len(uniqueResults))

			// Now update with the final result and set status to success
			UpdateGauScanStatus(scanID, "success", result, wildcardAnnotatedStderr(stderr.String(), configNotes), strings.Join(dockerCmd, " "), execTime)
		} else {
			// If results don't exceed 1000, just update with success directly
			UpdateGauScanStatus(scanID, "success", result, wildcardAnnotatedStderr(stderr.String(), configNotes), strings.Join(dockerCmd, " "), execTime)
		}
	} else {
		// Empty result, update with success status
		UpdateGauScanStatus(scanID, "success", result, wildcardAnnotatedStderr(stderr.String(), configNotes), strings.Join(dockerCmd, " "), execTime)
	}

	log.Printf("[INFO] Scan status updated for scan %s", scanID)
}

func UpdateGauScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating GAU scan status for %s to %s", scanID, status)
	query := `UPDATE gau_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6 AND status IS DISTINCT FROM 'cancelled'`
	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update GAU scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated GAU scan status for %s", scanID)
	}
}

func GetGauScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scanID"]

	var scan GauScanStatus
	query := `SELECT * FROM gau_scans WHERE scan_id = $1`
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

func GetGauScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT * FROM gau_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan GauScanStatus
		var scopeTargetID string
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
			&scopeTargetID,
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
			"scope_target_id":      scopeTargetID,
			"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

func RunCTLScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[INFO] Starting CTL scan request handling")
	var payload struct {
		FQDN              string  `json:"fqdn" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.FQDN == "" {
		log.Printf("[ERROR] Invalid request body: %v", err)
		http.Error(w, "Invalid request body. `fqdn` is required.", http.StatusBadRequest)
		return
	}

	domain := payload.FQDN
	log.Printf("[INFO] Processing CTL scan for domain: %s", domain)
	wildcardDomain := fmt.Sprintf("*.%s", domain)
	log.Printf("[DEBUG] Constructed wildcard domain: %s", wildcardDomain)

	query := `SELECT id FROM scope_targets WHERE type = 'Wildcard' AND scope_target = $1`
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), query, wildcardDomain).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] No matching wildcard scope target found for domain %s: %v", domain, err)
		http.Error(w, "No matching wildcard scope target found.", http.StatusBadRequest)
		return
	}
	log.Printf("[INFO] Found scope target ID: %s for domain: %s", scopeTargetID, domain)

	scanID := uuid.New().String()
	log.Printf("[INFO] Generated new scan ID: %s", scanID)
	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO ctl_scans (scan_id, domain, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO ctl_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}
	log.Printf("[INFO] Successfully created CTL scan record in database")

	go ExecuteAndParseCTLScan(scanID, domain)

	log.Printf("[INFO] CTL scan initiated successfully, returning scan ID: %s", scanID)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAndParseCTLScan(scanID, domain string) {
	defer trackDiscoveryRunner(scanID)()
	log.Printf("[INFO] Starting CTL scan execution for domain %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()

	// CTL has no command line, so its stored configuration is read into a struct rather than composed
	// into arguments. With nothing stored, ctlRunConfigFrom returns the exact literals this function
	// used before the store existed and every request below is unchanged.
	ctlSettings := wildcardStoredSettings(context.Background(),
		wildcardScopeTargetID(context.Background(),
			`SELECT scope_target_id::text FROM ctl_scans WHERE scan_id = $1`, scanID),
		"ctl")
	cfg, configNotes := ctlRunConfigFrom(ctlSettings)
	for _, note := range configNotes {
		log.Printf("[WARN] [CTL config] %s", note)
	}

	subdomains, source, err := fetchCTLSubdomains(domain, cfg)
	if err != nil {
		log.Printf("[CTL] [ERROR] All CT sources failed for %s: %v", domain, err)
		UpdateCTLScanStatus(scanID, "error", "", wildcardAnnotatedStderr(err.Error(), configNotes), "", time.Since(startTime).String())
		return
	}

	subdomains, policyNotes := ctlApplyResultPolicy(subdomains, domain, cfg)
	configNotes = append(configNotes, policyNotes...)

	// The two anti-silent-nothing controls, both OFF by default so the stored row is unchanged for an
	// unconfigured target. crt.sh answers HTTP 200 with a valid empty array for a domain it knows
	// nothing about, and can answer 200 with a short body when its backend is degraded, so without
	// these a scan that SAW nothing and a scan that FOUND nothing are the same row in ctl_scans.
	if cfg.minResultsWarn > 0 && len(subdomains) < cfg.minResultsWarn {
		warning := fmt.Sprintf("Only %d subdomains were returned, below the configured warning threshold of %d. "+
			"Source: %s. An unauthenticated certspotter fallback returns single-digit counts for domains with "+
			"hundreds, so check the source before trusting this result.", len(subdomains), cfg.minResultsWarn, source)
		log.Printf("[CTL] [WARN] %s", warning)
		configNotes = append(configNotes, warning)
	}
	if cfg.failOnZeroResults && len(subdomains) == 0 {
		failure := "failOnZeroResults is on and this scan returned no subdomains, so it is recorded as an " +
			"error rather than a success. Source: " + source
		log.Printf("[CTL] [ERROR] %s", failure)
		UpdateCTLScanStatus(scanID, "error", "", wildcardAnnotatedStderr(failure, configNotes), source, time.Since(startTime).String())
		return
	}

	result := strings.Join(subdomains, "\n")
	log.Printf("[CTL] [INFO] Found %d subdomains for %s via %s", len(subdomains), domain, source)
	UpdateCTLScanStatus(scanID, "success", result, wildcardAnnotatedStderr("", configNotes), source, time.Since(startTime).String())
	log.Printf("[INFO] CTL scan completed and results stored successfully for domain %s", domain)
}

// fetchCTLSubdomains queries Certificate Transparency logs for subdomains of domain.
//
// The DEFAULT strategy is unchanged: crt.sh (the most complete aggregator) with a certspotter
// fallback, because crt.sh is chronically overloaded and frequently returns 502/timeouts. cfg can
// select the other three strategies, and union_both exists because the two sources are not
// equivalent and the either/or wastes one of them: when crt.sh succeeds, certspotter's unique names
// are never seen at all.
//
// The returned source string is stored in ctl_scans.command, so which source a result came from and
// which URL was actually requested stays answerable after the fact.
func fetchCTLSubdomains(domain string, cfg ctlRunConfig) (subdomains []string, source string, err error) {
	crtShSource := "GET " + ctlCrtShQuery(domain, cfg)
	certspotterSource := fmt.Sprintf("GET https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
	if cfg.certspotterAPIKey != "" {
		certspotterSource += " (authenticated)"
	}

	crtSh := func() ([]string, error) { return fetchCTLFromCrtSh(domain, cfg) }
	certspotter := func() ([]string, error) { return fetchCTLFromCertspotter(domain, cfg) }

	switch cfg.sourceMode {
	case "crtsh_only":
		subs, crtErr := ctlFetchWithRetries(cfg, crtSh)
		if crtErr != nil {
			return nil, "", fmt.Errorf("crt.sh failed and sourceMode is crtsh_only, so there is no fallback: %v", crtErr)
		}
		return subs, crtShSource + " (crtsh_only)", nil

	case "certspotter_only":
		subs, csErr := ctlFetchWithRetries(cfg, certspotter)
		if csErr != nil {
			return nil, "", fmt.Errorf("certspotter failed and sourceMode is certspotter_only, so there is no fallback: %v", csErr)
		}
		return subs, certspotterSource + " (certspotter_only)", nil

	case "union_both":
		crtSubs, crtErr := ctlFetchWithRetries(cfg, crtSh)
		csSubs, csErr := ctlFetchWithRetries(cfg, certspotter)
		if crtErr != nil && csErr != nil {
			return nil, "", fmt.Errorf("both Certificate Transparency sources failed. crt.sh: %v. certspotter: %v", crtErr, csErr)
		}
		// Deliberately NOT an error when one source fails: a union that lost half its inputs is still
		// better than nothing, and which half it lost is recorded in the source string rather than
		// left for the operator to guess.
		merged := filterCTSubdomains(append(append([]string{}, crtSubs...), csSubs...), domain)
		unionSource := fmt.Sprintf("union_both: %s [%s] + %s [%s]",
			crtShSource, ctlSourceOutcome(len(crtSubs), crtErr),
			certspotterSource, ctlSourceOutcome(len(csSubs), csErr))
		if crtErr != nil {
			log.Printf("[CTL] [WARN] union_both: crt.sh failed for %s (%v), continuing with certspotter only", domain, crtErr)
		}
		if csErr != nil {
			log.Printf("[CTL] [WARN] union_both: certspotter failed for %s (%v), continuing with crt.sh only", domain, csErr)
		}
		return merged, unionSource, nil
	}

	// crtsh_then_certspotter, the default and the behaviour this function has always had.
	subs, crtErr := ctlFetchWithRetries(cfg, crtSh)
	if crtErr == nil {
		return subs, crtShSource, nil
	}
	log.Printf("[CTL] [WARN] crt.sh failed for %s (%v) - falling back to certspotter", domain, crtErr)

	subs, csErr := ctlFetchWithRetries(cfg, certspotter)
	if csErr == nil {
		return subs, certspotterSource + " (crt.sh fallback)", nil
	}
	return nil, "", fmt.Errorf("both Certificate Transparency sources failed. crt.sh: %v. certspotter fallback: %v", crtErr, csErr)
}

// ctlSourceOutcome describes one source's contribution to a union run in the stored source string.
func ctlSourceOutcome(count int, err error) string {
	if err != nil {
		return "FAILED: " + err.Error()
	}
	return fmt.Sprintf("%d names", count)
}

// filterCTSubdomains lowercases, strips wildcard prefixes, and keeps only names that are the domain
// itself or a subdomain of it, returning a sorted, deduplicated slice.
func filterCTSubdomains(names []string, domain string) []string {
	unique := make(map[string]bool)
	for _, name := range names {
		sub := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "*."))
		if sub != "" && (sub == domain || strings.HasSuffix(sub, "."+domain)) {
			unique[sub] = true
		}
	}
	out := make([]string, 0, len(unique))
	for s := range unique {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func fetchCTLFromCrtSh(domain string, cfg ctlRunConfig) ([]string, error) {
	// crt.sh blocks/deprioritizes Go's default User-Agent, so present as a browser. The timeout is a
	// COVERAGE setting wearing a timeout's clothes: cutting it makes the certspotter fallback fire
	// more often, and the fallback silently returns a fraction of the data. It defaults to the 45s
	// this code has always used.
	requestURL := ctlCrtShQuery(domain, cfg)
	log.Printf("[CTL] [DEBUG] Requesting crt.sh URL: %s", requestURL)
	client := &http.Client{Timeout: cfg.crtShTimeout}

	req, err := http.NewRequest("GET", requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", cfg.crtShUserAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Connection", "keep-alive")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh returned status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if bs := string(bodyBytes); strings.Contains(bs, "Sorry, something went wrong") ||
		strings.Contains(bs, "searches that would produce many results may never succeed") {
		return nil, fmt.Errorf("crt.sh returned an error page (too many results or overloaded)")
	}

	var results []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(bodyBytes, &results); err != nil {
		return nil, fmt.Errorf("failed to decode crt.sh response: %v", err)
	}

	// crt.sh packs multiple SAN entries into name_value separated by newlines.
	var names []string
	for _, r := range results {
		names = append(names, strings.Split(r.NameValue, "\n")...)
	}
	return filterCTSubdomains(names, domain), nil
}

func fetchCTLFromCertspotter(domain string, cfg ctlRunConfig) ([]string, error) {
	requestURL := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
	log.Printf("[CTL] [DEBUG] Requesting certspotter URL: %s", requestURL)
	client := &http.Client{Timeout: cfg.certspotterTimeout}

	req, err := http.NewRequest("GET", requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ars0n-framework-v2")
	req.Header.Set("Accept", "application/json")
	// MEASURED: unauthenticated certspotter returned 17 issuances and 9 unique DNS names for
	// hackerone.com, and &limit=1000 and the documented after= cursor both changed nothing, so that
	// is the hard unauthenticated ceiling rather than a pagination bug. A bogus bearer token returned
	// HTTP 401, which proves the header is read and only a real key was ever missing.
	if cfg.certspotterAPIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.certspotterAPIKey)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("certspotter returned status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var results []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(bodyBytes, &results); err != nil {
		return nil, fmt.Errorf("failed to decode certspotter response: %v", err)
	}

	var names []string
	for _, r := range results {
		names = append(names, r.DNSNames...)
	}
	return filterCTSubdomains(names, domain), nil
}

func UpdateCTLScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating CTL scan status for scan ID %s to %s", scanID, status)
	query := `UPDATE ctl_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6 AND status IS DISTINCT FROM 'cancelled'`

	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update CTL scan status for scan ID %s: %v", scanID, err)
		log.Printf("[ERROR] Update attempted with: status=%s, result_length=%d, stderr_length=%d, command_length=%d, execTime=%s",
			status, len(result), len(stderr), len(command), execTime)
	} else {
		log.Printf("[INFO] Successfully updated CTL scan status to %s for scan ID %s", status, scanID)
	}
}

func GetCTLScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]
	log.Printf("[INFO] Retrieving CTL scan status for scan ID: %s", scanID)

	var scan CTLScanStatus
	query := `SELECT * FROM ctl_scans WHERE scan_id = $1`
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
			log.Printf("[ERROR] CTL scan not found for scan ID: %s", scanID)
			http.Error(w, "Scan not found", http.StatusNotFound)
		} else {
			log.Printf("[ERROR] Failed to get CTL scan status for scan ID %s: %v", scanID, err)
			http.Error(w, "Failed to get scan status", http.StatusInternalServerError)
		}
		return
	}

	log.Printf("[INFO] Successfully retrieved CTL scan status for scan ID %s: %s", scanID, scan.Status)
	if scan.Result.Valid {
		log.Printf("[DEBUG] Scan has valid results of length: %d bytes", len(scan.Result.String))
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
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("[ERROR] Failed to encode CTL scan response: %v", err)
	} else {
		log.Printf("[INFO] Successfully sent CTL scan status response")
	}
}

func GetCTLScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT * FROM ctl_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan CTLScanStatus
		var scopeTargetID string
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
			&scopeTargetID,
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
			"scope_target_id":      scopeTargetID,
			"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

func RunSubfinderScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		FQDN              string  `json:"fqdn" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.FQDN == "" {
		http.Error(w, "Invalid request body. `fqdn` is required.", http.StatusBadRequest)
		return
	}

	domain := payload.FQDN
	wildcardDomain := fmt.Sprintf("*.%s", domain)

	query := `SELECT id FROM scope_targets WHERE type = 'Wildcard' AND scope_target = $1`
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), query, wildcardDomain).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] No matching wildcard scope target found for domain %s", domain)
		http.Error(w, "No matching wildcard scope target found.", http.StatusBadRequest)
		return
	}

	scanID := uuid.New().String()
	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO subfinder_scans (scan_id, domain, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO subfinder_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, domain, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAndParseSubfinderScan(scanID, domain)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAndParseSubfinderScan(scanID, domain string) {
	defer trackDiscoveryRunner(scanID)()
	log.Printf("[INFO] Starting Subfinder scan for domain %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()

	// The per-target Wildcard configuration for this tool, if the operator has set any. Absent is the
	// normal case and adds nothing to the command line. subfinderWildcardCommandArgs also documents
	// the deliberate -silent -> -stats change and the rate-limit precedence.
	ctx := context.Background()
	stored, scopeTargetID := wildcardWireStoredSettings(ctx, "subfinder_scans", scanID, "subfinder")
	args, configNotes := subfinderWildcardCommandArgs(domain, GetSubfinderRateLimit(), stored)
	if len(stored) > 0 {
		log.Printf("[INFO] Subfinder is using %d stored Wildcard setting(s) for scope target %s", len(stored), scopeTargetID)
	}
	// Anything the configuration asked for that did NOT reach the command line, named with its reason
	// rather than dropped in silence.
	for _, note := range configNotes {
		log.Printf("[WARN] Subfinder Wildcard configuration for scope target %s: %s", scopeTargetID, note)
	}

	runCtx, runCancel := context.WithTimeout(context.Background(), ScanWallClockTimeout(45*time.Minute))
	defer runCancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, append([]string{"docker"}, tagDiscoveryDockerArgs(args, scanID)...))

	if discoveryScanCancelled("subfinder", scanID) {
		stopWatch()
		return
	}
	log.Printf("[INFO] Executing command: %s", cmd.String())

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	stopWatch()
	execTime := time.Since(startTime).String()

	if err != nil {
		log.Printf("[ERROR] Subfinder scan failed for %s: %v", domain, err)
		log.Printf("[ERROR] stderr output: %s", stderr.String())
		UpdateSubfinderScanStatus(scanID, "error", "", stderr.String(), cmd.String(), execTime)
		return
	}

	result := stdout.String()
	log.Printf("[INFO] Subfinder scan completed in %s for domain %s", execTime, domain)
	log.Printf("[DEBUG] Raw output length: %d bytes", len(result))

	if result == "" {
		log.Printf("[WARN] No output from Subfinder scan")
		// The zero-result path is the one that used to be undiagnosable: it overwrote stderr with the
		// literal "No results found", so a scan where a bad proxy made every source fail was stored
		// identically to a domain that genuinely has none. Now that the runner passes -stats instead of
		// -silent, stderr carries the per-source table (source, duration, results, requests, errors) and
		// that is the only evidence which of the two happened, so it is KEPT.
		//
		// The STATUS is deliberately unchanged. Turning "every source errored" into an error is a change
		// to a success path and belongs to whoever owns that decision; this only stops the evidence for
		// it being thrown away.
		diagnostics := strings.TrimSpace(stderr.String())
		if diagnostics == "" {
			diagnostics = "No results found"
		} else {
			diagnostics = "No results found. Subfinder -stats output follows.\n" + diagnostics
		}
		UpdateSubfinderScanStatus(scanID, "completed", "", diagnostics, cmd.String(), execTime)
	} else {
		log.Printf("[DEBUG] Subfinder output: %s", result)
		UpdateSubfinderScanStatus(scanID, "success", result, stderr.String(), cmd.String(), execTime)
	}

	log.Printf("[INFO] Scan status updated for scan %s", scanID)
}

func UpdateSubfinderScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating Subfinder scan status for %s to %s", scanID, status)
	query := `UPDATE subfinder_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6 AND status IS DISTINCT FROM 'cancelled'`
	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update Subfinder scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated Subfinder scan status for %s", scanID)
	}
}

func GetSubfinderScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	var scan SubfinderScanStatus
	query := `SELECT * FROM subfinder_scans WHERE scan_id = $1`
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

func GetSubfinderScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT * FROM subfinder_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan SubfinderScanStatus
		var scopeTargetID string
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
			&scopeTargetID,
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
			"scope_target_id":      scopeTargetID,
			"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}
