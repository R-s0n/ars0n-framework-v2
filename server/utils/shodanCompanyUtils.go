package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type ShodanCompanyScanStatus struct {
	ID                string         `json:"id"`
	ScanID            string         `json:"scan_id"`
	CompanyName       string         `json:"company_name"`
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

type ShodanSearchResponse struct {
	Matches []ShodanMatch `json:"matches"`
	Total   int           `json:"total"`
}

type ShodanMatch struct {
	IP        interface{} `json:"ip"`
	Hostnames []string    `json:"hostnames"`
	SSL       *ShodanSSL  `json:"ssl,omitempty"`
	HTTP      *ShodanHTTP `json:"http,omitempty"`
	Org       string      `json:"org,omitempty"`
}

type ShodanSSL struct {
	Cert *ShodanCert `json:"cert,omitempty"`
}

type ShodanCert struct {
	Subject        *ShodanSubject `json:"subject,omitempty"`
	SubjectAltName []string       `json:"names,omitempty"`
}

type ShodanSubject struct {
	CN string `json:"CN,omitempty"`
	O  string `json:"O,omitempty"`
}

type ShodanHTTP struct {
	Host string `json:"host,omitempty"`
}

func RunShodanCompanyScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[SHODAN-COMPANY] [INFO] Starting Shodan Company scan request handling")
	var payload struct {
		CompanyName       string  `json:"company_name" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.CompanyName == "" {
		log.Printf("[SHODAN-COMPANY] [ERROR] Invalid request body: %v", err)
		http.Error(w, "Invalid request body. `company_name` is required.", http.StatusBadRequest)
		return
	}

	companyName := payload.CompanyName
	log.Printf("[SHODAN-COMPANY] [INFO] Processing Shodan Company scan for company: %s", companyName)

	query := `SELECT id FROM scope_targets WHERE type = 'Company' AND scope_target = $1`
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), query, companyName).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[SHODAN-COMPANY] [ERROR] No matching company scope target found for company %s: %v", companyName, err)
		http.Error(w, "No matching company scope target found.", http.StatusBadRequest)
		return
	}
	log.Printf("[SHODAN-COMPANY] [INFO] Found scope target ID: %s for company: %s", scopeTargetID, companyName)

	scanID := uuid.New().String()
	log.Printf("[SHODAN-COMPANY] [INFO] Generated new scan ID: %s", scanID)

	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO shodan_company_scans (scan_id, company_name, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, companyName, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO shodan_company_scans (scan_id, company_name, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, companyName, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[SHODAN-COMPANY] [ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}
	log.Printf("[SHODAN-COMPANY] [INFO] Successfully created Shodan Company scan record in database")

	go ExecuteShodanCompanyScan(scanID, companyName)

	log.Printf("[SHODAN-COMPANY] [INFO] Shodan Company scan initiated successfully, returning scan ID: %s", scanID)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteShodanCompanyScan(scanID, companyName string) {
	log.Printf("[SHODAN-COMPANY] [INFO] Starting Shodan Company scan execution for company %s (scan ID: %s)", companyName, scanID)
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("shodan_company", scanID)
	defer finishRun()
	if ScanStopped(ctx, "shodan_company", scanID) {
		return
	}

	UpdateShodanCompanyScanStatus(scanID, "running", "", "", "", "")

	key, err := loadToolAPIKey(ctx, "Shodan")
	if err != nil {
		log.Printf("[SHODAN-COMPANY] [ERROR] %v", err)
		UpdateShodanCompanyScanStatus(scanID, "error", "", err.Error(), "", time.Since(startTime).String())
		return
	}
	apiKey := key.APIKey

	log.Printf("[SHODAN-COMPANY] [INFO] Successfully retrieved Shodan API key")

	// The per-target Company settings, from the ONE store the Settings screen and the MCP company tool
	// both write. Absent is the normal case.
	scopeTargetID := companyScopeTargetForScan(
		context.Background(), "shodan_company_scans", scanID, "shodan_company")
	tool, settings, notes := companyRunnerSettings(scopeTargetID, "shodan_company")
	plan := shodanCompanyPlanFor(companyName, settings)
	if plan.Configured {
		log.Printf("[SHODAN-COMPANY] [INFO] Running with stored Company settings for scope target %s: %s",
			scopeTargetID, companySettingsSummary(settings))
	}
	companyLogNotes("SHODAN-COMPANY", notes)

	domains, reading, err := searchShodanForCompany(ctx, companyName, apiKey, plan)
	if ScanStopped(ctx, "shodan_company", scanID) {
		return
	}
	command := shodanCompanyCommand(tool, plan, scopeTargetID, settings, notes)
	refusal := keyedRefusalOf(err)
	if err != nil {
		log.Printf("[SHODAN-COMPANY] [ERROR] The search ended early: %v", err)
	}
	if refusal == refusedLimit && plan.TreatRateLimitAsError {
		UpdateShodanCompanyScanStatus(scanID, "error", "", err.Error(), command, time.Since(startTime).String())
		return
	}
	// The setting is about searches that failed by accident. A wrong key or a plan without this search is
	// always an error.
	emptyIsError := true
	if err != nil && refusal == refusedOther && !plan.FailWhenAllQueriesFail && len(domains) == 0 {
		err, emptyIsError = nil, false
	}
	status, result, message := keyedScanOutcome(shodanService, companyName, domains, len(domains), reading, err, emptyIsError)
	UpdateShodanCompanyScanStatus(scanID, status, result, message, command, time.Since(startTime).String())
	log.Printf("[SHODAN-COMPANY] [INFO] Shodan Company scan for company %s ended as %s (scan ID: %s)", companyName, status, scanID)
}

// shodanCompanyCommand is what the scan row records as "what did this actually run". Empty unless
// something was configured, so a default scan's row is unchanged.
func shodanCompanyCommand(tool CompanyTool, plan shodanCompanyPlan, scopeTargetID string,
	settings map[string]any, notes []string) string {
	if len(settings) == 0 && len(notes) == 0 {
		return ""
	}
	// The API key is deliberately NOT reconstructed into this string. It travels in the QUERY STRING of
	// the real request, which is its own recorded defect (Shodan accepts it as a header and the runner
	// should use that), and there is no reason to copy it into the database as well.
	return "GET https://api.shodan.io/shodan/host/search?key=REDACTED&query=<each of: " +
		strings.Join(plan.Queries, " | ") + ">\n" +
		companySettingsPreamble(tool, scopeTargetID, settings, notes)
}

// searchShodanForCompany runs the configured searches and reads names from the configured fields. A search
// that fails is counted and the others still run, but after a refusal of the key or the account the rest
// would fail the same way, so they are skipped. The error is the first thing that went wrong. What was
// found is returned with it.
func searchShodanForCompany(ctx context.Context, companyName, apiKey string, plan shodanCompanyPlan) ([]string, keyedReading, error) {
	log.Printf("[SHODAN-COMPANY] [INFO] Searching Shodan for company: %s", companyName)
	client := &http.Client{Timeout: plan.Timeout}
	found := map[string]bool{}
	keep := func(field string, names ...string) {
		if !plan.harvests(field) {
			return
		}
		for _, raw := range names {
			for _, name := range shodanCompanyNames(plan, raw) {
				found[name] = true
			}
		}
	}
	reading := keyedReading{Searches: len(plan.Queries)}
	var firstErr error

	asked := false
searches:
	for i, query := range plan.Queries {
		read, total, pages := 0, 0, 0
		for page := 1; page <= plan.MaxPages; page++ {
			// Shodan allows one request per second.
			if asked && sleepCtx(ctx, plan.Delay) != nil {
				return nil, reading, ctx.Err()
			}
			asked = true

			log.Printf("[SHODAN-COMPANY] [INFO] Executing Shodan query: %s (page %d)", query, page)
			var answer ShodanSearchResponse
			err := shodanService.ask(ctx, client, apiKey, plan.Retries, plan.Delay, func() (*http.Request, error) {
				return http.NewRequest(http.MethodGet, shodanCompanyRequestURL(apiKey, query, page), nil)
			}, &answer)
			if ctx.Err() != nil {
				return nil, reading, ctx.Err()
			}
			if err != nil {
				log.Printf("[SHODAN-COMPANY] [WARN] Shodan query '%s' page %d failed: %v", query, page, err)
				if firstErr == nil {
					firstErr = err
				}
				if pages == 0 {
					reading.Missed++
				}
				if keyedRefusalOf(err) != refusedOther {
					firstErr = err
					reading.Missed += len(plan.Queries) - i - 1
					reading.add(read, total, pages)
					break searches
				}
				break
			}

			pages = page
			read += len(answer.Matches)
			total = max(answer.Total, read)
			for _, match := range answer.Matches {
				if match.SSL != nil && match.SSL.Cert != nil {
					if match.SSL.Cert.Subject != nil {
						keep("ssl.cert.subject.CN", match.SSL.Cert.Subject.CN)
					}
					keep("ssl.cert.names", match.SSL.Cert.SubjectAltName...)
				}
				keep("hostnames", match.Hostnames...)
				if match.HTTP != nil {
					keep("http.host", match.HTTP.Host)
				}
			}
			if len(answer.Matches) == 0 || read >= total {
				break
			}
		}
		reading.add(read, total, pages)
	}

	domains := make([]string, 0, len(found))
	for domain := range found {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	log.Printf("[SHODAN-COMPANY] [INFO] Found %d unique domains for company: %s", len(domains), companyName)
	return domains, reading, firstErr
}

// shodanPageSize is how many results Shodan returns for each page. It cannot be changed.
const shodanPageSize = 100

// add counts one search. An empty answer is one page as well.
func (r *keyedReading) add(read, total, pages int) {
	r.Read += read
	r.Total += total
	r.Pages += pages
	r.TotalPages += max(pages, pagesFor(total, shodanPageSize))
}

func extractRootDomain(hostname string) string {
	if hostname == "" || !strings.Contains(hostname, ".") {
		return ""
	}

	hostname = strings.ToLower(hostname)

	if strings.HasPrefix(hostname, "*.") {
		hostname = hostname[2:]
	}

	if isIPAddress(hostname) {
		return ""
	}

	if !isValidDomain(hostname) {
		return ""
	}

	parts := strings.Split(hostname, ".")
	if len(parts) < 2 {
		return ""
	}

	return strings.Join(parts[len(parts)-2:], ".")
}

func isIPAddress(str string) bool {
	if net.ParseIP(str) != nil {
		return true
	}

	parts := strings.Split(str, ".")
	if len(parts) != 4 {
		return false
	}

	for _, part := range parts {
		if num, err := strconv.Atoi(part); err != nil || num < 0 || num > 255 {
			return false
		}
	}
	return true
}

func isValidDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}

	if domain[len(domain)-1] == '.' {
		domain = domain[:len(domain)-1]
	}

	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return false
	}

	for _, part := range parts {
		if len(part) == 0 || len(part) > 63 {
			return false
		}

		if part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}

		for _, char := range part {
			if !((char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-') {
				return false
			}
		}
	}

	lastPart := parts[len(parts)-1]
	hasLetter := false
	for _, char := range lastPart {
		if char >= 'a' && char <= 'z' {
			hasLetter = true
			break
		}
	}

	return hasLetter
}

func UpdateShodanCompanyScanStatus(scanID, status, result, errText, command, execTime string) {
	log.Printf("[SHODAN-COMPANY] [INFO] Updating scan status for scan ID %s to: %s", scanID, status)

	query := `UPDATE shodan_company_scans SET status = $1, result = $2, error = $3, stderr = $4, command = $5, execution_time = $6 WHERE scan_id = $7` + scanStatusGuardParam
	_, err := dbPool.Exec(context.Background(), query, status, result, errText, errText, command, execTime, scanID)
	if err != nil {
		log.Printf("[SHODAN-COMPANY] [ERROR] Failed to update scan status for scan ID %s: %v", scanID, err)
	} else {
		log.Printf("[SHODAN-COMPANY] [INFO] Successfully updated scan status for scan ID %s", scanID)
	}
}

func GetShodanCompanyScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]
	log.Printf("[SHODAN-COMPANY] [INFO] Retrieving Shodan Company scan status for scan ID: %s", scanID)

	var scan ShodanCompanyScanStatus
	query := `SELECT id, scan_id, company_name, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM shodan_company_scans WHERE scan_id = $1`
	err := dbPool.QueryRow(context.Background(), query, scanID).Scan(
		&scan.ID,
		&scan.ScanID,
		&scan.CompanyName,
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
			log.Printf("[SHODAN-COMPANY] [ERROR] Shodan Company scan not found for scan ID: %s", scanID)
			http.Error(w, "Scan not found", http.StatusNotFound)
		} else {
			log.Printf("[SHODAN-COMPANY] [ERROR] Failed to get Shodan Company scan status for scan ID %s: %v", scanID, err)
			http.Error(w, "Failed to get scan status", http.StatusInternalServerError)
		}
		return
	}

	log.Printf("[SHODAN-COMPANY] [INFO] Successfully retrieved Shodan Company scan status for scan ID %s: %s", scanID, scan.Status)
	if scan.Result.Valid {
		log.Printf("[SHODAN-COMPANY] [DEBUG] Scan has valid results of length: %d bytes", len(scan.Result.String))
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scan)
}

func GetShodanCompanyScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	log.Printf("[SHODAN-COMPANY] [INFO] Fetching Shodan Company scans for scope target ID: %s", scopeTargetID)

	if scopeTargetID == "" {
		log.Printf("[SHODAN-COMPANY] [ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, company_name, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM shodan_company_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[SHODAN-COMPANY] [ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan ShodanCompanyScanStatus
		err := rows.Scan(
			&scan.ID,
			&scan.ScanID,
			&scan.CompanyName,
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
			log.Printf("[SHODAN-COMPANY] [ERROR] Failed to scan row: %v", err)
			continue
		}

		scanMap := map[string]interface{}{
			"id":                   scan.ID,
			"scan_id":              scan.ScanID,
			"company_name":         scan.CompanyName,
			"status":               scan.Status,
			"created_at":           scan.CreatedAt,
			"scope_target_id":      scan.ScopeTargetID,
			"auto_scan_session_id": scan.AutoScanSessionID,
		}

		if scan.Result.Valid {
			scanMap["result"] = scan.Result.String
		}
		if scan.Error.Valid {
			scanMap["error"] = scan.Error.String
		}
		if scan.StdOut.Valid {
			scanMap["stdout"] = scan.StdOut.String
		}
		if scan.StdErr.Valid {
			scanMap["stderr"] = scan.StdErr.String
		}
		if scan.Command.Valid {
			scanMap["command"] = scan.Command.String
		}
		if scan.ExecTime.Valid {
			scanMap["execution_time"] = scan.ExecTime.String
		}

		scans = append(scans, scanMap)
	}

	log.Printf("[SHODAN-COMPANY] [INFO] Successfully retrieved %d Shodan Company scans for scope target ID: %s", len(scans), scopeTargetID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}
