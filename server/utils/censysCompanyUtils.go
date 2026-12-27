package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type CensysCompanyScanStatus struct {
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

func RunCensysCompanyScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[CENSYS-COMPANY] [INFO] Starting Censys Company scan request handling")
	var payload struct {
		CompanyName       string  `json:"company_name" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.CompanyName == "" {
		log.Printf("[CENSYS-COMPANY] [ERROR] Invalid request body: %v", err)
		http.Error(w, "Invalid request body. `company_name` is required.", http.StatusBadRequest)
		return
	}

	companyName := payload.CompanyName
	log.Printf("[CENSYS-COMPANY] [INFO] Processing Censys Company scan for company: %s", companyName)

	query := `SELECT id FROM scope_targets WHERE type = 'Company' AND scope_target = $1`
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), query, companyName).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[CENSYS-COMPANY] [ERROR] No matching company scope target found for company %s: %v", companyName, err)
		http.Error(w, "No matching company scope target found.", http.StatusBadRequest)
		return
	}
	log.Printf("[CENSYS-COMPANY] [INFO] Found scope target ID: %s for company: %s", scopeTargetID, companyName)

	scanID := uuid.New().String()
	log.Printf("[CENSYS-COMPANY] [INFO] Generated new scan ID: %s", scanID)

	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO censys_company_scans (scan_id, company_name, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, companyName, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO censys_company_scans (scan_id, company_name, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, companyName, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[CENSYS-COMPANY] [ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}
	log.Printf("[CENSYS-COMPANY] [INFO] Successfully created Censys Company scan record in database")

	go ExecuteCensysCompanyScan(scanID, companyName)

	log.Printf("[CENSYS-COMPANY] [INFO] Censys Company scan initiated successfully, returning scan ID: %s", scanID)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteCensysCompanyScan(scanID, companyName string) {
	log.Printf("[CENSYS-COMPANY] [INFO] Starting Censys Company scan execution for company %s (scan ID: %s)", companyName, scanID)
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("censys_company", scanID)
	defer finishRun()
	if ScanStopped(ctx, "censys_company", scanID) {
		return
	}

	key, err := loadToolAPIKey(ctx, "Censys")
	if err != nil {
		log.Printf("[CENSYS-COMPANY] [ERROR] %v", err)
		UpdateCensysCompanyScanStatus(scanID, "error", "", err.Error(), "", time.Since(startTime).String())
		return
	}

	log.Printf("[CENSYS-COMPANY] [INFO] Successfully retrieved Censys API credentials")

	// The per-target Company settings, from the ONE store the Settings screen and the MCP company tool
	// both write. Absent is the normal case.
	scopeTargetID := companyScopeTargetForScan(
		context.Background(), "censys_company_scans", scanID, "censys_company")
	tool, settings, notes := companyRunnerSettings(scopeTargetID, "censys_company")
	notes = append(notes, companyUnwireableNotes(censysCompanyUnwireable, settings)...)
	plan := censysCompanyPlanFor(companyName, settings)
	if plan.Configured {
		log.Printf("[CENSYS-COMPANY] [INFO] Running with stored Company settings for scope target %s: %s",
			scopeTargetID, companySettingsSummary(settings))
	}
	companyLogNotes("CENSYS-COMPANY", notes)
	command := ""
	if len(settings) > 0 || len(notes) > 0 {
		command = "POST " + censysAPIBase + "/v3/global/search/query query=" + censysCompanyQuery(plan) + "\n" +
			companySettingsPreamble(tool, scopeTargetID, settings, notes)
	}

	domains, reading, err := searchCensysForCompany(ctx, key, plan)
	if ScanStopped(ctx, "censys_company", scanID) {
		return
	}
	if err != nil {
		log.Printf("[CENSYS-COMPANY] [ERROR] The search ended early: %v", err)
	}
	status, result, message := keyedScanOutcome(censysService, companyName, domains, len(domains), reading, err, plan.FailOnZeroDomains)
	UpdateCensysCompanyScanStatus(scanID, status, result, message, command, time.Since(startTime).String())
	log.Printf("[CENSYS-COMPANY] [INFO] Censys Company scan for company %s ended as %s (scan ID: %s)", companyName, status, scanID)
}

// searchCensysForCompany reads the certificates of a company page by page and returns the names in them.
// What was read before an error is returned with the error.
func searchCensysForCompany(ctx context.Context, key toolAPIKey, plan censysCompanyPlan) ([]string, keyedReading, error) {
	client := &http.Client{Timeout: plan.Timeout}
	found := map[string]bool{}
	var reading keyedReading
	var err error
	pageToken := ""
	for page := 1; page <= plan.MaxPages; page++ {
		var answer censysSearchAnswer
		log.Printf("[CENSYS-COMPANY] [INFO] Reading page %d of the certificates for %s", page, plan.CompanyName)
		err = censysService.ask(ctx, client, key.APIKey, plan.Retries, plan.RetryBackoff, func() (*http.Request, error) {
			return censysCompanyRequest(key, plan, pageToken)
		}, &answer)
		if err != nil {
			break
		}

		reading.Pages = page
		reading.Read += len(answer.Result.Hits)
		reading.Total = max(int(answer.Result.TotalHits), reading.Read)
		reading.TotalPages = pagesFor(reading.Total, plan.PerPage)
		for _, hit := range answer.Result.Hits {
			certificate := hit.Certificate.Resource
			names := certificate.Names
			if plan.IncludeSubjectCommonName {
				names = append(names, certificate.Parsed.Subject.CommonName...)
			}
			for _, raw := range names {
				if name := censysCompanyKeep(plan, raw); name != "" {
					found[name] = true
				}
			}
		}

		pageToken = answer.Result.NextPageToken
		if pageToken == "" || len(answer.Result.Hits) == 0 {
			break
		}
		if plan.RateLimit > 0 && page < plan.MaxPages {
			if err = sleepCtx(ctx, time.Duration(float64(time.Second)/plan.RateLimit)); err != nil {
				break
			}
		}
	}

	domains := make([]string, 0, len(found))
	for domain := range found {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains, reading, err
}

func UpdateCensysCompanyScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[CENSYS-COMPANY] [INFO] Updating Censys Company scan status for scan ID %s to %s", scanID, status)
	query := `UPDATE censys_company_scans SET status = $1, result = $2, error = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam

	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[CENSYS-COMPANY] [ERROR] Failed to update Censys Company scan status for scan ID %s: %v", scanID, err)
		log.Printf("[CENSYS-COMPANY] [ERROR] Update attempted with: status=%s, result_length=%d, error_length=%d, command_length=%d, execTime=%s",
			status, len(result), len(stderr), len(command), execTime)
	} else {
		log.Printf("[CENSYS-COMPANY] [INFO] Successfully updated Censys Company scan status to %s for scan ID %s", status, scanID)
	}
}

func GetCensysCompanyScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]
	log.Printf("[CENSYS-COMPANY] [INFO] Retrieving Censys Company scan status for scan ID: %s", scanID)

	var scan CensysCompanyScanStatus
	query := `SELECT id, scan_id, company_name, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM censys_company_scans WHERE scan_id = $1`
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
			log.Printf("[CENSYS-COMPANY] [ERROR] Censys Company scan not found for scan ID: %s", scanID)
			http.Error(w, "Scan not found", http.StatusNotFound)
		} else {
			log.Printf("[CENSYS-COMPANY] [ERROR] Failed to get Censys Company scan status for scan ID %s: %v", scanID, err)
			http.Error(w, "Failed to get scan status", http.StatusInternalServerError)
		}
		return
	}

	log.Printf("[CENSYS-COMPANY] [INFO] Successfully retrieved Censys Company scan status for scan ID %s: %s", scanID, scan.Status)
	if scan.Result.Valid {
		log.Printf("[CENSYS-COMPANY] [DEBUG] Scan has valid results of length: %d bytes", len(scan.Result.String))
	}

	response := map[string]interface{}{
		"id":                   scan.ID,
		"scan_id":              scan.ScanID,
		"company_name":         scan.CompanyName,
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
		log.Printf("[CENSYS-COMPANY] [ERROR] Failed to encode Censys Company scan response: %v", err)
	} else {
		log.Printf("[CENSYS-COMPANY] [INFO] Successfully sent Censys Company scan status response")
	}
}

func GetCensysCompanyScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	log.Printf("[CENSYS-COMPANY] [INFO] Fetching Censys Company scans for scope target ID: %s", scopeTargetID)

	if scopeTargetID == "" {
		log.Printf("[CENSYS-COMPANY] [ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, company_name, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM censys_company_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[CENSYS-COMPANY] [ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan CensysCompanyScanStatus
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
			log.Printf("[CENSYS-COMPANY] [ERROR] Error scanning Censys Company scan row: %v", err)
			continue
		}

		scanMap := map[string]interface{}{
			"id":                   scan.ID,
			"scan_id":              scan.ScanID,
			"company_name":         scan.CompanyName,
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
		scans = append(scans, scanMap)
	}

	log.Printf("[CENSYS-COMPANY] [INFO] Successfully retrieved %d Censys Company scans for scope target %s", len(scans), scopeTargetID)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(scans); err != nil {
		log.Printf("[CENSYS-COMPANY] [ERROR] Failed to encode scans response: %v", err)
	} else {
		log.Printf("[CENSYS-COMPANY] [INFO] Successfully sent Censys Company scans response")
	}
}
