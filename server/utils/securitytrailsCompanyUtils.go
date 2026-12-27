package utils

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type FlexibleString struct {
	Value string
}

func (fs *FlexibleString) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		fs.Value = s
		return nil
	}

	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		if len(arr) > 0 {
			fs.Value = arr[0]
		} else {
			fs.Value = ""
		}
		return nil
	}

	fs.Value = ""
	return nil
}

type SecurityTrailsCompanyScanStatus struct {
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

func RunSecurityTrailsCompanyScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Starting SecurityTrails Company scan request handling")
	var payload struct {
		CompanyName       string  `json:"company_name" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.CompanyName == "" {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Invalid request body: %v", err)
		http.Error(w, "Invalid request body. `company_name` is required.", http.StatusBadRequest)
		return
	}

	companyName := payload.CompanyName
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Processing SecurityTrails Company scan for company: %s", companyName)

	query := `SELECT id FROM scope_targets WHERE type = 'Company' AND scope_target = $1`
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(), query, companyName).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] No matching company scope target found for company %s: %v", companyName, err)
		http.Error(w, "No matching company scope target found.", http.StatusBadRequest)
		return
	}
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Found scope target ID: %s for company: %s", scopeTargetID, companyName)

	scanID := uuid.New().String()
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Generated new scan ID: %s", scanID)

	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO securitytrails_company_scans (scan_id, company_name, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, companyName, "pending", scopeTargetID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO securitytrails_company_scans (scan_id, company_name, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, companyName, "pending", scopeTargetID}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Successfully created SecurityTrails Company scan record in database")

	go ExecuteSecurityTrailsCompanyScan(scanID, companyName)

	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] SecurityTrails Company scan initiated successfully, returning scan ID: %s", scanID)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteSecurityTrailsCompanyScan(scanID, companyName string) {
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Starting SecurityTrails Company scan execution for company %s (scan ID: %s)", companyName, scanID)
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("securitytrails_company", scanID)
	defer finishRun()
	if ScanStopped(ctx, "securitytrails_company", scanID) {
		return
	}

	key, err := loadToolAPIKey(ctx, "SecurityTrails")
	if err != nil {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] %v", err)
		UpdateSecurityTrailsCompanyScanStatus(scanID, "error", "", err.Error(), "", time.Since(startTime).String())
		return
	}
	apiKey := key.APIKey

	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Successfully retrieved SecurityTrails API key")

	// The per-target Company settings, from the ONE store the Settings screen and the MCP company tool
	// both write. Absent is the normal case.
	scopeTargetID := companyScopeTargetForScan(
		context.Background(), "securitytrails_company_scans", scanID, "securitytrails_company")
	tool, settings, notes := companyRunnerSettings(scopeTargetID, "securitytrails_company")
	notes = append(notes, companyUnwireableNotes(securityTrailsUnwireable, settings)...)
	plan := securityTrailsCompanyPlanFor(companyName, settings)
	if plan.Configured {
		log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Running with stored Company settings for scope target %s: %s",
			scopeTargetID, companySettingsSummary(settings))
	}

	records, reading, err := searchSecurityTrailsForCompany(ctx, apiKey, plan)
	if ScanStopped(ctx, "securitytrails_company", scanID) {
		return
	}
	if err != nil {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] The search ended early: %v", err)
	}

	if plan.RequireWhoisMatch {
		var whoisNotes []string
		records, whoisNotes = securityTrailsWhoisFilter(companyName, records)
		notes = append(notes, whoisNotes...)
	}
	if plan.MinResultsWarn > 0 && len(records) < plan.MinResultsWarn {
		notes = append(notes, fmt.Sprintf(
			"Only %d domains were found, fewer than the %d you asked to be warned about.", len(records), plan.MinResultsWarn))
	}
	if plan.StoreDomainsAsStrings {
		notes = append(notes, "Only the domain names were stored, without provider and WHOIS details.")
	}
	companyLogNotes("SECURITYTRAILS-COMPANY", notes)

	status, result, message := keyedScanOutcome(securityTrailsService, companyName, securityTrailsStored(plan, records), len(records), reading, err, plan.FailOnZeroRecords)
	UpdateSecurityTrailsCompanyScanStatus(scanID, status, result, message, securityTrailsCommand(tool, plan, scopeTargetID, settings, notes), time.Since(startTime).String())
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] SecurityTrails Company scan for company %s ended as %s (scan ID: %s)", companyName, status, scanID)
}

// searchSecurityTrailsForCompany reads the domains of a company page by page. What was read before an
// error is returned with the error.
func searchSecurityTrailsForCompany(ctx context.Context, apiKey string, plan securityTrailsCompanyPlan) ([]securityTrailsRecord, keyedReading, error) {
	client := &http.Client{Timeout: plan.Timeout}
	var records []securityTrailsRecord
	var reading keyedReading
	pageSize := 0
	for page := 1; page <= plan.MaxPages; page++ {
		var answer securityTrailsResponse
		log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Reading page %d of the domains for %s", page, plan.CompanyName)
		err := securityTrailsService.ask(ctx, client, apiKey, plan.Retries, plan.RetryBackoff, func() (*http.Request, error) {
			return securityTrailsRequest(apiKey, plan, page)
		}, &answer)
		if err != nil {
			return records, reading, err
		}

		pageSize = max(pageSize, len(answer.Records))
		reading.Pages = page
		reading.Read += len(answer.Records)
		reading.Total = max(answer.RecordCount, reading.Read)
		// Not every documented answer has the number of pages.
		reading.TotalPages = max(answer.Meta.TotalPages, pagesFor(reading.Total, pageSize))
		records = append(records, answer.records()...)

		if len(answer.Records) == 0 || page >= reading.TotalPages {
			break
		}
		if answer.Meta.MaxPage > 0 && page >= answer.Meta.MaxPage {
			return records, reading, fmt.Errorf("SecurityTrails returns no more than %d pages for one search.", answer.Meta.MaxPage)
		}
	}
	return records, reading, nil
}

// securityTrailsStored is the list of domains as the scan stores it. Consolidation reads both forms, and
// the results window needs the objects for its provider and WHOIS columns.
func securityTrailsStored(plan securityTrailsCompanyPlan, records []securityTrailsRecord) []any {
	date := func(milliseconds int64) any {
		if milliseconds == 0 {
			return nil
		}
		return time.UnixMilli(milliseconds).Format(time.RFC3339)
	}
	domains := make([]any, 0, len(records))
	for _, record := range records {
		if plan.StoreDomainsAsStrings {
			domains = append(domains, record.Hostname)
			continue
		}
		domains = append(domains, map[string]any{
			"hostname":      record.Hostname,
			"host_provider": record.HostProvider,
			"mail_provider": record.MailProvider,
			"alexa_rank":    record.AlexaRank,
			"whois": map[string]any{
				"created_date": date(record.CreatedDate),
				"expires_date": date(record.ExpiresDate),
				"registrar":    record.Registrar,
			},
		})
	}
	return domains
}

// securityTrailsResponse reads both answers that SecurityTrails documents for this search. One names a
// domain "domain" and its providers "host_providers" and "mail_providers", the other "hostname",
// "host_provider" and "mail_provider". Only the second has meta and whois.
type securityTrailsResponse struct {
	Records []struct {
		Domain        string          `json:"domain"`
		Hostname      string          `json:"hostname"`
		HostProviders flexibleStrings `json:"host_providers"`
		HostProvider  flexibleStrings `json:"host_provider"`
		MailProviders FlexibleString  `json:"mail_providers"`
		MailProvider  FlexibleString  `json:"mail_provider"`
		AlexaRank     int             `json:"alexa_rank"`
		Whois         struct {
			CreatedDate int64  `json:"createdDate"`
			ExpiresDate int64  `json:"expiresDate"`
			Registrar   string `json:"registrar"`

			// Not documented for this answer. Only requireWhoisMatch reads them, so an unexpected form
			// of one must not lose the whole answer.
			Organization FlexibleString `json:"organization"`
			Name         FlexibleString `json:"name"`
			Email        FlexibleString `json:"email"`
		} `json:"whois"`
	} `json:"records"`
	Meta struct {
		TotalPages int `json:"total_pages"`
		MaxPage    int `json:"max_page"`
	} `json:"meta"`
	RecordCount int `json:"record_count"`
}

func (r securityTrailsResponse) records() []securityTrailsRecord {
	out := make([]securityTrailsRecord, 0, len(r.Records))
	for _, record := range r.Records {
		name := cmp.Or(strings.TrimSpace(record.Hostname), strings.TrimSpace(record.Domain))
		if name == "" {
			continue
		}
		out = append(out, securityTrailsRecord{
			Hostname:     name,
			HostProvider: append(record.HostProvider, record.HostProviders...),
			MailProvider: cmp.Or(record.MailProvider.Value, record.MailProviders.Value),
			AlexaRank:    record.AlexaRank,
			CreatedDate:  record.Whois.CreatedDate,
			ExpiresDate:  record.Whois.ExpiresDate,
			Registrar:    record.Whois.Registrar,
			// The registrant fields, when the API returns them at all. Registrar is deliberately NOT in
			// this list: it names GoDaddy or MarkMonitor, not the company, and corroborating against it
			// would delete every real finding.
			WhoisCorroboration: []string{
				record.Whois.Organization.Value, record.Whois.Name.Value, record.Whois.Email.Value,
			},
		})
	}
	return out
}

// securityTrailsCommand is what the scan row records as "what did this actually run". It stays empty for
// a target without settings.
func securityTrailsCommand(tool CompanyTool, plan securityTrailsCompanyPlan, scopeTargetID string,
	settings map[string]any, notes []string) string {
	if len(settings) == 0 && len(notes) == 0 {
		return ""
	}
	return "POST " + securityTrailsRequestURL(plan, 1) + " body=" + securityTrailsRequestBody(plan) + "\n" +
		companySettingsPreamble(tool, scopeTargetID, settings, notes)
}

func UpdateSecurityTrailsCompanyScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Updating SecurityTrails Company scan status for scan ID %s to %s", scanID, status)
	query := `UPDATE securitytrails_company_scans SET status = $1, result = $2, error = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam

	_, err := dbPool.Exec(context.Background(), query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Failed to update SecurityTrails Company scan status for scan ID %s: %v", scanID, err)
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Update attempted with: status=%s, result_length=%d, error_length=%d, command_length=%d, execTime=%s",
			status, len(result), len(stderr), len(command), execTime)
	} else {
		log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Successfully updated SecurityTrails Company scan status to %s for scan ID %s", status, scanID)
	}
}

func GetSecurityTrailsCompanyScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Retrieving SecurityTrails Company scan status for scan ID: %s", scanID)

	var scan SecurityTrailsCompanyScanStatus
	query := `SELECT id, scan_id, company_name, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM securitytrails_company_scans WHERE scan_id = $1`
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
			log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] SecurityTrails Company scan not found for scan ID: %s", scanID)
			http.Error(w, "Scan not found", http.StatusNotFound)
		} else {
			log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Failed to get SecurityTrails Company scan status for scan ID %s: %v", scanID, err)
			http.Error(w, "Failed to get scan status", http.StatusInternalServerError)
		}
		return
	}

	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Successfully retrieved SecurityTrails Company scan status for scan ID %s: %s", scanID, scan.Status)
	if scan.Result.Valid {
		log.Printf("[SECURITYTRAILS-COMPANY] [DEBUG] Scan has valid results of length: %d bytes", len(scan.Result.String))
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
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Failed to encode SecurityTrails Company scan response: %v", err)
	} else {
		log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Successfully sent SecurityTrails Company scan status response")
	}
}

func GetSecurityTrailsCompanyScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Fetching SecurityTrails Company scans for scope target ID: %s", scopeTargetID)

	if scopeTargetID == "" {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] No scope target ID provided")
		http.Error(w, "No scope target ID provided", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, company_name, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id FROM securitytrails_company_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Failed to get scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan SecurityTrailsCompanyScanStatus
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
			log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Error scanning SecurityTrails Company scan row: %v", err)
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

	log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Successfully retrieved %d SecurityTrails Company scans for scope target %s", len(scans), scopeTargetID)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(scans); err != nil {
		log.Printf("[SECURITYTRAILS-COMPANY] [ERROR] Failed to encode scans response: %v", err)
	} else {
		log.Printf("[SECURITYTRAILS-COMPANY] [INFO] Successfully sent SecurityTrails Company scans response")
	}
}
