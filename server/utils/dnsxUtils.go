package utils

import (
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

type DNSxScanStatus struct {
	ID            string    `json:"id"`
	ScanID        string    `json:"scan_id"`
	Domains       []string  `json:"domains"`
	Status        string    `json:"status"`
	Result        *string   `json:"result,omitempty"`
	Error         *string   `json:"error,omitempty"`
	StdOut        *string   `json:"stdout,omitempty"`
	StdErr        *string   `json:"stderr,omitempty"`
	Command       *string   `json:"command,omitempty"`
	ExecTime      *string   `json:"execution_time,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ScopeTargetID string    `json:"scope_target_id"`
}

type DNSxDNSRecord struct {
	ID        string    `json:"id"`
	ScanID    string    `json:"scan_id"`
	Domain    string    `json:"domain"`
	Record    string    `json:"record"`
	Type      string    `json:"type"`
	CreatedAt time.Time `json:"created_at"`
}

type DNSxRawResult struct {
	ID        string    `json:"id"`
	ScanID    string    `json:"scan_id"`
	Domain    string    `json:"domain"`
	RawOutput string    `json:"raw_output"`
	CreatedAt time.Time `json:"created_at"`
}

func RunDNSxCompanyScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		Domains []string `json:"domains" binding:"required"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload.Domains) == 0 {
		http.Error(w, "Invalid request body. `domains` array is required.", http.StatusBadRequest)
		return
	}

	scopeTargetID := mux.Vars(r)["scope_target_id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	var scopeTarget string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target FROM scope_targets WHERE id = $1 AND type = 'Company'`,
		scopeTargetID).Scan(&scopeTarget)
	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] No matching company scope target found for ID %s", scopeTargetID)
		http.Error(w, "No matching company scope target found.", http.StatusBadRequest)
		return
	}

	scanID := uuid.New().String()
	domainsJSON, _ := json.Marshal(payload.Domains)

	insertQuery := `INSERT INTO dnsx_company_scans (scan_id, domains, status, scope_target_id) VALUES ($1, $2, $3, $4)`
	_, err = dbPool.Exec(context.Background(), insertQuery, scanID, string(domainsJSON), "pending", scopeTargetID)
	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteDNSxCompanyScan(scanID, payload.Domains, scopeTargetID)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteDNSxCompanyScan(scanID string, domains []string, scopeTargetID string) {
	log.Printf("[DNSX-COMPANY] [INFO] Starting DNSx Company scan (scan ID: %s) for %d domains", scanID, len(domains))
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("dnsx_company", scanID)
	defer finishRun()
	if ScanStopped(ctx, "dnsx_company", scanID) {
		return
	}

	UpdateDNSxCompanyScanStatus(scanID, "running", "", "", "", "")

	var allDNSRecords []DNSxDNSRecord
	var commandsExecuted []string

	// The per-target Company settings, from the ONE store the Settings screen and the MCP company tool
	// both write. Absent is the normal case and produces the exact command this runner has always
	// built. Loaded ONCE, outside the per-domain loop, so every domain in a scan is configured
	// identically - and note the loop itself is the reason -rl and -t are framework-owned: one hostname
	// per docker exec means a rate limiter and a worker pool have nothing to act on.
	tool, settings, notes := companyRunnerSettings(scopeTargetID, "dnsx_company")
	if len(settings) > 0 {
		log.Printf("[DNSX-COMPANY] [INFO] Running with stored Company settings for scope target %s: %s",
			scopeTargetID, companySettingsSummary(settings))
	}
	settingsRecorded := false
	var failures []companyDomainFailure

	for i, domain := range domains {
		if ScanStopped(ctx, "dnsx_company", scanID) {
			break
		}
		ReportScanProgress(ctx, "dnsx_company", scanID, i, len(domains), "Domain", domain)
		log.Printf("[DNSX-COMPANY] [INFO] Processing domain %d/%d: %s", i+1, len(domains), domain)

		argv, configNotes := dnsxCompanyCommandArgs(tool, settings)
		if !settingsRecorded {
			notes = append(notes, configNotes...)
			companyLogNotes("DNSX-COMPANY", notes)
			settingsRecorded = true
		}
		log.Printf("[DNSX-COMPANY] [INFO] Executing command: %s with domain: %s", strings.Join(argv, " "), domain)
		run := runCompanyDomainTool(ctx, scanID, 15*time.Minute, argv, domain+"\n")
		commandsExecuted = append(commandsExecuted, run.Command)
		if ScanStopped(ctx, "dnsx_company", scanID) {
			break
		}
		output, partial, ok := companyDomainOutput(run)
		if !ok {
			log.Printf("[DNSX-COMPANY] [ERROR] DNSx scan failed for domain %s: %v", domain, run.Err)
			log.Printf("[DNSX-COMPANY] [ERROR] stderr output: %s", run.Stderr)
			failures = append(failures, companyDomainFailure{Domain: domain, Reason: companyDomainFailureReason(run)})
			continue
		}

		result := companyDomainText(output)
		log.Printf("[DNSX-COMPANY] [INFO] DNSx scan ended for domain %s (stopped at the time limit: %v)", domain, partial)
		log.Printf("[DNSX-COMPANY] [DEBUG] Raw output length: %d bytes", len(result))

		dnsRecords := ParseDNSxResultsDomainCentric(domain, result)
		if partial && len(dnsRecords) == 0 {
			failures = append(failures, companyDomainFailure{Domain: domain, Reason: companyDomainFailureReason(run)})
			continue
		}
		if reason, ok := storeCompanyDomain("DNSX-COMPANY", domain, func(tx pgx.Tx) error {
			return storeDNSxDomain(tx, scopeTargetID, domain, scanID, result, dnsRecords, partial)
		}); !ok {
			failures = append(failures, companyDomainFailure{Domain: domain, Reason: reason})
			continue
		}
		if partial {
			failures = append(failures, companyDomainFailure{Domain: domain, Reason: companyDomainFailureReason(run), Partial: true})
		}
		allDNSRecords = append(allDNSRecords, dnsRecords...)
		ReportScanProgress(ctx, "dnsx_company", scanID, i+1, len(domains), "Domain", domain)
	}

	log.Printf("[DNSX-COMPANY] [INFO] Found %d DNS records", len(allDNSRecords))

	// Deduplicate DNS records before counting (for scan summary)
	uniqueDNSRecords := make(map[string]DNSxDNSRecord)
	for _, dnsRecord := range allDNSRecords {
		key := fmt.Sprintf("%s-%s", dnsRecord.Record, dnsRecord.Type)
		uniqueDNSRecords[key] = dnsRecord
	}

	// Convert back to slice for counting
	deduplicatedDNSRecords := make([]DNSxDNSRecord, 0, len(uniqueDNSRecords))
	for _, dnsRecord := range uniqueDNSRecords {
		deduplicatedDNSRecords = append(deduplicatedDNSRecords, dnsRecord)
	}

	log.Printf("[DNSX-COMPANY] [INFO] Deduplicated DNS records: %d unique records from %d total discoveries", len(deduplicatedDNSRecords), len(allDNSRecords))

	result := map[string]interface{}{
		"dns_records":     deduplicatedDNSRecords,
		"domains_scanned": companyDomainsStored(failures, len(domains)),
		"summary": map[string]int{
			"total_dns_records": len(deduplicatedDNSRecords),
			"a_records":         countRecordsByType(deduplicatedDNSRecords, "A"),
			"aaaa_records":      countRecordsByType(deduplicatedDNSRecords, "AAAA"),
			"cname_records":     countRecordsByType(deduplicatedDNSRecords, "CNAME"),
			"mx_records":        countRecordsByType(deduplicatedDNSRecords, "MX"),
			"ns_records":        countRecordsByType(deduplicatedDNSRecords, "NS"),
			"txt_records":       countRecordsByType(deduplicatedDNSRecords, "TXT"),
			"ptr_records":       countRecordsByType(deduplicatedDNSRecords, "PTR"),
			"srv_records":       countRecordsByType(deduplicatedDNSRecords, "SRV"),
		},
	}

	resultJSON, _ := json.Marshal(result)
	execTime := time.Since(startTime).String()
	commandsStr := strings.Join(commandsExecuted, "; ")

	finalStatus, errText := companyDomainOutcome("DNSx", failures, len(domains))
	if errText != "" {
		log.Printf("[DNSX-COMPANY] [WARN] %s", errText)
	}
	if preamble := companySettingsPreamble(tool, scopeTargetID, settings, notes); preamble != "" {
		commandsStr += "\n" + preamble
	}

	if ScanStopped(ctx, "dnsx_company", scanID) {
		finalStatus = "cancelled"
	}
	UpdateDNSxCompanyScanStatus(scanID, finalStatus, string(resultJSON), errText, commandsStr, execTime)

	log.Printf("[DNSX-COMPANY] [INFO] DNSx Company scan completed (scan ID: %s) in %s", scanID, execTime)
}

// dnsxRecordFields maps the JSON fields of a DNSx answer to the record types stored for them.
var dnsxRecordFields = []struct{ field, recordType string }{
	{"a", "A"}, {"aaaa", "AAAA"}, {"cname", "CNAME"}, {"mx", "MX"},
	{"ns", "NS"}, {"txt", "TXT"}, {"ptr", "PTR"}, {"srv", "SRV"},
}

// ParseDNSxResultsDomainCentric reads one domain's DNSx JSON output. It stores nothing.
func ParseDNSxResultsDomainCentric(domain, result string) []DNSxDNSRecord {
	log.Printf("[DNSX-COMPANY] [INFO] Starting to parse results for domain %s", domain)

	var dnsRecords = []DNSxDNSRecord{}

	for _, line := range strings.Split(strings.TrimSpace(result), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}

		var jsonResult map[string]interface{}
		if err := json.Unmarshal([]byte(line), &jsonResult); err != nil {
			log.Printf("[DNSX-COMPANY] [DEBUG] Failed to parse JSON line: %s, error: %v", line, err)
			continue
		}
		if _, ok := jsonResult["host"].(string); !ok {
			continue
		}
		for _, f := range dnsxRecordFields {
			records, _ := jsonResult[f.field].([]interface{})
			for _, record := range records {
				if recordStr, ok := record.(string); ok {
					dnsRecords = append(dnsRecords, DNSxDNSRecord{Record: companyDomainText(recordStr), Type: f.recordType})
				}
			}
		}
	}

	log.Printf("[DNSX-COMPANY] [INFO] Parsed %d DNS records for domain %s", len(dnsRecords), domain)
	return dnsRecords
}

func countRecordsByType(records []DNSxDNSRecord, recordType string) int {
	count := 0
	for _, record := range records {
		if record.Type == recordType {
			count++
		}
	}
	return count
}

// storeDNSxDomain replaces everything stored for one domain. The DNS records go with the domain
// result, which they reference. A partial run only adds to what is there.
func storeDNSxDomain(tx pgx.Tx, scopeTargetID, domain, scanID, rawOutput string, dnsRecords []DNSxDNSRecord, partial bool) error {
	ctx := context.Background()
	if !partial {
		if _, err := tx.Exec(ctx,
			`DELETE FROM dnsx_company_domain_results WHERE scope_target_id = $1 AND domain = $2`,
			scopeTargetID, domain); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO dnsx_company_domain_results AS stored (scope_target_id, domain, last_scanned_at, last_scan_id, raw_output, created_at, updated_at)
		 VALUES ($1, $2, NOW(), $3, $4, NOW(), NOW())
		 ON CONFLICT (scope_target_id, domain) DO UPDATE SET
			last_scan_id = EXCLUDED.last_scan_id,
			raw_output = COALESCE(stored.raw_output || E'\n', '') || EXCLUDED.raw_output,
			last_scanned_at = NOW(), updated_at = NOW()`,
		scopeTargetID, domain, scanID, rawOutput); err != nil {
		return err
	}
	// The two scan_id tables keep the per-scan history.
	if _, err := tx.Exec(ctx,
		`INSERT INTO dnsx_raw_results (scan_id, domain, raw_output, created_at) VALUES ($1, $2, $3, NOW())`,
		scanID, domain, rawOutput); err != nil {
		return err
	}
	for _, record := range dnsRecords {
		if _, err := tx.Exec(ctx,
			`INSERT INTO dnsx_dns_records (scan_id, domain, record, record_type, created_at) VALUES ($1, $2, $3, $4, NOW())`,
			scanID, domain, record.Record, record.Type); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO dnsx_company_dns_records (scope_target_id, root_domain, record, record_type, last_scanned_at, created_at)
			 VALUES ($1, $2, $3, $4, NOW(), NOW())
			 ON CONFLICT (scope_target_id, root_domain, record, record_type) DO NOTHING`,
			scopeTargetID, domain, record.Record, record.Type); err != nil {
			return err
		}
	}
	return nil
}

func UpdateDNSxCompanyScanStatus(scanID, status, result, errText, command, execTime string) {
	query := `UPDATE dnsx_company_scans SET status = $1, result = $2, error = NULLIF($3, ''), command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := dbPool.Exec(context.Background(), query, status, result, errText, command, execTime, scanID)
	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to update scan status: %v", err)
	}
}

func GetDNSxCompanyScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	query := `
		SELECT id, scan_id, domains, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id
		FROM dnsx_company_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`

	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to fetch scans: %v", err)
		http.Error(w, "Failed to fetch scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []DNSxScanStatus{}
	for rows.Next() {
		var scan DNSxScanStatus
		var domainsJSON string
		var result, error, stdout, stderr, command, execTime sql.NullString

		err := rows.Scan(
			&scan.ID, &scan.ScanID, &domainsJSON, &scan.Status, &result, &error,
			&stdout, &stderr, &command, &execTime, &scan.CreatedAt, &scan.ScopeTargetID,
		)
		if err != nil {
			log.Printf("[DNSX-COMPANY] [ERROR] Failed to scan row: %v", err)
			continue
		}

		// Convert sql.NullString to *string
		if result.Valid {
			scan.Result = &result.String
		}
		if error.Valid {
			scan.Error = &error.String
		}
		if stdout.Valid {
			scan.StdOut = &stdout.String
		}
		if stderr.Valid {
			scan.StdErr = &stderr.String
		}
		if command.Valid {
			scan.Command = &command.String
		}
		if execTime.Valid {
			scan.ExecTime = &execTime.String
		}

		// Parse the domains JSON
		if err := json.Unmarshal([]byte(domainsJSON), &scan.Domains); err != nil {
			log.Printf("[DNSX-COMPANY] [ERROR] Failed to parse domains JSON: %v", err)
			scan.Domains = []string{}
		}

		scans = append(scans, scan)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

func GetDNSxCompanyScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	query := `
		SELECT id, scan_id, domains, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id
		FROM dnsx_company_scans WHERE scan_id = $1`

	var scan DNSxScanStatus
	var domainsJSON string
	var result, error, stdout, stderr, command, execTime sql.NullString

	err := dbPool.QueryRow(context.Background(), query, scanID).Scan(
		&scan.ID, &scan.ScanID, &domainsJSON, &scan.Status, &result, &error,
		&stdout, &stderr, &command, &execTime, &scan.CreatedAt, &scan.ScopeTargetID,
	)

	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to fetch scan status: %v", err)
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	// Convert sql.NullString to *string
	if result.Valid {
		scan.Result = &result.String
	}
	if error.Valid {
		scan.Error = &error.String
	}
	if stdout.Valid {
		scan.StdOut = &stdout.String
	}
	if stderr.Valid {
		scan.StdErr = &stderr.String
	}
	if command.Valid {
		scan.Command = &command.String
	}
	if execTime.Valid {
		scan.ExecTime = &execTime.String
	}

	// Parse the domains JSON
	if err := json.Unmarshal([]byte(domainsJSON), &scan.Domains); err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to parse domains JSON: %v", err)
		scan.Domains = []string{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scan)
}

func GetDNSxDNSRecords(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	// First verify that the scan exists and get the scope target ID
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target_id FROM dnsx_company_scans WHERE scan_id = $1`,
		scanID).Scan(&scopeTargetID)

	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to find scan: %v", err)
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	query := `
		SELECT id, scan_id, domain, record, record_type, created_at
		FROM dnsx_dns_records 
		WHERE scan_id = $1 
		ORDER BY domain, record_type, record`

	rows, err := dbPool.Query(context.Background(), query, scanID)
	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to fetch DNS records: %v", err)
		http.Error(w, "Failed to fetch DNS records", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var dnsRecords = []DNSxDNSRecord{}
	for rows.Next() {
		var record DNSxDNSRecord
		err := rows.Scan(&record.ID, &record.ScanID, &record.Domain, &record.Record, &record.Type, &record.CreatedAt)
		if err != nil {
			log.Printf("[DNSX-COMPANY] [ERROR] Failed to scan DNS record row: %v", err)
			continue
		}
		dnsRecords = append(dnsRecords, record)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(dnsRecords)
}

func GetDNSxRawResults(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	// First verify that the scan exists and get the scope target ID
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target_id FROM dnsx_company_scans WHERE scan_id = $1`,
		scanID).Scan(&scopeTargetID)

	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to find scan: %v", err)
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	query := `
		SELECT id, scan_id, domain, raw_output, created_at
		FROM dnsx_raw_results 
		WHERE scan_id = $1 
		ORDER BY domain`

	rows, err := dbPool.Query(context.Background(), query, scanID)
	if err != nil {
		log.Printf("[DNSX-COMPANY] [ERROR] Failed to fetch raw results: %v", err)
		http.Error(w, "Failed to fetch raw results", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var rawResults = []DNSxRawResult{}
	for rows.Next() {
		var result DNSxRawResult
		err := rows.Scan(&result.ID, &result.ScanID, &result.Domain, &result.RawOutput, &result.CreatedAt)
		if err != nil {
			log.Printf("[DNSX-COMPANY] [ERROR] Failed to scan raw result row: %v", err)
			continue
		}
		rawResults = append(rawResults, result)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rawResults)
}
