package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type AmassEnumScanStatus struct {
	ID            string         `json:"id"`
	ScanID        string         `json:"scan_id"`
	Domains       []string       `json:"domains"`
	Status        string         `json:"status"`
	Result        sql.NullString `json:"result,omitempty"`
	Error         sql.NullString `json:"error,omitempty"`
	StdOut        sql.NullString `json:"stdout,omitempty"`
	StdErr        sql.NullString `json:"stderr,omitempty"`
	Command       sql.NullString `json:"command,omitempty"`
	ExecTime      sql.NullString `json:"execution_time,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	ScopeTargetID string         `json:"scope_target_id"`
}

type AmassEnumCloudDomain struct {
	ID        string    `json:"id"`
	ScanID    string    `json:"scan_id"`
	Domain    string    `json:"domain"`
	Type      string    `json:"type"`
	CreatedAt time.Time `json:"created_at"`
}

type AmassEnumDNSRecord struct {
	ID        string    `json:"id"`
	ScanID    string    `json:"scan_id"`
	Record    string    `json:"record"`
	Type      string    `json:"type"`
	CreatedAt time.Time `json:"created_at"`
}

type AmassEnumRawResult struct {
	ID        string    `json:"id"`
	ScanID    string    `json:"scan_id"`
	Domain    string    `json:"domain"`
	RawOutput string    `json:"raw_output"`
	CreatedAt time.Time `json:"created_at"`
}

func RunAmassEnumCompanyScan(w http.ResponseWriter, r *http.Request) {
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
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] No matching company scope target found for ID %s", scopeTargetID)
		http.Error(w, "No matching company scope target found.", http.StatusBadRequest)
		return
	}

	scanID := uuid.New().String()
	domainsJSON, _ := json.Marshal(payload.Domains)

	insertQuery := `INSERT INTO amass_enum_company_scans (scan_id, domains, status, scope_target_id) VALUES ($1, $2, $3, $4)`
	_, err = dbPool.Exec(context.Background(), insertQuery, scanID, string(domainsJSON), "pending", scopeTargetID)
	if err != nil {
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAmassEnumCompanyScan(scanID, payload.Domains, scopeTargetID)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAmassEnumCompanyScan(scanID string, domains []string, scopeTargetID string) {
	log.Printf("[AMASS-ENUM-COMPANY] [INFO] Starting Amass Enum Company scan (scan ID: %s) for %d domains", scanID, len(domains))
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("amass_enum_company", scanID)
	defer finishRun()
	if ScanStopped(ctx, "amass_enum_company", scanID) {
		return
	}

	scope := LoadScanScope(scopeTargetID)
	found := len(domains)
	domains = slices.DeleteFunc(slices.Clone(domains), scope.shutsOutDomain)
	if len(domains) == 0 && found > 0 {
		UpdateAmassEnumCompanyScanStatus(scanID, "error", "", scope.NothingInScope(), "", time.Since(startTime).String())
		return
	}
	defer NoteLeftOut("amass_enum_company", scanID, found-len(domains))

	UpdateAmassEnumCompanyScanStatus(scanID, "running", "", "", "", "")

	var allCloudDomains []AmassEnumCloudDomain
	var allDNSRecords []AmassEnumDNSRecord
	var commandsExecuted []string

	// The per-target Company settings, from the ONE store the Settings screen and the MCP company tool
	// both write. Absent is the normal case and produces the exact command this runner has always
	// built, eighteen resolvers included. Loaded ONCE, outside the
	// per-domain loop, so every domain in a scan is configured identically.
	tool, settings, notes := companyRunnerSettings(scopeTargetID, "amass_enum_company")
	if len(settings) > 0 {
		log.Printf("[AMASS-ENUM-COMPANY] [INFO] Running with stored Company settings for scope target %s: %s",
			scopeTargetID, companySettingsSummary(settings))
	}
	settingsRecorded := false
	var failures []companyDomainFailure

	for i, domain := range domains {
		if ScanStopped(ctx, "amass_enum_company", scanID) {
			break
		}
		ReportScanProgress(ctx, "amass_enum_company", scanID, i, len(domains), "Domain", domain)
		log.Printf("[AMASS-ENUM-COMPANY] [INFO] Processing domain %d/%d: %s", i+1, len(domains), domain)

		rateLimit := GetAmassRateLimit()
		log.Printf("[AMASS-ENUM-COMPANY] [INFO] Using rate limit of %d for Amass scan", rateLimit)

		argv, configNotes := amassEnumCompanyCommandArgs(domain, rateLimit, tool, settings)
		argv = append(argv, amassScopeArgs(scope)...)
		if !settingsRecorded {
			notes = append(notes, configNotes...)
			companyLogNotes("AMASS-ENUM-COMPANY", notes)
			settingsRecorded = true
		}
		log.Printf("[AMASS-ENUM-COMPANY] [INFO] Executing command: %s", strings.Join(argv, " "))
		run := runCompanyDomainTool(ctx, scanID, amassRunLimit(argv), argv, "")
		// Amass exits 0 at its own time limit and does not say so.
		ownLimit := time.Duration(companyIntSetting(settings, "timeoutMinutes", amassEnumCompanyMinutes)) * time.Minute
		if run.Err == nil && run.Elapsed >= ownLimit {
			run.Err = companyDomainLimitError{ownLimit}
		}
		commandsExecuted = append(commandsExecuted, run.Command)
		if ScanStopped(ctx, "amass_enum_company", scanID) {
			break
		}
		output, partial, ok := companyDomainOutput(run)
		if !ok {
			log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Amass scan failed for domain %s: %v", domain, run.Err)
			log.Printf("[AMASS-ENUM-COMPANY] [ERROR] stderr output: %s", run.Stderr)
			failures = append(failures, companyDomainFailure{Domain: domain, Reason: companyDomainFailureReason(run)})
			continue
		}

		result := companyDomainText(output)
		log.Printf("[AMASS-ENUM-COMPANY] [INFO] Amass scan ended for domain %s (stopped at the time limit: %v)", domain, partial)
		log.Printf("[AMASS-ENUM-COMPANY] [DEBUG] Raw output length: %d bytes", len(result))

		cloudDomains, dnsRecords := ParseAmassEnumResultsDomainCentric(domain, result)
		if partial && len(cloudDomains)+len(dnsRecords) == 0 {
			failures = append(failures, companyDomainFailure{Domain: domain, Reason: companyDomainFailureReason(run)})
			continue
		}
		if reason, ok := storeCompanyDomain("AMASS-ENUM-COMPANY", domain, func(tx pgx.Tx) error {
			return storeAmassEnumDomain(tx, scopeTargetID, domain, scanID, result, cloudDomains, dnsRecords, partial)
		}); !ok {
			failures = append(failures, companyDomainFailure{Domain: domain, Reason: reason})
			continue
		}
		if partial {
			failures = append(failures, companyDomainFailure{Domain: domain, Reason: companyDomainFailureReason(run), Partial: true})
		}
		allCloudDomains = append(allCloudDomains, cloudDomains...)
		allDNSRecords = append(allDNSRecords, dnsRecords...)
		ReportScanProgress(ctx, "amass_enum_company", scanID, i+1, len(domains), "Domain", domain)
	}

	log.Printf("[AMASS-ENUM-COMPANY] [INFO] Found %d cloud domains and %d DNS records", len(allCloudDomains), len(allDNSRecords))

	// Deduplicate cloud domains before counting (for scan summary)
	uniqueCloudDomains := make(map[string]AmassEnumCloudDomain)
	for _, cloudDomain := range allCloudDomains {
		uniqueCloudDomains[cloudDomain.Domain] = cloudDomain
	}

	// Convert back to slice for counting
	deduplicatedCloudDomains := make([]AmassEnumCloudDomain, 0, len(uniqueCloudDomains))
	for _, cloudDomain := range uniqueCloudDomains {
		deduplicatedCloudDomains = append(deduplicatedCloudDomains, cloudDomain)
	}

	log.Printf("[AMASS-ENUM-COMPANY] [INFO] Deduplicated cloud domains: %d unique domains from %d total discoveries", len(deduplicatedCloudDomains), len(allCloudDomains))

	result := map[string]interface{}{
		"cloud_domains":   deduplicatedCloudDomains,
		"dns_records":     allDNSRecords,
		"domains_scanned": companyDomainsStored(failures, len(domains)),
		"summary": map[string]int{
			"total_cloud_domains": len(deduplicatedCloudDomains),
			"aws_domains":         countDomainsByType(deduplicatedCloudDomains, "aws"),
			"gcp_domains":         countDomainsByType(deduplicatedCloudDomains, "gcp"),
			"azure_domains":       countDomainsByType(deduplicatedCloudDomains, "azure"),
			"other_domains":       countDomainsByType(deduplicatedCloudDomains, "unknown"),
		},
	}

	resultJSON, _ := json.Marshal(result)
	execTime := time.Since(startTime).String()
	commandsStr := strings.Join(commandsExecuted, "; ")

	finalStatus, errText := companyDomainOutcome("Amass Enum", failures, len(domains))
	if errText != "" {
		log.Printf("[AMASS-ENUM-COMPANY] [WARN] %s", errText)
	}
	// The command column already records every command that ran. The preamble is appended only when
	// settings were applied, so a target that configured nothing stores exactly what it stored before.
	if preamble := companySettingsPreamble(tool, scopeTargetID, settings, notes); preamble != "" {
		commandsStr += "\n" + preamble
	}

	if ScanStopped(ctx, "amass_enum_company", scanID) {
		finalStatus = "cancelled"
	}
	UpdateAmassEnumCompanyScanStatus(scanID, finalStatus, string(resultJSON), errText, commandsStr, execTime)

	log.Printf("[AMASS-ENUM-COMPANY] [INFO] Amass Enum Company scan completed (scan ID: %s) in %s", scanID, execTime)
}

var (
	amassHostname = regexp.MustCompile(`([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})`)
	// The whole relation is matched, because "a_record" is also part of "aaaa_record" and "soa_record".
	amassRecordRelation = regexp.MustCompile(`-->\s*([a-z]+)_record\s*-->`)
	amassRecordTypes    = map[string]string{
		"a": "A", "aaaa": "AAAA", "cname": "CNAME", "mx": "MX", "txt": "TXT", "ns": "NS",
		"srv": "SRV", "ptr": "PTR", "spf": "SPF", "soa": "SOA",
	}
)

// amassRecordType returns the DNS record type of one line of Amass output, or "" when the line is not
// a DNS record.
func amassRecordType(line string) string {
	m := amassRecordRelation.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	return amassRecordTypes[m[1]]
}

func getCloudDomainType(domain string) string {
	awsDomains := []string{"amazonaws.com", "awsdns", "cloudfront.net"}
	googleDomains := []string{"google.com", "gcloud.com", "appspot.com", "googleapis.com", "gcp.com", "withgoogle.com"}
	azureDomains := []string{"azure.com", "cloudapp.azure.com", "windows.net", "microsoft.com", "trafficmanager.net", "azureedge.net", "azure.net", "azurewebsites.net", "azure-api.net"}

	for _, awsDomain := range awsDomains {
		if strings.Contains(domain, awsDomain) {
			return "aws"
		}
	}

	for _, googleDomain := range googleDomains {
		if strings.Contains(domain, googleDomain) {
			return "gcp"
		}
	}

	for _, azureDomain := range azureDomains {
		if strings.Contains(domain, azureDomain) {
			return "azure"
		}
	}

	return "unknown"
}

func countDomainsByType(domains []AmassEnumCloudDomain, domainType string) int {
	count := 0
	for _, domain := range domains {
		if domain.Type == domainType {
			count++
		}
	}
	return count
}

// storeAmassEnumDomain replaces everything stored for one domain. The DNS records and cloud domains go
// with the domain result, which they reference. A partial run only adds to what is there.
func storeAmassEnumDomain(tx pgx.Tx, scopeTargetID, domain, scanID, rawOutput string, cloudDomains []AmassEnumCloudDomain, dnsRecords []AmassEnumDNSRecord, partial bool) error {
	ctx := context.Background()
	if !partial {
		if _, err := tx.Exec(ctx,
			`DELETE FROM amass_enum_company_domain_results WHERE scope_target_id = $1 AND domain = $2`,
			scopeTargetID, domain); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO amass_enum_company_domain_results AS stored (scope_target_id, domain, last_scan_id, raw_output, last_scanned_at, updated_at)
		 VALUES ($1, $2, $3, $4, NOW(), NOW())
		 ON CONFLICT (scope_target_id, domain) DO UPDATE SET
			last_scan_id = EXCLUDED.last_scan_id,
			raw_output = COALESCE(stored.raw_output || E'\n', '') || EXCLUDED.raw_output,
			last_scanned_at = NOW(), updated_at = NOW()`,
		scopeTargetID, domain, scanID, rawOutput); err != nil {
		return err
	}
	for _, record := range dnsRecords {
		if _, err := tx.Exec(ctx,
			`INSERT INTO amass_enum_company_dns_records (scope_target_id, root_domain, record, record_type, last_scanned_at)
			 VALUES ($1, $2, $3, $4, NOW())
			 ON CONFLICT (scope_target_id, root_domain, record, record_type) DO NOTHING`,
			scopeTargetID, domain, record.Record, record.Type); err != nil {
			return err
		}
	}
	for _, cloudDomain := range cloudDomains {
		if _, err := tx.Exec(ctx,
			`INSERT INTO amass_enum_company_cloud_domains (scope_target_id, root_domain, cloud_domain, type, last_scanned_at)
			 VALUES ($1, $2, $3, $4, NOW())
			 ON CONFLICT (scope_target_id, root_domain, cloud_domain) DO NOTHING`,
			scopeTargetID, domain, cloudDomain.Domain, cloudDomain.Type); err != nil {
			return err
		}
	}
	// Kept as the per-scan history of the raw output.
	_, err := tx.Exec(ctx,
		`INSERT INTO amass_enum_raw_results (scan_id, domain, raw_output) VALUES ($1, $2, $3)`,
		scanID, domain, rawOutput)
	return err
}

// ParseAmassEnumResultsDomainCentric reads one domain's Amass output. It stores nothing.
func ParseAmassEnumResultsDomainCentric(domain, result string) ([]AmassEnumCloudDomain, []AmassEnumDNSRecord) {
	log.Printf("[AMASS-ENUM-COMPANY] [INFO] Starting to parse results for domain %s", domain)

	cloudDomains := []AmassEnumCloudDomain{}
	dnsRecords := []AmassEnumDNSRecord{}
	seenCloudDomains := make(map[string]bool)

	lines := strings.Split(result, "\n")
	log.Printf("[AMASS-ENUM-COMPANY] [INFO] Processing %d lines of output", len(lines))

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		recordType := amassRecordType(line)
		if recordType != "" {
			dnsRecords = append(dnsRecords, AmassEnumDNSRecord{Record: line, Type: recordType})
		}

		// A name or mail server belongs to the DNS provider, so it is a DNS record of this domain but
		// not one of its cloud assets.
		if recordType == "NS" || recordType == "MX" {
			continue
		}
		for _, subdomain := range amassHostname.FindAllString(line, -1) {
			subdomain = strings.ToLower(subdomain)
			if !IsCloudDomain(subdomain) || seenCloudDomains[subdomain] {
				continue
			}
			seenCloudDomains[subdomain] = true
			cloudType := getCloudDomainType(subdomain)
			log.Printf("[AMASS-ENUM-COMPANY] [DEBUG] Cloud domain found: %s (type: %s)", subdomain, cloudType)
			cloudDomains = append(cloudDomains, AmassEnumCloudDomain{Domain: subdomain, Type: cloudType})
		}
	}

	log.Printf("[AMASS-ENUM-COMPANY] [INFO] Completed parsing results for domain %s - found %d unique cloud domains, %d DNS records",
		domain, len(cloudDomains), len(dnsRecords))
	return cloudDomains, dnsRecords
}

func UpdateAmassEnumCompanyScanStatus(scanID, status, result, errText, command, execTime string) {
	log.Printf("[AMASS-ENUM-COMPANY] [INFO] Updating scan status for %s to %s", scanID, status)
	query := `UPDATE amass_enum_company_scans SET status = $1, result = $2, error = NULLIF($3, ''), command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := dbPool.Exec(context.Background(), query, status, result, errText, command, execTime, scanID)
	if err != nil {
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to update scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[AMASS-ENUM-COMPANY] [INFO] Successfully updated scan status for %s", scanID)
	}
}

func GetAmassEnumCompanyScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, domains, status, result, error, stdout, stderr, command, execution_time, created_at 
              FROM amass_enum_company_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to fetch scans for scope target ID %s: %v", scopeTargetID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var id, scanID, domainsJSON, status string
		var result, error, stdout, stderr, command, execTime sql.NullString
		var createdAt time.Time

		err := rows.Scan(&id, &scanID, &domainsJSON, &status, &result, &error, &stdout, &stderr, &command, &execTime, &createdAt)
		if err != nil {
			log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to scan row: %v", err)
			continue
		}

		var domains []string
		json.Unmarshal([]byte(domainsJSON), &domains)

		scan := map[string]interface{}{
			"id":             id,
			"scan_id":        scanID,
			"domains":        domains,
			"status":         status,
			"result":         nullStringToString(result),
			"error":          nullStringToString(error),
			"stdout":         nullStringToString(stdout),
			"stderr":         nullStringToString(stderr),
			"command":        nullStringToString(command),
			"execution_time": nullStringToString(execTime),
			"created_at":     createdAt,
		}
		scans = append(scans, scan)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

func GetAmassEnumCompanyScanStatus(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scan_id"]
	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, domains, status, result, error, stdout, stderr, command, execution_time, created_at
              FROM amass_enum_company_scans WHERE scan_id = $1`

	var id, domains, status string
	var result, error, stdout, stderr, command, execTime sql.NullString
	var createdAt time.Time

	err := dbPool.QueryRow(context.Background(), query, scanID).Scan(&id, &scanID, &domains, &status, &result, &error, &stdout, &stderr, &command, &execTime, &createdAt)
	if err != nil {
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to get scan status for %s: %v", scanID, err)
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	var domainsArray []string
	json.Unmarshal([]byte(domains), &domainsArray)

	scan := map[string]interface{}{
		"id":             id,
		"scan_id":        scanID,
		"domains":        domainsArray,
		"status":         status,
		"result":         nullStringToString(result),
		"error":          nullStringToString(error),
		"stdout":         nullStringToString(stdout),
		"stderr":         nullStringToString(stderr),
		"command":        nullStringToString(command),
		"execution_time": nullStringToString(execTime),
		"created_at":     createdAt,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scan)
}

func GetAmassEnumCloudDomains(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scan_id"]
	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	// Get scope_target_id from scan
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target_id FROM amass_enum_company_scans WHERE scan_id = $1`,
		scanID).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to get scope target ID for scan %s: %v", scanID, err)
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	// Fetch all cloud domains for this scope target (domain-centric approach)
	rows, err := dbPool.Query(context.Background(),
		`SELECT id, root_domain, cloud_domain, type, last_scanned_at 
		 FROM amass_enum_company_cloud_domains 
		 WHERE scope_target_id = $1 
		 ORDER BY last_scanned_at DESC, cloud_domain`,
		scopeTargetID)
	if err != nil {
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to fetch cloud domains: %v", err)
		http.Error(w, "Failed to fetch cloud domains", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var cloudDomains = []map[string]interface{}{}
	for rows.Next() {
		var id, rootDomain, cloudDomain, domainType string
		var lastScannedAt time.Time

		err := rows.Scan(&id, &rootDomain, &cloudDomain, &domainType, &lastScannedAt)
		if err != nil {
			log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Error scanning cloud domain row: %v", err)
			continue
		}

		cloudDomains = append(cloudDomains, map[string]interface{}{
			"id":              id,
			"root_domain":     rootDomain,
			"domain":          cloudDomain,
			"type":            domainType,
			"created_at":      lastScannedAt,
			"last_scanned_at": lastScannedAt,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(cloudDomains)
}

func GetAmassEnumRawResults(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scan_id"]
	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	// Get scope_target_id from scan
	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target_id FROM amass_enum_company_scans WHERE scan_id = $1`,
		scanID).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to get scope target ID for scan %s: %v", scanID, err)
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	// Fetch all domain results for this scope target (domain-centric approach)
	rows, err := dbPool.Query(context.Background(),
		`SELECT id, domain, raw_output, last_scanned_at 
		 FROM amass_enum_company_domain_results 
		 WHERE scope_target_id = $1 AND raw_output IS NOT NULL 
		 ORDER BY last_scanned_at DESC, domain`,
		scopeTargetID)
	if err != nil {
		log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Failed to fetch raw results: %v", err)
		http.Error(w, "Failed to fetch raw results", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var rawResults = []map[string]interface{}{}
	for rows.Next() {
		var id, domain, rawOutput string
		var lastScannedAt time.Time

		err := rows.Scan(&id, &domain, &rawOutput, &lastScannedAt)
		if err != nil {
			log.Printf("[AMASS-ENUM-COMPANY] [ERROR] Error scanning raw result row: %v", err)
			continue
		}

		rawResults = append(rawResults, map[string]interface{}{
			"id":              id,
			"domain":          domain,
			"raw_output":      rawOutput,
			"created_at":      lastScannedAt,
			"last_scanned_at": lastScannedAt,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rawResults)
}
