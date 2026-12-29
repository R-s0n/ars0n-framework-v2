package utils

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

type AmassIntelScanStatus struct {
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
	AutoScanSessionID sql.NullString `json:"auto_scan_session_id"`
}

type IntelNetworkRangeResponse struct {
	ID           string `json:"id"`
	CIDRBlock    string `json:"cidr_block"`
	ASN          string `json:"asn"`
	Organization string `json:"organization"`
	Description  string `json:"description"`
	Country      string `json:"country"`
	ScanType     string `json:"scan_type"`
	ScanID       string `json:"scan_id"`
}

type IntelASNResponse struct {
	ASNNumber    string `json:"asn_number"`
	Organization string `json:"organization"`
	Description  string `json:"description"`
	Country      string `json:"country"`
	ScanID       string `json:"scan_id"`
}

func RunAmassIntelScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID     string  `json:"scope_target_id"`
		CompanyName       string  `json:"company_name"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid request body. Send `scope_target_id` or `company_name`.", http.StatusBadRequest)
		return
	}

	requestID, companyName, ok := companyRunTarget(w, r, payload.ScopeTargetID, payload.CompanyName)
	if !ok {
		return
	}

	scanID := uuid.New().String()
	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO amass_intel_scans (scan_id, company_name, status, scope_target_id, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, companyName, "pending", requestID, *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO amass_intel_scans (scan_id, company_name, status, scope_target_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, companyName, "pending", requestID}
	}
	_, err := dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to create amass intel scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteAmassIntelScan(scanID, companyName)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func ExecuteAmassIntelScan(scanID, companyName string) {
	log.Printf("[INFO] Starting Amass Intel scan for company %s (scan ID: %s)", companyName, scanID)
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("amass_intel", scanID)
	defer finishRun()
	if ScanStopped(ctx, "amass_intel", scanID) {
		return
	}

	// The per-target Company settings, from the ONE store the Settings screen and the MCP company tool
	// both write. Absent is the normal case and produces the command line this runner has always built:
	// docker run --rm caffix/amass:v4.2.0 intel -org <company> -whois -active -timeout 120.
	scopeTargetID := companyScopeTargetForScan(ctx, "amass_intel_scans", scanID, "amass_intel")
	tool, settings, loadNotes := companyRunnerSettings(scopeTargetID, "amass_intel")
	argv, configNotes := amassIntelCompanyCommandArgs(companyName, tool, settings)
	notes := append(loadNotes, configNotes...)
	if len(settings) > 0 {
		log.Printf("[INFO] Amass Intel is running with stored Company settings for scope target %s: %s",
			scopeTargetID, companySettingsSummary(settings))
	}
	companyLogNotes("AMASS-INTEL", notes)

	if ScanStopped(ctx, "amass_intel", scanID) {
		return
	}

	runCtx, runCancel := RunWithTimeLimit(ctx, amassIntelRunLimit(settings))
	defer runCancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, argv)

	log.Printf("[INFO] Executing command: %s", cmd.String())

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	stopWatch()
	execTime := time.Since(startTime).String()

	// The stderr column is where an operator looks when an intel scan returns nothing, which for this
	// tool is the usual outcome. When settings were applied it now begins with what was applied and
	// what was withheld; with nothing stored the preamble is the empty string and the column is
	// byte-identical to before.
	storedStderr := companySettingsPreamble(tool, scopeTargetID, settings, notes) + stderr.String()

	if ScanStopped(ctx, "amass_intel", scanID) {
		UpdateIntelScanStatus(scanID, "cancelled", "", storedStderr, cmd.String(), execTime)
		return
	}

	// The time limit is the normal end of a long run, because amass ignores -timeout on intel.
	result, limited := stdout.String(), false
	if err != nil {
		result, limited = resultsAtTimeLimit(ctx, runCtx, "amass_intel", scanID, result)
		if limited && result == "" {
			UpdateIntelScanStatus(scanID, "cancelled", "", storedStderr, cmd.String(), execTime)
			return
		}
	}

	if err != nil && !limited {
		log.Printf("[ERROR] Amass Intel scan failed for %s: %v", companyName, err)
		log.Printf("[ERROR] stderr output: %s", stderr.String())
		UpdateIntelScanStatus(scanID, "error", "", storedStderr, cmd.String(), execTime)
		return
	}

	log.Printf("[INFO] Amass Intel scan completed in %s for company %s", execTime, companyName)
	log.Printf("[DEBUG] Raw output length: %d bytes", len(result))

	if ScanStopped(ctx, "amass_intel", scanID) {
		return
	}

	if result != "" {
		log.Printf("[INFO] Starting to parse Intel network range results for scan %s", scanID)
		ParseAndStoreIntelNetworkResults(scanID, companyName, result)
		log.Printf("[INFO] Finished parsing Intel network range results for scan %s", scanID)
		// Amass Intel lists IPv4 ranges only, so the added ones are IPv4 too.
		if lookupNotes := addAnnouncedRanges(ctx, amassIntelRangeSource, scanID, false); len(lookupNotes) > 0 {
			storedStderr = companySettingsPreamble(tool, scopeTargetID, settings, append(notes, lookupNotes...)) + stderr.String()
		}
		if ScanStopped(ctx, "amass_intel", scanID) {
			UpdateIntelScanStatus(scanID, "cancelled", "", storedStderr, cmd.String(), time.Since(startTime).String())
			return
		}
		execTime = time.Since(startTime).String()
	} else {
		log.Printf("[WARN] No output from Amass Intel scan for company %s", companyName)
	}

	UpdateIntelScanStatus(scanID, "success", "{}", storedStderr, cmd.String(), execTime)
	log.Printf("[INFO] Intel scan status updated for scan %s", scanID)
}

func ParseAndStoreIntelNetworkResults(scanID, companyName, result string) {
	log.Printf("[INFO] Starting to parse Intel network results for scan %s on company %s", scanID, companyName)

	asns, ranges := parseIntelNetworkResults(result)
	for _, asn := range asns {
		InsertIntelASNData(scanID, asn.ASNNumber, asn.Organization, asn.Description, "")
	}
	for _, r := range ranges {
		InsertIntelNetworkRange(scanID, r.CIDRBlock, r.ASN, r.Organization, r.Description, "")
	}
	log.Printf("[INFO] Completed parsing Intel network results for scan %s", scanID)
}

var (
	intelASNLine  = regexp.MustCompile(`^ASN:\s*(\d+)(?:\s+-\s+(.+))?$`)
	intelCIDRLine = regexp.MustCompile(`^\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})\s*$`)
)

// parseIntelNetworkResults reads Amass Intel output: an ASN line followed by its ranges. The ASN line
// is "ASN: number - name" or "ASN: number - name - owner".
func parseIntelNetworkResults(result string) (asns []IntelASNResponse, ranges []IntelNetworkRangeResponse) {
	var current IntelASNResponse
	for _, line := range strings.Split(result, "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "ASN:") {
			// Reset first, so ranges below a line that cannot be read are not filed under the ASN before it.
			current = IntelASNResponse{}
			if m := intelASNLine.FindStringSubmatch(trimmed); m != nil {
				current.ASNNumber = m[1]
				current.Organization = strings.TrimSpace(m[2])
				if name, owner, two := strings.Cut(current.Organization, " - "); two {
					current.Description, current.Organization = strings.TrimSpace(name), strings.TrimSpace(owner)
				}
				asns = append(asns, current)
			}
			continue
		}
		if m := intelCIDRLine.FindStringSubmatch(line); m != nil {
			r := IntelNetworkRangeResponse{CIDRBlock: m[1], Organization: current.Organization, Description: current.Description}
			if current.ASNNumber != "" {
				r.ASN = "AS" + current.ASNNumber
			}
			ranges = append(ranges, r)
		}
	}
	return asns, ranges
}

func InsertIntelNetworkRange(scanID, cidrBlock, asn, organization, description, country string) {
	log.Printf("[INFO] Inserting Intel network range: %s", cidrBlock)
	query := `INSERT INTO intel_network_ranges (scan_id, cidr_block, asn, organization, description, country) VALUES ($1, $2, $3, $4, $5, $6)`
	_, err := dbPool.Exec(context.Background(), query, scanID, cidrBlock, asn, organization, description, country)
	if err != nil {
		log.Printf("[ERROR] Failed to insert Intel network range: %v", err)
	} else {
		log.Printf("[INFO] Successfully inserted Intel network range: %s", cidrBlock)
	}
}

func InsertIntelASNData(scanID, asnNumber, organization, description, country string) {
	log.Printf("[INFO] Inserting Intel ASN data: AS%s", asnNumber)
	query := `INSERT INTO intel_asn_data (scan_id, asn_number, organization, description, country) VALUES ($1, $2, $3, $4, $5)`
	_, err := dbPool.Exec(context.Background(), query, scanID, asnNumber, organization, description, country)
	if err != nil {
		log.Printf("[ERROR] Failed to insert Intel ASN data: %v", err)
	} else {
		log.Printf("[INFO] Successfully inserted Intel ASN data: AS%s", asnNumber)
	}
}

func UpdateIntelScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating Intel scan status for %s to %s", scanID, status)
	query := `UPDATE amass_intel_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5,
		error = CASE WHEN $1 = 'error' THEN NULLIF($3, '') ELSE error END WHERE scan_id = $6` + scanStatusGuardParam
	_, err := SaveScanRow(query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update Intel scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[INFO] Successfully updated Intel scan status for %s", scanID)
	}
}

func GetAmassIntelScanStatus(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scanID"]
	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	var scan AmassIntelScanStatus
	query := `SELECT id, scan_id, company_name, status, result, error, stdout, stderr, command, execution_time, created_at, auto_scan_session_id FROM amass_intel_scans WHERE scan_id = $1`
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
		&scan.AutoScanSessionID,
	)
	if err != nil {
		log.Printf("[ERROR] Failed to fetch Intel scan status: %v", err)
		http.Error(w, "Scan not found.", http.StatusNotFound)
		return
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
		"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(response)
}

func GetAmassIntelScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, company_name, status, result, error, stdout, stderr, command, execution_time, created_at, auto_scan_session_id 
              FROM amass_intel_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to fetch Intel scans for scope target ID %s: %v", scopeTargetID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []map[string]interface{}{}
	for rows.Next() {
		var scan AmassIntelScanStatus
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
			&scan.AutoScanSessionID,
		)
		if err != nil {
			log.Printf("[ERROR] Failed to scan row: %v", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		scans = append(scans, map[string]interface{}{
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
			"auto_scan_session_id": nullStringToString(scan.AutoScanSessionID),
		})
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(scans)
}

func GetIntelNetworkRanges(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scan_id"]
	if scanID == "" || scanID == "No scans available" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]struct{}{})
		return
	}

	if _, err := uuid.Parse(scanID); err != nil {
		http.Error(w, "Invalid scan ID format", http.StatusBadRequest)
		return
	}

	query := `SELECT id, cidr_block, asn, organization, description, country, scan_type, scan_id FROM intel_network_ranges WHERE scan_id = $1 ORDER BY created_at DESC, cidr_block`
	rows, err := dbPool.Query(context.Background(), query, scanID)
	if err != nil {
		http.Error(w, "Failed to fetch Intel network ranges", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var networkRanges = []IntelNetworkRangeResponse{}
	for rows.Next() {
		var networkRange IntelNetworkRangeResponse
		if err := rows.Scan(&networkRange.ID, &networkRange.CIDRBlock, &networkRange.ASN, &networkRange.Organization, &networkRange.Description, &networkRange.Country, &networkRange.ScanType, &networkRange.ScanID); err != nil {
			http.Error(w, "Error scanning Intel network range", http.StatusInternalServerError)
			return
		}
		networkRanges = append(networkRanges, networkRange)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(networkRanges)
}

func GetIntelASNData(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scan_id"]
	if scanID == "" || scanID == "No scans available" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode([]struct{}{})
		return
	}

	if _, err := uuid.Parse(scanID); err != nil {
		http.Error(w, "Invalid scan ID format", http.StatusBadRequest)
		return
	}

	query := `SELECT asn_number, organization, description, country, scan_id FROM intel_asn_data WHERE scan_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scanID)
	if err != nil {
		http.Error(w, "Failed to fetch Intel ASN data", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var asnData = []IntelASNResponse{}
	for rows.Next() {
		var asn IntelASNResponse
		if err := rows.Scan(&asn.ASNNumber, &asn.Organization, &asn.Description, &asn.Country, &asn.ScanID); err != nil {
			http.Error(w, "Error scanning Intel ASN data", http.StatusInternalServerError)
			return
		}
		asnData = append(asnData, asn)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(asnData)
}

func DeleteIntelNetworkRange(w http.ResponseWriter, r *http.Request) {
	networkRangeID := mux.Vars(r)["id"]
	if networkRangeID == "" {
		http.Error(w, "Network range ID is required", http.StatusBadRequest)
		return
	}

	if _, err := uuid.Parse(networkRangeID); err != nil {
		http.Error(w, "Invalid network range ID format", http.StatusBadRequest)
		return
	}

	rowsAffected, err := trimNetworkRange(context.Background(), amassIntelRangeSource, networkRangeID)
	if err != nil {
		log.Printf("[AMASS-INTEL] [ERROR] Failed to delete network range %s: %v", networkRangeID, err)
		http.Error(w, "Failed to delete network range", http.StatusInternalServerError)
		return
	}

	if rowsAffected == 0 {
		http.Error(w, "Network range not found", http.StatusNotFound)
		return
	}

	log.Printf("[AMASS-INTEL] [INFO] Successfully deleted network range %s", networkRangeID)
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"message": "Network range deleted successfully"})
}

func DeleteAllIntelNetworkRanges(w http.ResponseWriter, r *http.Request) {
	scanID := mux.Vars(r)["scan_id"]
	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	if _, err := uuid.Parse(scanID); err != nil {
		http.Error(w, "Invalid scan ID format", http.StatusBadRequest)
		return
	}

	rowsAffected, err := trimNetworkRangesOfScan(context.Background(), amassIntelRangeSource, scanID)
	if err != nil {
		log.Printf("[AMASS-INTEL] [ERROR] Failed to delete all network ranges for scan %s: %v", scanID, err)
		http.Error(w, "Failed to delete network ranges", http.StatusInternalServerError)
		return
	}

	log.Printf("[AMASS-INTEL] [INFO] Successfully deleted %d network ranges for scan %s", rowsAffected, scanID)

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message":       "All network ranges deleted successfully",
		"deleted_count": rowsAffected,
	})
}
