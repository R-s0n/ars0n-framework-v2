package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"html"
	"log"
	"net"
	"net/http"
	"regexp"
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
	IPStr     string      `json:"ip_str,omitempty"`
	Hostnames []string    `json:"hostnames"`
	SSL       *ShodanSSL  `json:"ssl,omitempty"`
	HTTP      *ShodanHTTP `json:"http,omitempty"`
	Org       string      `json:"org,omitempty"`
	Data      string      `json:"data,omitempty"`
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
	Host  string `json:"host,omitempty"`
	Title string `json:"title,omitempty"`
	HTML  string `json:"html,omitempty"`
}

// ShodanFoundReason records why Shodan returned a domain.
type ShodanFoundReason struct {
	How     string `json:"how"`
	Matched string `json:"matched"`
}

func RunShodanCompanyScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[SHODAN-COMPANY] [INFO] Starting Shodan Company scan request handling")
	var payload struct {
		ScopeTargetID     string  `json:"scope_target_id"`
		CompanyName       string  `json:"company_name"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		log.Printf("[SHODAN-COMPANY] [ERROR] Invalid request body: %v", err)
		http.Error(w, "Invalid request body. Send `scope_target_id` or `company_name`.", http.StatusBadRequest)
		return
	}

	scopeTargetID, companyName, ok := companyRunTarget(w, r, payload.ScopeTargetID, payload.CompanyName)
	if !ok {
		return
	}
	log.Printf("[SHODAN-COMPANY] [INFO] Processing Shodan Company scan for company: %s", companyName)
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
	_, err := dbPool.Exec(context.Background(), insertQuery, args...)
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

	domains, foundReasons, reading, err := searchShodanForCompanyWithReasons(ctx, companyName, apiKey, plan)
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
	var extra map[string]any
	if len(foundReasons) > 0 {
		extra = map[string]any{"found": foundReasons}
	}
	status, result, message := keyedScanOutcomeWithExtra(shodanService, companyName, domains, len(domains), reading, err, emptyIsError, extra)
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

var (
	shodanStripScriptStyleRe = regexp.MustCompile(`(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>`)
	shodanStripTagsRe        = regexp.MustCompile(`<[^>]+>`)
)

func shodanTruncate(s string, limit int) string {
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	if limit <= 3 {
		return string(runes[:limit])
	}
	return strings.TrimSpace(string(runes[:limit-3])) + "..."
}

func shodanWordsExcerpt(rawHTML, rawData, title, companyName string) string {
	src := rawHTML
	if strings.TrimSpace(src) == "" {
		src = rawData
	}
	if strings.TrimSpace(src) == "" {
		src = title
	}
	cleaned := shodanStripScriptStyleRe.ReplaceAllString(src, " ")
	cleaned = shodanStripTagsRe.ReplaceAllString(cleaned, " ")
	cleaned = html.UnescapeString(cleaned)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if cleaned == "" {
		return ""
	}
	needle := strings.ToLower(strings.TrimSpace(companyName))
	if needle == "" {
		return shodanTruncate(cleaned, 200)
	}
	runes := []rune(cleaned)
	lowRunes := []rune(strings.ToLower(cleaned))
	needleRunes := []rune(needle)
	idx := -1
	if len(needleRunes) <= len(lowRunes) {
		for i := 0; i <= len(lowRunes)-len(needleRunes); i++ {
			match := true
			for j := range needleRunes {
				if lowRunes[i+j] != needleRunes[j] {
					match = false
					break
				}
			}
			if match {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		return shodanTruncate(cleaned, 200)
	}
	start := idx - 60
	if start < 0 {
		start = 0
	} else {
		for start > 0 && runes[start-1] != ' ' && idx-start < 80 {
			start--
		}
	}
	end := start + 190
	if end > len(runes) {
		end = len(runes)
	}
	snippet := strings.TrimSpace(string(runes[start:end]))
	if start > 0 {
		snippet = "..." + snippet
	}
	if end < len(runes) {
		snippet = snippet + "..."
	}
	return shodanTruncate(snippet, 200)
}

func shodanMatchedText(how string, match ShodanMatch, companyName string) string {
	switch how {
	case "certificate":
		if match.SSL != nil && match.SSL.Cert != nil && match.SSL.Cert.Subject != nil {
			if o := strings.TrimSpace(match.SSL.Cert.Subject.O); o != "" {
				return shodanTruncate(o, 200)
			}
			if cn := strings.TrimSpace(match.SSL.Cert.Subject.CN); cn != "" {
				return shodanTruncate(cn, 200)
			}
		}
		return ""
	case "network":
		org := strings.TrimSpace(match.Org)
		ip := strings.TrimSpace(match.IPStr)
		if ip != "" && org != "" {
			return shodanTruncate(ip+", "+org, 200)
		}
		if org != "" {
			return shodanTruncate(org, 200)
		}
		return shodanTruncate(ip, 200)
	case "title":
		if match.HTTP != nil {
			return shodanTruncate(match.HTTP.Title, 200)
		}
		return ""
	case "words":
		var htmlBody, title string
		if match.HTTP != nil {
			htmlBody = match.HTTP.HTML
			title = match.HTTP.Title
		}
		return shodanWordsExcerpt(htmlBody, match.Data, title, companyName)
	default:
		return ""
	}
}

func shodanReasonPriority(how string) int {
	switch how {
	case "certificate":
		return 0
	case "network":
		return 1
	case "title":
		return 2
	case "words":
		return 3
	case "provider":
		return 4
	default:
		return 5
	}
}

func searchShodanForCompany(ctx context.Context, companyName, apiKey string, plan shodanCompanyPlan) ([]string, keyedReading, error) {
	domains, _, reading, err := searchShodanForCompanyWithReasons(ctx, companyName, apiKey, plan)
	return domains, reading, err
}

// searchShodanForCompanyWithReasons runs the configured searches, reads names from the configured
// fields, and records how each domain was matched. A search that fails is counted and the others
// still run, but after a refusal of the key or the account the rest would fail the same way, so
// they are skipped. The error is the first thing that went wrong. What was found is returned with it.
func searchShodanForCompanyWithReasons(ctx context.Context, companyName, apiKey string, plan shodanCompanyPlan) ([]string, map[string][]ShodanFoundReason, keyedReading, error) {
	log.Printf("[SHODAN-COMPANY] [INFO] Searching Shodan for company: %s", companyName)
	client := &http.Client{Timeout: plan.Timeout}
	found := map[string]bool{}
	reasonsByDomain := map[string]map[string]string{}
	addReason := func(domain, how, matched string) {
		if domain == "" || how == "" {
			return
		}
		if reasonsByDomain[domain] == nil {
			reasonsByDomain[domain] = map[string]string{}
		}
		prev, exists := reasonsByDomain[domain][how]
		if !exists || (prev == "" && matched != "") {
			reasonsByDomain[domain][how] = matched
		}
	}
	reading := keyedReading{Searches: len(plan.Queries)}
	var firstErr error

	asked := false
searches:
	for i, query := range plan.Queries {
		queryHow := shodanHowForQuery(query)
		if i < len(plan.QueryKinds) && plan.QueryKinds[i] != "" {
			queryHow = plan.QueryKinds[i]
		}
		read, total, pages := 0, 0, 0
		for page := 1; page <= plan.MaxPages; page++ {
			// Shodan allows one request per second.
			if asked && sleepCtx(ctx, plan.Delay) != nil {
				return nil, nil, reading, ctx.Err()
			}
			asked = true

			log.Printf("[SHODAN-COMPANY] [INFO] Executing Shodan query: %s (page %d)", query, page)
			var answer ShodanSearchResponse
			err := shodanService.ask(ctx, client, apiKey, plan.Retries, plan.Delay, func() (*http.Request, error) {
				return http.NewRequest(http.MethodGet, shodanCompanyRequestURL(apiKey, query, page), nil)
			}, &answer)
			if ctx.Err() != nil {
				return nil, nil, reading, ctx.Err()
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
				direct := map[string]bool{}
				recordDirect := func(field string, names ...string) {
					if !plan.harvests(field) {
						return
					}
					for _, raw := range names {
						for _, name := range shodanCompanyNames(plan, raw) {
							found[name] = true
							direct[name] = true
						}
					}
				}
				if match.SSL != nil && match.SSL.Cert != nil {
					if match.SSL.Cert.Subject != nil {
						recordDirect("ssl.cert.subject.CN", match.SSL.Cert.Subject.CN)
					}
					recordDirect("ssl.cert.names", match.SSL.Cert.SubjectAltName...)
				}
				if match.HTTP != nil {
					recordDirect("http.host", match.HTTP.Host)
				}
				matchedText := shodanMatchedText(queryHow, match, companyName)
				for name := range direct {
					addReason(name, queryHow, matchedText)
				}
				if plan.harvests("hostnames") {
					for _, rawHost := range match.Hostnames {
						cleanRaw := shodanTruncate(rawHost, 200)
						for _, name := range shodanCompanyNames(plan, rawHost) {
							found[name] = true
							if !direct[name] {
								addReason(name, "provider", cleanRaw)
							}
						}
					}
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

	outReasons := make(map[string][]ShodanFoundReason, len(domains))
	for _, domain := range domains {
		byHow := reasonsByDomain[domain]
		if len(byHow) == 0 {
			continue
		}
		hasDirect := false
		for how := range byHow {
			if how != "provider" {
				hasDirect = true
				break
			}
		}
		var list []ShodanFoundReason
		for how, matched := range byHow {
			if how == "provider" && hasDirect {
				continue
			}
			list = append(list, ShodanFoundReason{How: how, Matched: matched})
		}
		sort.Slice(list, func(i, j int) bool {
			pi, pj := shodanReasonPriority(list[i].How), shodanReasonPriority(list[j].How)
			if pi != pj {
				return pi < pj
			}
			return list[i].Matched < list[j].Matched
		})
		if len(list) > 0 {
			outReasons[domain] = list
		}
	}

	log.Printf("[SHODAN-COMPANY] [INFO] Found %d unique domains for company: %s", len(domains), companyName)
	return domains, outReasons, reading, firstErr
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
	_, err := SaveScanRow(query, status, result, errText, errText, command, execTime, scanID)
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
