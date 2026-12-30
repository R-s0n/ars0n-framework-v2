package utils

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// HttpxScanStatus represents the status of a httpx scan
type HttpxScanStatus struct {
	ID                string         `json:"id"`
	ScanID            string         `json:"scan_id"`
	Domain            string         `json:"domain"`
	Status            string         `json:"status"`
	Result            sql.NullString `json:"result"`
	Error             sql.NullString `json:"error"`
	StdOut            sql.NullString `json:"stdout"`
	StdErr            sql.NullString `json:"stderr"`
	Command           sql.NullString `json:"command"`
	ExecTime          sql.NullString `json:"execution_time"`
	CreatedAt         time.Time      `json:"created_at"`
	ScopeTargetID     string         `json:"scope_target_id"`
	AutoScanSessionID sql.NullString `json:"auto_scan_session_id"`
}

// TargetURL represents a target URL in the database
type TargetURL struct {
	ID                  string         `json:"id"`
	URL                 string         `json:"url"`
	Screenshot          sql.NullString `json:"screenshot"`
	StatusCode          int            `json:"status_code"`
	Title               sql.NullString `json:"title"`
	WebServer           sql.NullString `json:"web_server"`
	Technologies        []string       `json:"technologies"`
	ContentLength       int            `json:"content_length"`
	NewlyDiscovered     bool           `json:"newly_discovered"`
	NoLongerLive        bool           `json:"no_longer_live"`
	ScopeTargetID       string         `json:"scope_target_id"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
	HasDeprecatedTLS    bool           `json:"has_deprecated_tls"`
	HasExpiredSSL       bool           `json:"has_expired_ssl"`
	HasMismatchedSSL    bool           `json:"has_mismatched_ssl"`
	HasRevokedSSL       bool           `json:"has_revoked_ssl"`
	HasSelfSignedSSL    bool           `json:"has_self_signed_ssl"`
	HasUntrustedRootSSL bool           `json:"has_untrusted_root_ssl"`
	HasWildcardTLS      bool           `json:"has_wildcard_tls"`
	FindingsJSON        []byte         `json:"findings_json"`
	HTTPResponse        sql.NullString `json:"http_response"`
	HTTPResponseHeaders []byte         `json:"http_response_headers"`
	DNSARecords         []string       `json:"dns_a_records"`
	DNSAAAARecords      []string       `json:"dns_aaaa_records"`
	DNSCNAMERecords     []string       `json:"dns_cname_records"`
	DNSMXRecords        []string       `json:"dns_mx_records"`
	DNSTXTRecords       []string       `json:"dns_txt_records"`
	DNSNSRecords        []string       `json:"dns_ns_records"`
	DNSPTRRecords       []string       `json:"dns_ptr_records"`
	DNSSRVRecords       []string       `json:"dns_srv_records"`
	KatanaResults       []byte         `json:"katana_results"`
	FfufResults         []byte         `json:"ffuf_results"`
	ROIScore            int            `json:"roi_score"`
}

type TargetURLResponse struct {
	ID                  string                 `json:"id"`
	URL                 string                 `json:"url"`
	Screenshot          sql.NullString         `json:"screenshot"`
	StatusCode          int                    `json:"status_code"`
	Title               sql.NullString         `json:"title"`
	WebServer           sql.NullString         `json:"web_server"`
	Technologies        []string               `json:"technologies"`
	ContentLength       int                    `json:"content_length"`
	NewlyDiscovered     bool                   `json:"newly_discovered"`
	NoLongerLive        bool                   `json:"no_longer_live"`
	ScopeTargetID       string                 `json:"scope_target_id"`
	CreatedAt           time.Time              `json:"created_at"`
	UpdatedAt           time.Time              `json:"updated_at"`
	HasDeprecatedTLS    bool                   `json:"has_deprecated_tls"`
	HasExpiredSSL       bool                   `json:"has_expired_ssl"`
	HasMismatchedSSL    bool                   `json:"has_mismatched_ssl"`
	HasRevokedSSL       bool                   `json:"has_revoked_ssl"`
	HasSelfSignedSSL    bool                   `json:"has_self_signed_ssl"`
	HasUntrustedRootSSL bool                   `json:"has_untrusted_root_ssl"`
	HasWildcardTLS      bool                   `json:"has_wildcard_tls"`
	FindingsJSON        []interface{}          `json:"findings_json"`
	HTTPResponse        sql.NullString         `json:"http_response"`
	HTTPResponseHeaders map[string]interface{} `json:"http_response_headers"`
	DNSARecords         []string               `json:"dns_a_records"`
	DNSAAAARecords      []string               `json:"dns_aaaa_records"`
	DNSCNAMERecords     []string               `json:"dns_cname_records"`
	DNSMXRecords        []string               `json:"dns_mx_records"`
	DNSTXTRecords       []string               `json:"dns_txt_records"`
	DNSNSRecords        []string               `json:"dns_ns_records"`
	DNSPTRRecords       []string               `json:"dns_ptr_records"`
	DNSSRVRecords       []string               `json:"dns_srv_records"`
	KatanaResults       []string               `json:"katana_results"`
	FfufResults         map[string]interface{} `json:"ffuf_results"`
	ROIScore            int                    `json:"roi_score"`
}

type HttpxScanConfig struct {
	Ports          []int                  `json:"ports"`
	Threads        int                    `json:"threads"`
	RateLimit      int                    `json:"rateLimit"`
	Timeout        int                    `json:"timeout"`
	Retries        int                    `json:"retries"`
	MatchCodes     string                 `json:"matchCodes"`
	Probes         map[string]bool        `json:"probes"`
	Filters        map[string]interface{} `json:"filters"`
	Matchers       map[string]string      `json:"matchers"`
	Misc           map[string]interface{} `json:"misc"`
	Extractors     map[string]interface{} `json:"extractors"`
	CustomHeaders  string                 `json:"customHeaders"`
	HttpProxy      string                 `json:"httpProxy"`
	Resolvers      string                 `json:"resolvers"`
	Path           string                 `json:"path"`
	RequestMethods string                 `json:"requestMethods"`
	Body           string                 `json:"body"`
}

// RunHttpxScan handles the HTTP request to start a new httpx scan
func RunHttpxScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[DEBUG] Received httpx scan request")
	var payload struct {
		ScopeTargetID string           `json:"scope_target_id,omitempty"`
		FQDN          string           `json:"fqdn"`
		Config        *HttpxScanConfig `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	scopeTargetID, domain, ok := wildcardRunTarget(w, r, payload.ScopeTargetID, payload.FQDN)
	if !ok {
		return
	}

	// A caller that sends no settings gets the ones saved for the target, so the page, MCP and Auto scan
	// all probe the same ports.
	if payload.Config == nil {
		payload.Config = storedHttpxConfig(r.Context(), scopeTargetID)
	}

	scanID := uuid.New().String()
	log.Printf("[DEBUG] Generated new scan ID: %s", scanID)

	insertQuery := `INSERT INTO httpx_scans (scan_id, domain, status, scope_target_id) VALUES ($1, $2, $3, $4)`
	_, err := dbPool.Exec(context.Background(), insertQuery, scanID, domain, "pending", scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}
	log.Printf("[DEBUG] Created new scan record in database")

	go ExecuteAndParseHttpxScan(scanID, domain, payload.Config)
	log.Printf("[DEBUG] Started httpx scan execution in background")

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
	log.Printf("[DEBUG] Sent scan ID response to client")
}

// defaultHttpxPorts is what httpx probes when no config names ports: the stored per-target config
// (httpx_configs), the browser's Configure HTTPX modal, and an MCP run_scan call with
// extra_params.config.ports all override it.
//
// 443 only. It used to be 31 ports (80, 443, 7547, 8089 ... 2095), so a default run multiplied every
// consolidated subdomain by 31: 1,552 hosts became about 48,000 requests, which is not a quick
// liveness check and is the kind of load a program's "no service degradation" rule forbids. Anyone
// who wants the wide sweep passes the ports explicitly.
var defaultHttpxPorts = []int{443}

const defaultHttpxRetries = 2

// defaultHttpxMatchCodes is every status code a web server answers with, so by default httpx keeps
// any server that answers at all.
const defaultHttpxMatchCodes = "100,101,200,201,202,203,204,205,206,207,208,226,300,301,302,303,304,305,307,308,400,401,402,403,404,405,406,407,408,409,410,411,412,413,414,415,416,417,418,421,422,423,424,426,428,429,431,451,500,501,502,503,504,505,506,507,508,510,511"

// containerDNS is the DNS server that Docker gives every container. It knows the names of the computer's own
// network and passes the rest on.
const containerDNS = "127.0.0.11"

// ExecuteAndParseHttpxScan runs the httpx scan and processes its results
func ExecuteAndParseHttpxScan(scanID, domain string, scanConfig *HttpxScanConfig) {
	ctx, end := BeginScanRun("httpx", scanID)
	defer end()
	log.Printf("[INFO] Starting httpx scan for domain %s (scan ID: %s)", domain, scanID)
	startTime := time.Now()

	if ScanStopped(ctx, "httpx", scanID) {
		return
	}

	var scopeTargetID string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target_id FROM httpx_scans WHERE scan_id = $1`,
		scanID).Scan(&scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get scope target ID: %v", err)
		UpdateHttpxScanStatus(scanID, "error", "", fmt.Sprintf("Failed to get scope target ID: %v", err), "", time.Since(startTime).String())
		return
	}
	log.Printf("[DEBUG] Retrieved scope target ID: %s", scopeTargetID)

	log.Printf("[DEBUG] Fetching consolidated subdomains from database")
	rows, err := dbPool.Query(context.Background(),
		`SELECT subdomain FROM consolidated_subdomains WHERE scope_target_id = $1`,
		scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get consolidated subdomains: %v", err)
		UpdateHttpxScanStatus(scanID, "error", "", fmt.Sprintf("Failed to get consolidated subdomains: %v", err), "", time.Since(startTime).String())
		return
	}
	defer rows.Close()

	var domainsToScan []string
	for rows.Next() {
		var subdomain string
		if err := rows.Scan(&subdomain); err != nil {
			log.Printf("[ERROR] Failed to scan subdomain row: %v", err)
			continue
		}
		domainsToScan = append(domainsToScan, subdomain)
	}
	log.Printf("[DEBUG] Found %d subdomains to scan", len(domainsToScan))

	if len(domainsToScan) == 0 {
		log.Printf("[INFO] No consolidated subdomains found, using base domain: %s", domain)
		domainsToScan = []string{domain}
	}

	scope := LoadScanScope(scopeTargetID)
	domainsToScan, leftOut := KeepInScope(scope, domainsToScan, httpxAddresses(scope, scanConfig))
	if len(domainsToScan) == 0 {
		UpdateHttpxScanStatus(scanID, "error", "", scope.NothingInScope(), "", time.Since(startTime).String())
		return
	}
	defer NoteLeftOut("httpx", scanID, leftOut)

	containerDir := fmt.Sprintf("/tmp/httpx-%s", scanID)
	containerDomainsFile := containerDir + "/domains.txt"
	containerOutputFile := containerDir + "/httpx-output.json"

	mkCtx, mkCancel := scanHousekeepingCtx(ctx)
	out, mkErr := exec.CommandContext(mkCtx, "docker", "exec", "ars0n-framework-v2-httpx-1", "mkdir", "-p", containerDir).CombinedOutput()
	mkCancel()
	if mkErr != nil {
		log.Printf("[ERROR] Failed to create temp directory in httpx container: %v (%s)", mkErr, string(out))
		UpdateHttpxScanStatus(scanID, "error", "", fmt.Sprintf("Failed to create temp directory: %v", mkErr), "", time.Since(startTime).String())
		return
	}
	defer func() {
		log.Printf("[DEBUG] Cleaning up httpx container directory: %s", containerDir)
		rmCtx, rmCancel := scanHousekeepingCtx(ctx)
		defer rmCancel()
		_ = exec.CommandContext(rmCtx, "docker", "exec", "ars0n-framework-v2-httpx-1", "rm", "-rf", containerDir).Run()
	}()

	if err := writeContainerFile(context.Background(), "ars0n-framework-v2-httpx-1", containerDomainsFile, strings.Join(domainsToScan, "\n")+"\n"); err != nil {
		log.Printf("[ERROR] Failed to write domains file into httpx container: %v", err)
		UpdateHttpxScanStatus(scanID, "error", "", fmt.Sprintf("Failed to write domains file: %v", err), "", time.Since(startTime).String())
		return
	}
	log.Printf("[DEBUG] Wrote %d domains to httpx container file: %s", len(domainsToScan), containerDomainsFile)

	ports := append([]int(nil), defaultHttpxPorts...)
	timeout := 10
	retries := defaultHttpxRetries
	threads := 0
	matchCodes := defaultHttpxMatchCodes

	if scanConfig != nil {
		if len(scanConfig.Ports) > 0 {
			ports = scanConfig.Ports
		}
		if scanConfig.Timeout > 0 {
			timeout = scanConfig.Timeout
		}
		if scanConfig.Retries >= 0 {
			retries = scanConfig.Retries
		}
		if scanConfig.Threads > 0 {
			threads = scanConfig.Threads
		}
		if scanConfig.MatchCodes != "" {
			matchCodes = scanConfig.MatchCodes
		}
	}

	portStrings := make([]string, len(ports))
	for i, port := range ports {
		portStrings[i] = fmt.Sprintf("%d", port)
	}
	portsFlag := strings.Join(portStrings, ",")

	dockerCmd := []string{
		"docker", "exec",
		"ars0n-framework-v2-httpx-1",
		"httpx",
		"-duc", // runner-owned: no update check (phone-home) on any scan
		"-l", containerDomainsFile,
		"-json",
		"-no-color",
		"-timeout", fmt.Sprintf("%d", timeout),
		"-retries", fmt.Sprintf("%d", retries),
	}

	// Without one, the shared step fills in the rate of the target or the slider in Settings.
	if scanConfig != nil && scanConfig.RateLimit > 0 {
		dockerCmd = append(dockerCmd, "-rate-limit", fmt.Sprintf("%d", scanConfig.RateLimit))
	}

	if len(ports) > 0 {
		dockerCmd = append(dockerCmd, "-ports", portsFlag)
	}

	if threads > 0 {
		dockerCmd = append(dockerCmd, "-t", fmt.Sprintf("%d", threads))
	}

	if matchCodes != "" {
		dockerCmd = append(dockerCmd, "-mc", matchCodes)
	}

	if scanConfig != nil && scanConfig.Probes != nil {
		if val, ok := scanConfig.Probes["statusCode"]; ok && val {
			dockerCmd = append(dockerCmd, "-status-code")
		}
		if val, ok := scanConfig.Probes["title"]; ok && val {
			dockerCmd = append(dockerCmd, "-title")
		}
		if val, ok := scanConfig.Probes["techDetect"]; ok && val {
			dockerCmd = append(dockerCmd, "-tech-detect")
		}
		if val, ok := scanConfig.Probes["server"]; ok && val {
			dockerCmd = append(dockerCmd, "-server")
		}
		if val, ok := scanConfig.Probes["contentLength"]; ok && val {
			dockerCmd = append(dockerCmd, "-content-length")
		}
		if val, ok := scanConfig.Probes["location"]; ok && val {
			dockerCmd = append(dockerCmd, "-location")
		}
		if val, ok := scanConfig.Probes["favicon"]; ok && val {
			dockerCmd = append(dockerCmd, "-favicon")
		}
		if val, ok := scanConfig.Probes["jarm"]; ok && val {
			dockerCmd = append(dockerCmd, "-jarm")
		}
		if val, ok := scanConfig.Probes["responseTime"]; ok && val {
			dockerCmd = append(dockerCmd, "-response-time")
		}
		if val, ok := scanConfig.Probes["lineCount"]; ok && val {
			dockerCmd = append(dockerCmd, "-line-count")
		}
		if val, ok := scanConfig.Probes["wordCount"]; ok && val {
			dockerCmd = append(dockerCmd, "-word-count")
		}
		if val, ok := scanConfig.Probes["method"]; ok && val {
			dockerCmd = append(dockerCmd, "-method")
		}
		if val, ok := scanConfig.Probes["websocket"]; ok && val {
			dockerCmd = append(dockerCmd, "-websocket")
		}
		if val, ok := scanConfig.Probes["ip"]; ok && val {
			dockerCmd = append(dockerCmd, "-ip")
		}
		if val, ok := scanConfig.Probes["cname"]; ok && val {
			dockerCmd = append(dockerCmd, "-cname")
		}
		if val, ok := scanConfig.Probes["asn"]; ok && val {
			dockerCmd = append(dockerCmd, "-asn")
		}
		if val, ok := scanConfig.Probes["probe"]; ok && val {
			dockerCmd = append(dockerCmd, "-probe")
		}
	} else {
		dockerCmd = append(dockerCmd, "-status-code", "-title", "-tech-detect", "-server", "-content-length")
	}

	if scanConfig != nil {
		if scanConfig.Filters != nil {
			if val, ok := scanConfig.Filters["filterCode"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-fc", val)
			}
			if val, ok := scanConfig.Filters["filterLength"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-fl", val)
			}
			if val, ok := scanConfig.Filters["filterLineCount"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-flc", val)
			}
			if val, ok := scanConfig.Filters["filterWordCount"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-fwc", val)
			}
			if val, ok := scanConfig.Filters["filterString"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-fs", val)
			}
			if val, ok := scanConfig.Filters["filterRegex"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-fe", val)
			}
			if val, ok := scanConfig.Filters["filterCdn"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-fcdn", val)
			}
			if val, ok := scanConfig.Filters["filterResponseTime"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-frt", val)
			}
			if val, ok := scanConfig.Filters["filterCondition"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-fdc", val)
			}
			if val, ok := scanConfig.Filters["filterDuplicates"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-fd")
			}
		}

		if scanConfig.Matchers != nil {
			if val, ok := scanConfig.Matchers["matchLength"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-ml", val)
			}
			if val, ok := scanConfig.Matchers["matchLineCount"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-mlc", val)
			}
			if val, ok := scanConfig.Matchers["matchWordCount"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-mwc", val)
			}
			if val, ok := scanConfig.Matchers["matchString"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-ms", val)
			}
			if val, ok := scanConfig.Matchers["matchRegex"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-mr", val)
			}
			if val, ok := scanConfig.Matchers["matchCdn"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-mcdn", val)
			}
			if val, ok := scanConfig.Matchers["matchResponseTime"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-mrt", val)
			}
			if val, ok := scanConfig.Matchers["matchCondition"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-mdc", val)
			}
			if val, ok := scanConfig.Matchers["matchFavicon"]; ok && val != "" {
				dockerCmd = append(dockerCmd, "-mfc", val)
			}
		}

		if scanConfig.Misc != nil {
			if val, ok := scanConfig.Misc["followRedirects"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-follow-host-redirects")
			}
			if val, ok := scanConfig.Misc["maxRedirects"].(float64); ok && int(val) != 10 {
				dockerCmd = append(dockerCmd, "-max-redirects", fmt.Sprintf("%d", int(val)))
			}
			if val, ok := scanConfig.Misc["probeAllIps"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-probe-all-ips")
			}
			// These request every name in a certificate or a policy, in scope or not.
			tlsProbe, _ := scanConfig.Misc["tlsProbe"].(bool)
			cspProbe, _ := scanConfig.Misc["cspProbe"].(bool)
			if tlsProbe || cspProbe {
				defer noteOnRun("httpx", scanID, "The TLS and CSP probes were left off, because they request hosts without asking the scope.")
			}
			if val, ok := scanConfig.Misc["tlsGrab"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-tls-grab")
			}
			if val, ok := scanConfig.Misc["pipeline"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-pipeline")
			}
			if val, ok := scanConfig.Misc["http2"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-http2")
			}
			if val, ok := scanConfig.Misc["vhost"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-vhost")
			}
			if val, ok := scanConfig.Misc["noFallback"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-no-fallback")
			}
			if val, ok := scanConfig.Misc["noFallbackScheme"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-no-fallback-scheme")
			}
			if val, ok := scanConfig.Misc["maxHostError"].(float64); ok && int(val) != 30 {
				dockerCmd = append(dockerCmd, "-max-host-error", fmt.Sprintf("%d", int(val)))
			}
		}

		if scanConfig.Extractors != nil {
			if val, ok := scanConfig.Extractors["extractRegex"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-extract-regex", val)
			}
			if val, ok := scanConfig.Extractors["extractPreset"].(string); ok && val != "" {
				dockerCmd = append(dockerCmd, "-extract-preset", val)
			}
			if val, ok := scanConfig.Extractors["extractFqdn"].(bool); ok && val {
				dockerCmd = append(dockerCmd, "-extract-fqdn")
			}
		}

		if scanConfig.CustomHeaders != "" {
			for _, header := range strings.Split(scanConfig.CustomHeaders, "\n") {
				header = strings.TrimSpace(header)
				if header != "" {
					dockerCmd = append(dockerCmd, "-H", header)
				}
			}
		}

		if scanConfig.HttpProxy != "" {
			dockerCmd = append(dockerCmd, "-http-proxy", scanConfig.HttpProxy)
		}

		if scanConfig.Path != "" {
			dockerCmd = append(dockerCmd, "-path", scanConfig.Path)
		}

		if scanConfig.RequestMethods != "" {
			dockerCmd = append(dockerCmd, "-x", scanConfig.RequestMethods)
		}

		if scanConfig.Body != "" {
			dockerCmd = append(dockerCmd, "-body", scanConfig.Body)
		}
	}

	// httpx asks public DNS servers when it is not told otherwise. Those do not know the names of a private
	// network, and even a name they share with this computer was missed in one of six lookups.
	resolvers := containerDNS
	if scanConfig != nil && strings.TrimSpace(scanConfig.Resolvers) != "" {
		resolvers = strings.TrimSpace(scanConfig.Resolvers)
	}
	dockerCmd = append(dockerCmd, "-resolvers", resolvers, "-o", containerOutputFile)

	if ScanStopped(ctx, "httpx", scanID) {
		return
	}
	runCtx, runCancel := RunWithTimeLimit(ctx, ScanWallClockTimeout(60*time.Minute))
	defer runCancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, dockerCmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	log.Printf("[DEBUG] Running command: %s", MaskedCommand(cmd.Args))
	err = cmd.Run()
	stopWatch()
	execTime := time.Since(startTime).String()

	if err != nil {
		if ScanRunCancelled(ctx) {
			return
		}
		if sc, ok := ScanStopCauseOf(runCtx); ok && sc.By == "limit" {
			RecordScanStop(ctx, "httpx", scanID, sc)
			UpdateHttpxScanStatus(scanID, "cancelled", "", stderr.String(), MaskedCommand(cmd.Args), execTime)
			return
		}
		errMsg := toolErrorText(err, stderr.String())
		log.Printf("[ERROR] httpx scan failed for %s: %v\nStderr: %s", domain, err, errMsg)
		log.Printf("[DEBUG] Command stdout: %s", stdout.String())
		UpdateHttpxScanStatus(scanID, "error", "", errMsg, MaskedCommand(cmd.Args), execTime)
		return
	}
	log.Printf("[DEBUG] httpx scan completed successfully in %s", execTime)

	// Cancelled after httpx exited cleanly: do not write target_urls or mark other hosts no longer
	// live on behalf of a scan the operator stopped.
	if ScanStopped(ctx, "httpx", scanID) {
		return
	}

	// Read the output file directly from the isolated httpx container
	log.Printf("[DEBUG] Reading httpx container output file: %s", containerOutputFile)
	catCtx, catCancel := scanHousekeepingCtx(ctx)
	result, err := exec.CommandContext(catCtx, "docker", "exec", "ars0n-framework-v2-httpx-1", "cat", containerOutputFile).Output()
	catCancel()
	if err != nil {
		log.Printf("[ERROR] Failed to read output file: %v", err)
		UpdateHttpxScanStatus(scanID, "error", "", fmt.Sprintf("Failed to read output file: %v", err), MaskedCommand(cmd.Args), execTime)
		return
	}

	status, resultStr, notes := storeHttpxResults(context.Background(), scopeTargetID, domain, string(result), domainsToScan, ports, scanConfig)
	UpdateHttpxScanStatus(scanID, status, resultStr, strings.TrimSpace(notes+"\n"+stderr.String()), MaskedCommand(cmd.Args), execTime)
	if status == "success" || status == "completed" {
		if snapErr := RecordWebServersSnapshot(context.Background(), scopeTargetID, "Wildcard", time.Now().UTC()); snapErr != nil {
			log.Printf("[WARN] Failed to record Wildcard web_servers snapshot: %v", snapErr)
		}
	}
	log.Printf("[INFO] HTTPX scan completed in %s", execTime)
}

// storeHttpxResults saves what a finished httpx run found as the target's live web servers, and
// returns the scan's status, the result text later tools read, and what to say about the run.
func storeHttpxResults(ctx context.Context, scopeTargetID, domain, output string, hosts []string, ports []int, scanConfig *HttpxScanConfig) (status, result, notes string) {
	lines, results, outside := httpxLinesWithinDomain(output, domain)
	liveURLs := make([]string, 0, len(results))
	for _, httpxResult := range results {
		url, _ := httpxResult["url"].(string)
		liveURLs = append(liveURLs, url)
		if err := UpdateTargetURLFromHttpx(scopeTargetID, httpxResult); err != nil {
			log.Printf("[WARN] Failed to store URL %s: %v", url, err)
		}
	}
	log.Printf("[INFO] HTTPX scan complete - %d live URLs found and stored", len(liveURLs))

	var gone int64
	hidesServers := httpxConfigHidesServers(scanConfig)
	if !hidesServers {
		var err error
		if gone, err = markUnansweredTargetURLs(ctx, scopeTargetID, hosts, ports, liveURLs); err != nil {
			log.Printf("[WARN] Failed to mark old target URLs as no longer live: %v", err)
		}
	}

	status = "success"
	if len(lines) == 0 {
		status = "completed"
	}
	return status, strings.Join(lines, "\n"), httpxRunNotes(len(lines), outside, gone, hidesServers)
}

// UpdateHttpxScanStatus updates the status of a httpx scan in the database
func UpdateHttpxScanStatus(scanID, status, result, stderr, command, execTime string) {
	log.Printf("[INFO] Updating httpx scan status for %s to %s", scanID, status)
	query := `UPDATE httpx_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := SaveScanRow(query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update httpx scan status for %s: %v", scanID, err)
	}
}

// GetHttpxScanStatus retrieves the status of a httpx scan
func GetHttpxScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scanID"]
	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	var scan HttpxScanStatus
	query := `SELECT id, scan_id, domain, status, result, error, stdout, stderr, command, execution_time, created_at, scope_target_id, auto_scan_session_id 
		FROM httpx_scans WHERE scan_id = $1`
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
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	json.NewEncoder(w).Encode(scan)
}

// GetHttpxScansForScopeTarget retrieves all httpx scans for a scope target. A run of a large target has
// many megabytes of output, so the output fields are empty unless asked for with ?output=true, and
// result_count says how many servers a run found. GET /httpx/{scanID} has the output of one run.
func GetHttpxScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	output := `''`
	stdout, stderr := output, output
	if r.URL.Query().Get("output") == "true" {
		output, stdout, stderr = "result", "stdout", "stderr"
	}
	query := `SELECT id, scan_id, domain, status, ` + output + `, error, ` + stdout + `, ` + stderr + `, command, execution_time, created_at, scope_target_id, auto_scan_session_id,
		CARDINALITY(ARRAY_REMOVE(STRING_TO_ARRAY(COALESCE(result, ''), E'\n'), ''))
		FROM httpx_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(r.Context(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to query httpx scans: %v", err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans []map[string]interface{}
	for rows.Next() {
		var scan HttpxScanStatus
		var resultCount int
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
			&resultCount,
		)
		if err != nil {
			log.Printf("[ERROR] Failed to scan httpx row: %v", err)
			continue
		}

		// Convert to map to control JSON serialization
		scanMap := map[string]interface{}{
			"id":              scan.ID,
			"scan_id":         scan.ScanID,
			"domain":          scan.Domain,
			"status":          scan.Status,
			"result":          "", // Default empty string
			"result_count":    resultCount,
			"error":           nullStringToString(scan.Error),
			"stdout":          nullStringToString(scan.StdOut),
			"stderr":          nullStringToString(scan.StdErr),
			"command":         nullStringToString(scan.Command),
			"execution_time":  nullStringToString(scan.ExecTime),
			"created_at":      scan.CreatedAt,
			"scope_target_id": scan.ScopeTargetID,
		}

		// Only set result if it's not null and not empty
		if scan.Result.Valid && scan.Result.String != "" {
			scanMap["result"] = scan.Result.String
		}

		scans = append(scans, scanMap)
	}

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"scans": scans,
		"count": len(scans),
	}
	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Printf("[ERROR] Failed to encode response: %v", err)
	}
}

// gauResultURL is the address on one line of a stored GAU result. GAU writes JSON when asked to and
// plain addresses otherwise, and older results hold both.
func gauResultURL(line string) string {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
		return line
	}
	var parsed struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		return ""
	}
	return parsed.URL
}

// CollectSubdomainsWithSources reads the newest finished run of every subdomain discovery tool
// (including empty completed runs and newest finished custom tools) without writing anything.
// Returns subdomain -> sorted list of ALL tools that found it, latestToolAt, per-tool found sets,
// and per-tool latest finished timestamps.
func CollectSubdomainsWithSources(
	ctx context.Context,
	q domainSourceQuerier,
	scopeTargetID string,
) (map[string][]string, time.Time, map[string]map[string]bool, map[string]time.Time, error) {
	var baseDomain string
	bRows, err := q.Query(ctx, `
		SELECT TRIM(LEADING '*.' FROM scope_target)
		FROM scope_targets
		WHERE id = $1`, scopeTargetID)
	if err != nil {
		return nil, time.Time{}, nil, nil, fmt.Errorf("failed to get base domain: %w", err)
	}
	if bRows.Next() {
		err = bRows.Scan(&baseDomain)
	} else {
		err = pgx.ErrNoRows
	}
	bRows.Close()
	if err != nil {
		return nil, time.Time{}, nil, nil, fmt.Errorf("failed to get base domain: %w", err)
	}
	baseDomain = strings.ToLower(strings.TrimSpace(baseDomain))

	sourcesBySub := make(map[string]map[string]bool)
	perTool := make(map[string]map[string]bool)
	toolRunAt := make(map[string]time.Time)
	var latestToolAt time.Time

	recordRunAt := func(tool string, at time.Time) {
		if at.IsZero() {
			return
		}
		at = at.UTC()
		if prev, ok := toolRunAt[tool]; !ok || at.After(prev) {
			toolRunAt[tool] = at
		}
		if at.After(latestToolAt) {
			latestToolAt = at
		}
	}
	addSub := func(tool, sub string) {
		sub = strings.ToLower(strings.TrimSpace(sub))
		if sub == "" || !hostWithinDomain(sub, baseDomain) {
			return
		}
		if sourcesBySub[sub] == nil {
			sourcesBySub[sub] = make(map[string]bool)
		}
		sourcesBySub[sub][tool] = true
		if perTool[tool] == nil {
			perTool[tool] = make(map[string]bool)
		}
		perTool[tool][sub] = true
	}

	// 1. Amass: newest finished scan ('success' or 'completed'), even if it found 0 subdomains.
	var amassScanID string
	var amassAt *time.Time
	aMetaRows, aMetaErr := q.Query(ctx, `
		SELECT scan_id::text, COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
		FROM amass_scans
		WHERE scope_target_id = $1
		  AND status IN ('success', 'completed')
		ORDER BY created_at DESC, scan_id DESC
		LIMIT 1`, scopeTargetID)
	if aMetaErr == nil {
		if aMetaRows.Next() {
			_ = aMetaRows.Scan(&amassScanID, &amassAt)
		}
		aMetaRows.Close()
	}
	if amassScanID != "" {
		if amassAt != nil {
			recordRunAt("amass", *amassAt)
		}
		amassRows, err := q.Query(ctx, `SELECT subdomain FROM subdomains WHERE scan_id = $1::uuid`, amassScanID)
		if err != nil && err != pgx.ErrNoRows {
			log.Printf("[ERROR] Failed to get Amass subdomains: %v", err)
		} else if err == nil {
			for amassRows.Next() {
				var subdomain string
				if amassRows.Scan(&subdomain) == nil {
					addSub("amass", subdomain)
				}
			}
			amassRows.Close()
		}
	}

	// 2. All other built-in subdomain tools: take the newest finished run ('success' or 'completed'),
	// even when result is empty or NULL, so an empty newest run does not fall back to an older run.
	queries := []struct {
		query string
		table string
	}{
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM sublist3r_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "sublist3r",
		},
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM assetfinder_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "assetfinder",
		},
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM ctl_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "ctl",
		},
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM subfinder_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "subfinder",
		},
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM gau_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "gau",
		},
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM shuffledns_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "shuffledns",
		},
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM shufflednscustom_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "shuffledns_custom",
		},
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM gospider_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "gospider",
		},
		{
			query: `
				SELECT COALESCE(result, ''), COALESCE(finished_at, created_at AT TIME ZONE 'UTC')
				FROM subdomainizer_scans
				WHERE scope_target_id = $1
					AND status IN ('success', 'completed')
				ORDER BY created_at DESC, scan_id DESC
				LIMIT 1`,
			table: "subdomainizer",
		},
	}

	for _, tq := range queries {
		rows, qerr := q.Query(ctx, tq.query, scopeTargetID)
		if qerr != nil {
			log.Printf("[ERROR] Failed to get results from %s: %v", tq.table, qerr)
			continue
		}
		var result string
		var runAt *time.Time
		foundRow := false
		if rows.Next() {
			if rows.Scan(&result, &runAt) == nil {
				foundRow = true
			}
		}
		rows.Close()
		if !foundRow {
			continue
		}
		if runAt != nil {
			recordRunAt(tq.table, *runAt)
		}
		if result == "" {
			continue
		}
		if tq.table == "gau" {
			for _, line := range strings.Split(result, "\n") {
				if line == "" {
					continue
				}
				gauURL := gauResultURL(line)
				if gauURL == "" {
					continue
				}
				parsedURL, perr := url.Parse(gauURL)
				if perr != nil {
					continue
				}
				addSub(tq.table, parsedURL.Hostname())
			}
		} else {
			for _, line := range strings.Split(result, "\n") {
				addSub(tq.table, line)
			}
		}
	}

	// 3. Newest finished custom tool runs per tool_slug with gives = 'subdomains'.
	// Query runs first so even a 0-item run records its toolRunAt timestamp.
	customRunRows, crErr := q.Query(ctx, `
		SELECT DISTINCT ON (tool_slug) scan_id::text, tool_slug, COALESCE(finished_at, created_at)
		FROM custom_tool_runs
		WHERE scope_target_id = $1::uuid
		  AND gives = 'subdomains'
		  AND status IN ('success', 'partial')
		ORDER BY tool_slug, created_at DESC, scan_id DESC`, scopeTargetID)
	if crErr == nil {
		type crInfo struct {
			scanID string
			slug   string
		}
		var runs []crInfo
		for customRunRows.Next() {
			var scanID, slug string
			var createdAt time.Time
			if customRunRows.Scan(&scanID, &slug, &createdAt) == nil {
				recordRunAt("own:"+slug, createdAt)
				runs = append(runs, crInfo{scanID: scanID, slug: slug})
			}
		}
		customRunRows.Close()
		if len(runs) > 0 {
			scanIDs := make([]string, len(runs))
			slugByScan := make(map[string]string, len(runs))
			for i, r := range runs {
				scanIDs[i] = r.scanID
				slugByScan[r.scanID] = "own:" + r.slug
			}
			itemRows, iErr := q.Query(ctx, `
				SELECT scan_id::text, value
				FROM custom_tool_items
				WHERE scan_id = ANY($1::uuid[])`, scanIDs)
			if iErr == nil {
				for itemRows.Next() {
					var sid, val string
					if itemRows.Scan(&sid, &val) == nil {
						addSub(slugByScan[sid], val)
					}
				}
				itemRows.Close()
			}
		}
	}

	out := make(map[string][]string, len(sourcesBySub))
	for sub, set := range sourcesBySub {
		srcs := make([]string, 0, len(set))
		for s := range set {
			srcs = append(srcs, s)
		}
		sort.Strings(srcs)
		out[sub] = srcs
	}
	return out, latestToolAt, perTool, toolRunAt, nil
}

// ConsolidateSubdomains consolidates subdomains from the newest finished run of each source
// and records an asset snapshot in the same transaction.
func ConsolidateSubdomains(scopeTargetID string) ([]string, error) {
	log.Printf("[INFO] Starting consolidation for scope target ID: %s", scopeTargetID)
	ctx := context.Background()

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %v", err)
	}
	defer tx.Rollback(ctx)

	sourcesBySub, latestToolAt, _, _, err := CollectSubdomainsWithSources(ctx, tx, scopeTargetID)
	if err != nil {
		return nil, err
	}

	consolidatedSubdomains := make([]string, 0, len(sourcesBySub))
	snapEntries := make([]AssetSnapshotEntry, 0, len(sourcesBySub))
	for subdomain, srcs := range sourcesBySub {
		consolidatedSubdomains = append(consolidatedSubdomains, subdomain)
		snapEntries = append(snapEntries, AssetSnapshotEntry{
			Item:    subdomain,
			Label:   subdomain,
			FoundBy: srcs,
		})
	}
	sort.Strings(consolidatedSubdomains)
	log.Printf("[INFO] Total unique subdomains found: %d", len(consolidatedSubdomains))

	_, err = tx.Exec(ctx, `DELETE FROM consolidated_subdomains WHERE scope_target_id = $1`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to delete old consolidated subdomains: %v", err)
	}

	_, err = tx.Exec(ctx,
		`INSERT INTO consolidated_subdomains (scope_target_id, subdomain)
		SELECT $1, name FROM unnest($2::text[]) AS name
		ON CONFLICT (scope_target_id, subdomain) DO NOTHING`,
		scopeTargetID, consolidatedSubdomains)
	if err != nil {
		return nil, fmt.Errorf("failed to insert consolidated subdomains: %v", err)
	}

	if _, _, err := RecordAssetSnapshotTx(ctx, tx, scopeTargetID, AssetKindSubdomains, snapEntries, time.Now().UTC(), latestToolAt); err != nil {
		return nil, fmt.Errorf("failed to record subdomains snapshot: %v", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %v", err)
	}
	RecordServerStepDone(ctx, scopeTargetID, "wildcard/consolidate-round-1/consolidate")

	return consolidatedSubdomains, nil
}

// HandleConsolidateSubdomains handles the HTTP request to consolidate subdomains
func HandleConsolidateSubdomains(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	consolidatedSubdomains, err := ConsolidateSubdomains(scopeTargetID)
	if err != nil {
		http.Error(w, "Failed to consolidate subdomains", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":      len(consolidatedSubdomains),
		"subdomains": consolidatedSubdomains,
	})
}

// GetConsolidatedSubdomains retrieves consolidated subdomains for a scope target
func GetConsolidatedSubdomains(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	query := `SELECT subdomain FROM consolidated_subdomains WHERE scope_target_id = $1 ORDER BY subdomain ASC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		http.Error(w, "Failed to get consolidated subdomains", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var subdomains []string
	for rows.Next() {
		var subdomain string
		if err := rows.Scan(&subdomain); err != nil {
			continue
		}
		subdomains = append(subdomains, subdomain)
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":      len(subdomains),
		"subdomains": subdomains,
	})
}

// UpdateTargetURLFromHttpx updates target URL information from httpx scan results
func getIntFromInterface(val interface{}) int {
	if val == nil {
		return 0
	}
	switch v := val.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
		return 0
	default:
		return 0
	}
}

func getStringFromInterface(val interface{}) string {
	if val == nil {
		return ""
	}
	if str, ok := val.(string); ok {
		return str
	}
	return fmt.Sprintf("%v", val)
}

func UpdateTargetURLFromHttpx(scopeTargetID string, httpxData map[string]interface{}) error {
	url, ok := httpxData["url"].(string)
	if !ok || url == "" {
		return fmt.Errorf("invalid or missing URL in httpx data")
	}

	url = NormalizeURL(url)

	statusCode := getIntFromInterface(httpxData["status_code"])
	title := getStringFromInterface(httpxData["title"])
	webServer := getStringFromInterface(httpxData["webserver"])
	contentLength := getIntFromInterface(httpxData["content_length"])

	var technologies []string
	if techInterface, ok := httpxData["tech"].([]interface{}); ok {
		for _, tech := range techInterface {
			if techStr, ok := tech.(string); ok {
				technologies = append(technologies, techStr)
			}
		}
	}

	// Create findings_json array from technologies
	findingsJSON := make([]map[string]interface{}, 0)
	for _, tech := range technologies {
		finding := map[string]interface{}{
			"type":        "technology",
			"name":        tech,
			"description": fmt.Sprintf("Technology detected: %s", tech),
			"severity":    "info",
		}
		findingsJSON = append(findingsJSON, finding)
	}
	findingsJSONBytes, err := json.Marshal(findingsJSON)
	if err != nil {
		log.Printf("[WARN] Failed to marshal findings JSON: %v", err)
		findingsJSONBytes = []byte("[]")
	}

	// Check if target URL exists for this scope target and update accordingly
	var existingID string
	var isNoLongerLive bool
	err = dbPool.QueryRow(context.Background(),
		`SELECT id, no_longer_live FROM target_urls WHERE url = $1 AND scope_target_id = $2`,
		url, scopeTargetID).Scan(&existingID, &isNoLongerLive)

	if err == pgx.ErrNoRows {
		// Compute an initial server-side ROI score immediately on insert (instead of hardcoded 50).
		initialScore := CalculateROIScore(ROITargetInput{
			URL:          url,
			StatusCode:   statusCode,
			Title:        title,
			WebServer:    webServer,
			Technologies: technologies,
		})
		// Insert new target URL
		_, err = dbPool.Exec(context.Background(),
			`INSERT INTO target_urls (
				url, status_code, title, web_server, technologies, 
				content_length, scope_target_id, newly_discovered, no_longer_live,
				findings_json, roi_score
			) VALUES ($1, $2, $3, $4, $5::text[], $6, $7, true, false, $8::jsonb, $9)`,
			url,
			statusCode,
			title,
			webServer,
			technologies,
			contentLength,
			scopeTargetID,
			findingsJSONBytes,
			initialScore)

		if err == nil {
			log.Printf("[STATUS_CODE] URL: %s | Status: %d | ROI: %d | Inserted from HTTPX", url, statusCode, initialScore)
		}
	} else if err == nil {
		// Update existing target URL. The findings Metadata stored stay; only the technology entries of
		// an earlier httpx run are replaced.
		updateQuery := `UPDATE target_urls SET 
			status_code = $1,
			title = $2,
			web_server = $3,
			technologies = $4::text[],
			content_length = $5,
			no_longer_live = false,
			newly_discovered = $6,
			updated_at = NOW(),
			findings_json = COALESCE((
				SELECT jsonb_agg(finding) FROM jsonb_array_elements(
					CASE WHEN jsonb_typeof(findings_json) = 'array' THEN findings_json ELSE '[]'::jsonb END) AS finding
				 WHERE finding ? 'template-id' OR finding->>'type' IS DISTINCT FROM 'technology'
			), '[]'::jsonb) || $7::jsonb
		WHERE id = $8`

		_, err = dbPool.Exec(context.Background(),
			updateQuery,
			statusCode,
			title,
			webServer,
			technologies,
			contentLength,
			isNoLongerLive, // If previously marked as no longer live, mark as newly discovered
			findingsJSONBytes,
			existingID)

		if err == nil {
			if newScore, rerr := CalculateAndPersistROIScore(context.Background(), existingID); rerr == nil {
				log.Printf("[STATUS_CODE] URL: %s | Status: %d | ROI: %d | Updated from HTTPX", url, statusCode, newScore)
			} else {
				log.Printf("[STATUS_CODE] URL: %s | Status: %d | Updated from HTTPX", url, statusCode)
			}
		}
	} else {
		return err
	}

	if err != nil && err != pgx.ErrNoRows {
		return err
	}

	return nil
}

// GetTargetURLsForScopeTarget retrieves all target URLs for a scope target
// parseTargetURLPagination reads optional ?limit / ?offset query params and returns a SQL
// suffix (LIMIT/OFFSET on $2/$3) plus the matching positional args. With no/invalid limit it
// returns an empty suffix and nil args, preserving the original "return all rows" behavior.
// limit is capped at 1000 (audit §1.3).
func parseTargetURLPagination(r *http.Request) (string, []interface{}) {
	limitStr := r.URL.Query().Get("limit")
	if limitStr == "" {
		return "", nil
	}
	limit, err := strconv.Atoi(limitStr)
	if err != nil || limit <= 0 {
		return "", nil
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := 0
	if o, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && o > 0 {
		offset = o
	}
	return " LIMIT $2 OFFSET $3", []interface{}{limit, offset}
}

// getLeanTargetURLsForScopeTarget returns target URLs WITHOUT the heavy blob columns
// (http_response, screenshot, http_response_headers, findings_json, katana_results,
// ffuf_results, dns_*_records). It substitutes a boolean has_screenshot so the UI can show a
// thumbnail link and fetch the actual screenshot / full detail per-row on demand (G1.2).
// This is the list payload for the perf-sensitive screens (audit §1.2). args[0] is the
// scope_target_id; any further args are the LIMIT/OFFSET values from parseTargetURLPagination.
func getLeanTargetURLsForScopeTarget(ctx context.Context, w http.ResponseWriter, pagination string, args []interface{}) {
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
			has_deprecated_tls,
			has_expired_ssl,
			has_mismatched_ssl,
			has_revoked_ssl,
			has_self_signed_ssl,
			has_untrusted_root_ssl,
			roi_score,
			created_at,
			COALESCE(no_longer_live, false),
			COALESCE(newly_discovered, false),
			(EXISTS (SELECT 1 FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id) OR (screenshot IS NOT NULL AND screenshot != '')) AS has_screenshot
		FROM target_urls
		WHERE scope_target_id = $1
		ORDER BY roi_score DESC, created_at DESC, id` + pagination

	rows, err := dbPool.Query(ctx, query, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to get lean target URLs: %v", err)
		http.Error(w, "Failed to get target URLs", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	targetURLs := make([]map[string]interface{}, 0)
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
			hasDeprecatedTLS    bool
			hasExpiredSSL       bool
			hasMismatchedSSL    bool
			hasRevokedSSL       bool
			hasSelfSignedSSL    bool
			hasUntrustedRootSSL bool
			roiScore            float64
			createdAt           time.Time
			noLongerLive        bool
			newlyDiscovered     bool
			hasScreenshot       bool
		)
		if err := rows.Scan(
			&id,
			&url,
			&scopeTargetID,
			&statusCode,
			&title,
			&webServer,
			&technologies,
			&contentLength,
			&hasDeprecatedTLS,
			&hasExpiredSSL,
			&hasMismatchedSSL,
			&hasRevokedSSL,
			&hasSelfSignedSSL,
			&hasUntrustedRootSSL,
			&roiScore,
			&createdAt,
			&noLongerLive,
			&newlyDiscovered,
			&hasScreenshot,
		); err != nil {
			log.Printf("[ERROR] Failed to scan lean target URL row: %v", err)
			continue
		}

		targetURLs = append(targetURLs, map[string]interface{}{
			"id":                     id,
			"url":                    url,
			"scope_target_id":        scopeTargetID,
			"status_code":            nullIntToInt(statusCode),
			"title":                  nullStringToString(title),
			"web_server":             nullStringToString(webServer),
			"technologies":           technologies,
			"content_length":         nullIntToInt(contentLength),
			"has_deprecated_tls":     hasDeprecatedTLS,
			"has_expired_ssl":        hasExpiredSSL,
			"has_mismatched_ssl":     hasMismatchedSSL,
			"has_revoked_ssl":        hasRevokedSSL,
			"has_self_signed_ssl":    hasSelfSignedSSL,
			"has_untrusted_root_ssl": hasUntrustedRootSSL,
			"roi_score":              roiScore,
			"created_at":             createdAt.Format(time.RFC3339),
			"has_screenshot":         hasScreenshot,
			"no_longer_live":         noLongerLive,
			"newly_discovered":       newlyDiscovered,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	addClues(ctx, targetURLs)
	json.NewEncoder(w).Encode(targetURLs)
}

func GetTargetURLsForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// G1.1: optional lean projection (only what a list shows) + pagination. The default is all rows.
	pagination, extraArgs := parseTargetURLPagination(r)
	args := append([]interface{}{scopeTargetID}, extraArgs...)
	if r.URL.Query().Get("lean") == "true" {
		getLeanTargetURLsForScopeTarget(r.Context(), w, pagination, args)
		return
	}

	// The two heaviest fields are empty unless asked for: with them, the list of a large target is
	// hundreds of megabytes, which a browser cannot read. `?screenshot=true` adds the base64
	// screenshot (screens load it one by one from GET /target-urls/{id}/screenshot instead) and
	// `?response=true` adds the page body. has_screenshot says whether there is an image to request.
	screenshotExpr := "''"
	if r.URL.Query().Get("screenshot") == "true" {
		screenshotExpr = "COALESCE((SELECT encode(s.data, 'base64') FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id), screenshot, '')"
	}
	responseExpr := "''"
	if r.URL.Query().Get("response") == "true" {
		responseExpr = "http_response"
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
			` + responseExpr + ` AS http_response,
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
			COALESCE(no_longer_live, false),
			COALESCE(newly_discovered, false),
			` + screenshotExpr + ` AS screenshot,
			(EXISTS (SELECT 1 FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id) OR (screenshot IS NOT NULL AND screenshot != '')) AS has_screenshot
		FROM target_urls
		WHERE scope_target_id = $1
		ORDER BY roi_score DESC, created_at DESC, id` + pagination

	rows, err := dbPool.Query(r.Context(), query, args...)
	if err != nil {
		log.Printf("[ERROR] Failed to get target URLs: %v", err)
		http.Error(w, "Failed to get target URLs", http.StatusInternalServerError)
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
			noLongerLive        bool
			newlyDiscovered     bool
			screenshot          sql.NullString
			hasScreenshot       bool
		)

		err := rows.Scan(
			&id,
			&url,
			&scopeTargetID,
			&statusCode,
			&title,
			&webServer,
			&technologies,
			&contentLength,
			&findingsJSON,
			&katanaResults,
			&ffufResults,
			&httpResponse,
			&httpResponseHeaders,
			&hasDeprecatedTLS,
			&hasExpiredSSL,
			&hasMismatchedSSL,
			&hasRevokedSSL,
			&hasSelfSignedSSL,
			&hasUntrustedRootSSL,
			&dnsARecords,
			&dnsAAAARecords,
			&dnsCNAMERecords,
			&dnsMXRecords,
			&dnsTXTRecords,
			&dnsNSRecords,
			&dnsPTRRecords,
			&dnsSRVRecords,
			&roiScore,
			&createdAt,
			&noLongerLive,
			&newlyDiscovered,
			&screenshot,
			&hasScreenshot,
		)
		if err != nil {
			log.Printf("[ERROR] Failed to scan row: %v", err)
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
			"no_longer_live":         noLongerLive,
			"newly_discovered":       newlyDiscovered,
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

// GetTargetURLByID returns a single target URL with ALL fields, including the heavy blobs
// (http_response, screenshot, http_response_headers, findings_json, katana/ffuf, dns_*).
// The lean list (G1.1) omits these; the UI fetches a row's detail on demand here (audit §1.4).
func GetTargetURLByID(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]
	if id == "" {
		http.Error(w, "Target URL ID is required", http.StatusBadRequest)
		return
	}

	query := `
		SELECT
			id, url, scope_target_id, status_code, title, web_server, technologies,
			content_length, findings_json, katana_results, ffuf_results, http_response,
			http_response_headers, has_deprecated_tls, has_expired_ssl, has_mismatched_ssl,
			has_revoked_ssl, has_self_signed_ssl, has_untrusted_root_ssl, dns_a_records,
			dns_aaaa_records, dns_cname_records, dns_mx_records, dns_txt_records,
			dns_ns_records, dns_ptr_records, dns_srv_records, roi_score, created_at,
			COALESCE((SELECT encode(s.data, 'base64') FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id), screenshot, '') AS screenshot
		FROM target_urls
		WHERE id = $1`

	var (
		urlID               string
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
	)

	err := dbPool.QueryRow(r.Context(), query, id).Scan(
		&urlID, &url, &scopeTargetID, &statusCode, &title, &webServer, &technologies,
		&contentLength, &findingsJSON, &katanaResults, &ffufResults, &httpResponse,
		&httpResponseHeaders, &hasDeprecatedTLS, &hasExpiredSSL, &hasMismatchedSSL,
		&hasRevokedSSL, &hasSelfSignedSSL, &hasUntrustedRootSSL, &dnsARecords,
		&dnsAAAARecords, &dnsCNAMERecords, &dnsMXRecords, &dnsTXTRecords,
		&dnsNSRecords, &dnsPTRRecords, &dnsSRVRecords, &roiScore, &createdAt, &screenshot,
	)
	if err == pgx.ErrNoRows {
		http.Error(w, "Target URL not found", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[ERROR] Failed to get target URL %s: %v", id, err)
		http.Error(w, "Failed to get target URL", http.StatusInternalServerError)
		return
	}

	targetURL := map[string]interface{}{
		"id":                     urlID,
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
	}

	w.Header().Set("Content-Type", "application/json")
	addClues(r.Context(), []map[string]interface{}{targetURL})
	json.NewEncoder(w).Encode(targetURL)
}

// GetTargetURLScreenshot serves a single target URL's screenshot as raw binary bytes
// directly from target_url_screenshots (BYTEA), with fallback to legacy target_urls.screenshot base64.
func GetTargetURLScreenshot(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]
	if id == "" {
		http.Error(w, "Target URL ID is required", http.StatusBadRequest)
		return
	}

	var contentType string
	var imgData []byte
	err := dbPool.QueryRow(r.Context(),
		`SELECT content_type, data FROM target_url_screenshots WHERE target_url_id = $1`, id).Scan(&contentType, &imgData)
	if err == nil && len(imgData) > 0 {
		if strings.TrimSpace(contentType) == "" {
			contentType = "image/png"
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "private, max-age=300")
		w.Write(imgData)
		return
	}
	if err != nil && err != pgx.ErrNoRows {
		log.Printf("[ERROR] Failed to query target_url_screenshots for %s: %v", id, err)
		http.Error(w, "Failed to get screenshot", http.StatusInternalServerError)
		return
	}

	// Fallback for any legacy row not yet migrated out of target_urls.screenshot.
	var screenshot sql.NullString
	err = dbPool.QueryRow(r.Context(),
		`SELECT screenshot FROM target_urls WHERE id = $1`, id).Scan(&screenshot)
	if err == pgx.ErrNoRows {
		http.Error(w, "Target URL not found", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[ERROR] Failed to get screenshot for target URL %s: %v", id, err)
		http.Error(w, "Failed to get screenshot", http.StatusInternalServerError)
		return
	}
	if !screenshot.Valid || screenshot.String == "" {
		http.Error(w, "No screenshot for this target URL", http.StatusNotFound)
		return
	}

	// Stored as raw base64; strip a data-URI prefix if one is present.
	b64 := screenshot.String
	if idx := strings.Index(b64, "base64,"); idx != -1 {
		b64 = b64[idx+len("base64,"):]
	}
	imgData, err = base64.StdEncoding.DecodeString(b64)
	if err != nil {
		log.Printf("[ERROR] Failed to decode screenshot for target URL %s: %v", id, err)
		http.Error(w, "Invalid screenshot data", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Write(imgData)
}

// UpdateTargetURLROIScore updates the ROI score for a target URL
func UpdateTargetURLROIScore(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	targetID := vars["id"]
	if targetID == "" {
		http.Error(w, "Target URL ID is required", http.StatusBadRequest)
		return
	}

	var payload struct {
		ROIScore int `json:"roi_score"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	query := `UPDATE target_urls SET roi_score = $1 WHERE id = $2`
	result, err := dbPool.Exec(context.Background(), query, payload.ROIScore, targetID)
	if err != nil {
		log.Printf("[ERROR] Failed to update ROI score: %v", err)
		http.Error(w, "Failed to update ROI score", http.StatusInternalServerError)
		return
	}
	if result.RowsAffected() == 0 {
		writeJSONError(w, http.StatusNotFound, "unknown_target_url", "There is no target URL with this id.")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"id": targetID, "roi_score": payload.ROIScore})
}

type domainSourceQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// companyDomainEntry reads one item of a scan's "domains" list, which is a plain name for some
// tools and an object for others.
func companyDomainEntry(entry interface{}) string {
	switch v := entry.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]interface{}:
		for _, key := range []string{"domain", "hostname", "name"} {
			if s, ok := v[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func plainCompanyDomain(value string) []string { return []string{value} }

func companyDomainLines(value string) []string { return strings.Split(value, "\n") }

func companyDomainsInJSON(value string) []string {
	var result struct {
		Domains []interface{} `json:"domains"`
	}
	if json.Unmarshal([]byte(value), &result) != nil {
		return nil
	}
	domains := make([]string, 0, len(result.Domains))
	for _, entry := range result.Domains {
		domains = append(domains, companyDomainEntry(entry))
	}
	return domains
}

// companyDomainSources lists where root domains come from. When several hold the same domain, the
// first one here is named as its source.
var companyDomainSources = []struct {
	name  string
	query string
	read  func(string) []string
	// byHand is set if a person added the domains.
	byHand bool
}{
	{"google_dorking", `SELECT domain FROM google_dorking_domains WHERE scope_target_id = $1`, plainCompanyDomain, true},
	{"reverse_whois", `SELECT domain FROM reverse_whois_domains WHERE scope_target_id = $1`, plainCompanyDomain, true},
	{"ctl_company", newestCompanyResultQuery("ctl_company_scans"), companyDomainLines, false},
	{"securitytrails_company", newestCompanyResultQuery("securitytrails_company_scans"), companyDomainsInJSON, false},
	{"censys_company", newestCompanyResultQuery("censys_company_scans"), companyDomainsInJSON, false},
	{"github_recon", newestCompanyResultQuery("github_recon_scans"), companyDomainsInJSON, false},
	{"shodan_company", newestCompanyResultQuery("shodan_company_scans"), companyDomainsInJSON, false},
	{"live_web_servers", `SELECT DISTINCT lws.url
		FROM live_web_servers lws
		JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
		WHERE ips.scope_target_id = $1 AND ` + LatestIPPortScanFilter("ips") + `
		AND (lws.url IS NOT NULL AND lws.url != '')`, plainCompanyDomain, false},
}

func newestCompanyResultQuery(table string) string {
	return `SELECT COALESCE(result, '') FROM ` + table + `
		WHERE scope_target_id = $1 AND status IN ('success', 'completed')
		ORDER BY created_at DESC, scan_id DESC LIMIT 1`
}

// CollectCompanyRootDomainsWithSources reads every root-domain source used by
// ConsolidateCompanyDomains and records EVERY source that found each root domain (not just the
// first), along with the latest finished tool timestamp and per-tool run timestamps.
func CollectCompanyRootDomainsWithSources(
	ctx context.Context,
	q domainSourceQuerier,
	scopeTargetID string,
) (map[string][]string, time.Time, map[string]time.Time, error) {
	firstOrder := make(map[string][]string)
	seenSrc := make(map[string]map[string]bool)
	toolRunAt := make(map[string]time.Time)
	var latestToolAt time.Time

	recordRunAt := func(tool string, at time.Time) {
		if at.IsZero() {
			return
		}
		at = at.UTC()
		if prev, ok := toolRunAt[tool]; !ok || at.After(prev) {
			toolRunAt[tool] = at
		}
		if at.After(latestToolAt) {
			latestToolAt = at
		}
	}
	addDomain := func(domain, src string) {
		if domain == "" || src == "" {
			return
		}
		if seenSrc[domain] == nil {
			seenSrc[domain] = make(map[string]bool)
		}
		if !seenSrc[domain][src] {
			seenSrc[domain][src] = true
			firstOrder[domain] = append(firstOrder[domain], src)
		}
	}

	for _, source := range companyDomainSources {
		rows, err := q.Query(ctx, source.query, scopeTargetID)
		if err != nil {
			return nil, time.Time{}, nil, fmt.Errorf("read the %s domains: %w", source.name, err)
		}
		values, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, time.Time{}, nil, fmt.Errorf("read the %s domains: %w", source.name, err)
		}
		for _, value := range values {
			for _, raw := range source.read(value) {
				domain := companyRootDomainOf(raw, source.byHand)
				if domain == "" {
					continue
				}
				addDomain(domain, source.name)
			}
		}
	}

	// Collect latest finished timestamps for each company root-domain tool table.
	scanTimeQueries := []struct {
		tool  string
		query string
	}{
		{"ctl_company", `SELECT MAX(COALESCE(finished_at, created_at AT TIME ZONE 'UTC')) FROM ctl_company_scans WHERE scope_target_id = $1 AND status IN ('success', 'completed')`},
		{"securitytrails_company", `SELECT MAX(COALESCE(finished_at, created_at AT TIME ZONE 'UTC')) FROM securitytrails_company_scans WHERE scope_target_id = $1 AND status IN ('success', 'completed')`},
		{"censys_company", `SELECT MAX(COALESCE(finished_at, created_at AT TIME ZONE 'UTC')) FROM censys_company_scans WHERE scope_target_id = $1 AND status IN ('success', 'completed')`},
		{"github_recon", `SELECT MAX(COALESCE(finished_at, created_at AT TIME ZONE 'UTC')) FROM github_recon_scans WHERE scope_target_id = $1 AND status IN ('success', 'completed')`},
		{"shodan_company", `SELECT MAX(COALESCE(finished_at, created_at AT TIME ZONE 'UTC')) FROM shodan_company_scans WHERE scope_target_id = $1 AND status IN ('success', 'completed')`},
		{"live_web_servers", `SELECT MAX(COALESCE(finished_at, created_at AT TIME ZONE 'UTC')) FROM ip_port_scans WHERE scope_target_id = $1 AND status IN ('success', 'completed')`},
		{"google_dorking", `SELECT MAX(created_at AT TIME ZONE 'UTC') FROM google_dorking_domains WHERE scope_target_id = $1`},
		{"reverse_whois", `SELECT MAX(created_at AT TIME ZONE 'UTC') FROM reverse_whois_domains WHERE scope_target_id = $1`},
	}
	for _, stq := range scanTimeQueries {
		tRows, terr := q.Query(ctx, stq.query, scopeTargetID)
		if terr == nil {
			if tRows.Next() {
				var ts *time.Time
				if tRows.Scan(&ts) == nil && ts != nil {
					recordRunAt(stq.tool, *ts)
				}
			}
			tRows.Close()
		}
	}

	// Include newest finished custom tool runs per tool_slug with gives = 'root_domains'.
	customRunRows, crErr := q.Query(ctx, `
		SELECT DISTINCT ON (tool_slug) scan_id::text, tool_slug, COALESCE(finished_at, created_at)
		FROM custom_tool_runs
		WHERE scope_target_id = $1::uuid
		  AND gives = 'root_domains'
		  AND status IN ('success', 'partial')
		ORDER BY tool_slug, created_at DESC, scan_id DESC`, scopeTargetID)
	if crErr == nil {
		type crInfo struct {
			scanID string
			slug   string
		}
		var runs []crInfo
		for customRunRows.Next() {
			var scanID, slug string
			var createdAt time.Time
			if customRunRows.Scan(&scanID, &slug, &createdAt) == nil {
				recordRunAt("own:"+slug, createdAt)
				runs = append(runs, crInfo{scanID: scanID, slug: slug})
			}
		}
		customRunRows.Close()
		if len(runs) > 0 {
			scanIDs := make([]string, len(runs))
			slugByScan := make(map[string]string, len(runs))
			for i, r := range runs {
				scanIDs[i] = r.scanID
				slugByScan[r.scanID] = "own:" + r.slug
			}
			itemRows, iErr := q.Query(ctx, `
				SELECT scan_id::text, value
				FROM custom_tool_items
				WHERE scan_id = ANY($1::uuid[])`, scanIDs)
			if iErr == nil {
				for itemRows.Next() {
					var sid, rawDom string
					if itemRows.Scan(&sid, &rawDom) == nil {
						domain := companyRootDomainOf(rawDom, false)
						if domain != "" {
							addDomain(domain, slugByScan[sid])
						}
					}
				}
				itemRows.Close()
			}
		}
	}

	return firstOrder, latestToolAt, toolRunAt, nil
}

// CollectCompanyRootDomains reads every root-domain source used by ConsolidateCompanyDomains.
// Both Consolidate and GET /scopetarget/{id}/data call this function so the step lock and the
// Consolidate button can never disagree.
func CollectCompanyRootDomains(ctx context.Context, q domainSourceQuerier, scopeTargetID string) (map[string]string, error) {
	allSources, _, _, err := CollectCompanyRootDomainsWithSources(ctx, q, scopeTargetID)
	if err != nil {
		return nil, err
	}
	domainMap := make(map[string]string, len(allSources))
	for domain, srcs := range allSources {
		if len(srcs) > 0 {
			domainMap[domain] = srcs[0]
		}
	}
	return domainMap, nil
}

// TrimCompanyDomains runs one delete on a domain source and then takes the domains that no source
// holds any more out of the consolidated list, which is what the next steps scan.
func TrimCompanyDomains(ctx context.Context, scopeTargetID string, remove func() error) error {
	before, err := CollectCompanyRootDomains(ctx, dbPool, scopeTargetID)
	if err != nil {
		return err
	}
	if err := remove(); err != nil {
		return err
	}
	after, err := CollectCompanyRootDomains(ctx, dbPool, scopeTargetID)
	if err != nil {
		return err
	}

	rows, err := dbPool.Query(ctx, `SELECT domain FROM consolidated_company_domains WHERE scope_target_id = $1`, scopeTargetID)
	if err != nil {
		return fmt.Errorf("read the consolidated domains: %w", err)
	}
	consolidated, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("read the consolidated domains: %w", err)
	}
	gone := []string{}
	goneCanonical := []string{}
	for _, stored := range consolidated {
		// An older list can hold host names, or a domain as it was typed.
		domain := companyRootDomainOf(stored, true)
		_, was := before[domain]
		_, still := after[domain]
		if domain == "" || (was && !still) {
			gone = append(gone, stored)
			if domain != "" {
				goneCanonical = append(goneCanonical, domain)
			}
		}
	}
	if len(gone) == 0 {
		return nil
	}
	if _, err := dbPool.Exec(ctx, `DELETE FROM consolidated_company_domains WHERE scope_target_id = $1 AND domain = ANY($2)`,
		scopeTargetID, gone); err != nil {
		return fmt.Errorf("remove the trimmed domains from the consolidated list: %w", err)
	}
	if len(goneCanonical) > 0 {
		if merr := MarkAssetHistoryRemoved(ctx, scopeTargetID, AssetKindRootDomains, goneCanonical); merr != nil {
			log.Printf("[WARN] Failed to mark trimmed root domains removed in history: %v", merr)
		}
	}
	return nil
}

// ConsolidateCompanyDomains consolidates company domains from various sources and records a snapshot.
func ConsolidateCompanyDomains(scopeTargetID string) ([]string, error) {
	log.Printf("[INFO] Starting company domain consolidation for scope target: %s", scopeTargetID)
	ctx := context.Background()

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to start transaction: %v", err)
	}
	defer tx.Rollback(ctx)

	sourcesMap, latestToolAt, _, err := CollectCompanyRootDomainsWithSources(ctx, tx, scopeTargetID)
	if err != nil {
		return nil, err
	}

	consolidatedDomains := make([]string, 0, len(sourcesMap))
	snapEntries := make([]AssetSnapshotEntry, 0, len(sourcesMap))
	for domain, srcs := range sourcesMap {
		consolidatedDomains = append(consolidatedDomains, domain)
		snapEntries = append(snapEntries, AssetSnapshotEntry{
			Item:    domain,
			Label:   domain,
			FoundBy: srcs,
		})
	}
	sort.Strings(consolidatedDomains)

	log.Printf("[INFO] Total unique company domains found: %d", len(consolidatedDomains))

	_, err = tx.Exec(ctx, `DELETE FROM consolidated_company_domains WHERE scope_target_id = $1`, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to delete old consolidated company domains: %v", err)
	}

	for _, domain := range consolidatedDomains {
		source := ""
		if srcs := sourcesMap[domain]; len(srcs) > 0 {
			source = srcs[0]
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO consolidated_company_domains (scope_target_id, domain, source) VALUES ($1, $2, $3)
			 ON CONFLICT (scope_target_id, domain) DO NOTHING`,
			scopeTargetID, domain, source)
		if err != nil {
			return nil, fmt.Errorf("failed to insert consolidated company domain: %v", err)
		}
	}

	if _, _, err := RecordAssetSnapshotTx(ctx, tx, scopeTargetID, AssetKindRootDomains, snapEntries, time.Now().UTC(), latestToolAt); err != nil {
		return nil, fmt.Errorf("failed to record root domains snapshot: %v", err)
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %v", err)
	}
	RecordServerStepDone(ctx, scopeTargetID, "company/consolidate-root-domains/consolidate")

	return consolidatedDomains, nil
}

// HandleConsolidateCompanyDomains handles the HTTP request to consolidate company domains
func HandleConsolidateCompanyDomains(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	consolidatedDomains, err := ConsolidateCompanyDomains(scopeTargetID)
	if err != nil {
		http.Error(w, "Failed to consolidate company domains", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":   len(consolidatedDomains),
		"domains": consolidatedDomains,
	})
}

// GetConsolidatedCompanyDomains retrieves consolidated company domains for a scope target
func GetConsolidatedCompanyDomains(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	query := `SELECT domain FROM consolidated_company_domains WHERE scope_target_id = $1 ORDER BY domain ASC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		http.Error(w, "Failed to get consolidated company domains", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var domains []string
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			continue
		}
		domains = append(domains, domain)
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":   len(domains),
		"domains": domains,
	})
}
