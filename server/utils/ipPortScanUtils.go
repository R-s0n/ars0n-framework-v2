package utils

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

type IPPortScan struct {
	ID                  string    `json:"id"`
	ScanID              string    `json:"scan_id"`
	ScopeTargetID       string    `json:"scope_target_id"`
	Status              string    `json:"status"`
	TotalNetworkRanges  int       `json:"total_network_ranges"`
	ProcessedRanges     int       `json:"processed_network_ranges"`
	TotalIPsDiscovered  int       `json:"total_ips_discovered"`
	TotalPortsScanned   int       `json:"total_ports_scanned"`
	LiveWebServersFound int       `json:"live_web_servers_found"`
	ErrorMessage        string    `json:"error_message,omitempty"`
	ExecutionTime       string    `json:"execution_time,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	AutoScanSessionID   string    `json:"auto_scan_session_id,omitempty"`
}

type LiveWebServer struct {
	ID            string    `json:"id"`
	ScanID        string    `json:"scan_id"`
	IPAddress     string    `json:"ip_address"`
	Hostname      string    `json:"hostname,omitempty"`
	Port          int       `json:"port"`
	Protocol      string    `json:"protocol"`
	URL           string    `json:"url"`
	StatusCode    *int      `json:"status_code,omitempty"`
	Title         string    `json:"title,omitempty"`
	ServerHeader  string    `json:"server_header,omitempty"`
	ContentLength *int64    `json:"content_length,omitempty"`
	Technologies  []string  `json:"technologies,omitempty"`
	ResponseTime  *float64  `json:"response_time_ms,omitempty"`
	LastChecked   time.Time `json:"last_checked"`
}

type DiscoveredIP struct {
	ID           string    `json:"id"`
	ScanID       string    `json:"scan_id"`
	IPAddress    string    `json:"ip_address"`
	Hostname     string    `json:"hostname,omitempty"`
	NetworkRange string    `json:"network_range"`
	PingTime     *float64  `json:"ping_time_ms,omitempty"`
	DiscoveredAt time.Time `json:"discovered_at"`
}

type ScanConfig struct {
	MaxIPsPerRange     int           `json:"max_ips_per_range"`
	MaxConcurrentIPs   int           `json:"max_concurrent_ips"`
	MaxConcurrentPorts int           `json:"max_concurrent_ports"`
	HostProbeTimeout   time.Duration `json:"host_probe_timeout"`
	PortScanTimeout    time.Duration `json:"port_scan_timeout"`
	WebServiceTimeout  time.Duration `json:"web_service_timeout"`
}

// Common ports to probe for host discovery.
//
// THIS IS THE GATE, and it is the default half of a configurable value now: companyWireNetwork.go
// reads company_tool_settings.ip_port_scan.hostDiscoveryPorts and falls back to exactly this list.
// It stays a package-level literal so that the default is one thing in one place, and it must never
// be mutated: ipPortScanDefaultPlan copies it precisely so a settings map cannot leak into the next
// scan.
var hostDiscoveryPorts = []int{80, 443, 22, 21, 25, 53, 110, 995, 993, 143}

// Common web ports for detailed scanning. Same arrangement as hostDiscoveryPorts above: this is the
// fallback for the webPorts setting, not a value the scan path reads directly any more.
var webPorts = []int{
	80, 443, 8080, 8443, 8000, 8001, 8008, 8888,
	9000, 9001, 9080, 9443, 3000, 3001, 4000, 4001,
	5000, 5001, 7000, 7001, 10000, 10001, 8090, 8181,
	8009, 8006, 8005, 8002, 8007, 8200, 8500, 9090,
	9200, 9300, 5432, 3306, 1433, 27017, 6379, 11211,
}

// getDefaultScanConfig is the scanner with nothing configured.
//
// It is still the answer for a target that has stored nothing, which is why it is unchanged and why
// the wiring goes through ipPortScanDefaultPlan rather than through here: this function has no scope
// target to look a setting up with, and giving it one would make a pure constant into a database
// call that every caller would then have to reason about.
func getDefaultScanConfig() ScanConfig {
	return ScanConfig{
		MaxIPsPerRange:     254,             // Limit IPs per CIDR
		MaxConcurrentIPs:   50,              // Max concurrent IP probes
		MaxConcurrentPorts: 20,              // Max concurrent port scans
		HostProbeTimeout:   1 * time.Second, // Per port connection timeout
		PortScanTimeout:    1 * time.Second, // Per port connection timeout
		WebServiceTimeout:  5 * time.Second, // Per HTTP request timeout
	}
}

// Main function to run IP/Port scan
func RunIPPortScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[IP-PORT-SCAN] [INFO] Starting IP/Port scan request handling")
	var payload struct {
		ScopeTargetID     string  `json:"scope_target_id" binding:"required"`
		AutoScanSessionID *string `json:"auto_scan_session_id,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.ScopeTargetID == "" {
		log.Printf("[IP-PORT-SCAN] [ERROR] Invalid request body: %v", err)
		http.Error(w, "Invalid request body. scope_target_id is required.", http.StatusBadRequest)
		return
	}

	log.Printf("[IP-PORT-SCAN] [INFO] Processing IP/Port scan for scope target: %s", payload.ScopeTargetID)

	scanID := uuid.New().String()
	log.Printf("[IP-PORT-SCAN] [INFO] Generated new scan ID: %s", scanID)

	// Create tables if they don't exist
	createIPPortScanTables()

	// Insert scan record
	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO ip_port_scans (scan_id, scope_target_id, status, auto_scan_session_id) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, payload.ScopeTargetID, "pending", *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, $3)`
		args = []interface{}{scanID, payload.ScopeTargetID, "pending"}
	}

	_, err := dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record", http.StatusInternalServerError)
		return
	}

	// Start the scan in background
	go ExecuteIPPortScan(scanID, payload.ScopeTargetID)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

// Execute the complete IP/Port scan process
func ExecuteIPPortScan(scanID, scopeTargetID string) {
	log.Printf("[IP-PORT-SCAN] [INFO] Starting IP/Port scan execution for scope target: %s", scopeTargetID)
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("ip_port_scan", scanID)
	defer finishRun()
	if ScanStopped(ctx, "ip_port_scan", scanID) {
		return
	}
	scanCtx, scanCancel := RunWithTimeLimit(ctx, ScanWallClockTimeout(60*time.Minute))
	defer scanCancel()

	// Get consolidated network ranges
	networkRanges, err := getConsolidatedNetworkRanges(scopeTargetID)
	if err != nil {
		updateIPPortScanStatus(scanID, "error", fmt.Sprintf("Failed to get network ranges: %v", err))
		return
	}

	if len(networkRanges) == 0 {
		updateIPPortScanStatus(scanID, "error", "No consolidated network ranges found. Run Amass Intel and Metabigor scans first, then consolidate.")
		return
	}

	if ScanStopped(scanCtx, "ip_port_scan", scanID) {
		return
	}

	log.Printf("[IP-PORT-SCAN] [INFO] Found %d consolidated network ranges", len(networkRanges))

	plan := companyIPPortScanPlan(scopeTargetID)
	if plan.Configured || len(plan.Notes) > 0 {
		companyLogNotes("IP-PORT-SCAN", plan.Notes)
	}
	if plan.Configured {
		log.Printf("[IP-PORT-SCAN] [INFO] Running with stored Company settings for scope target %s: %s",
			scopeTargetID, ipPortScanPlanSummary(plan))
		updateIPPortScanCommand(scanID, ipPortScanPlanSummary(plan), plan.Notes)
	}

	plan.Scope = LoadScanScope(scopeTargetID)
	plan.ShutOut = addressesOfDeniedNames(scanCtx, scopeTargetID, plan.Scope)

	// Update scan with total ranges
	updateIPPortScanProgress(scanID, "running", len(networkRanges), 0, 0, 0, 0)
	ReportScanProgress(scanCtx, "ip_port_scan", scanID, 0, len(networkRanges), "Finding live IPs", "")

	// Phase 1: Discover live IPs
	liveIPs, err := discoverLiveIPs(scanCtx, scanID, networkRanges, plan)
	if err != nil {
		if cause, ok := ScanStopCauseOf(scanCtx); ok && cause.By == "limit" {
			RecordScanStop(context.Background(), "ip_port_scan", scanID, cause)
			updateIPPortScanProgress(scanID, "cancelled", len(networkRanges), 0, len(liveIPs), 0, 0)
			updateIPPortScanExecutionTime(scanID, time.Since(startTime).String())
			return
		}
		if ScanStopped(scanCtx, "ip_port_scan", scanID) {
			updateIPPortScanProgress(scanID, "cancelled", len(networkRanges), 0, len(liveIPs), 0, 0)
			updateIPPortScanExecutionTime(scanID, time.Since(startTime).String())
			return
		}
		updateIPPortScanStatus(scanID, "error", fmt.Sprintf("IP discovery failed: %v", err))
		return
	}

	if ScanStopped(scanCtx, "ip_port_scan", scanID) {
		updateIPPortScanProgress(scanID, "cancelled", len(networkRanges), len(networkRanges), len(liveIPs), 0, 0)
		updateIPPortScanExecutionTime(scanID, time.Since(startTime).String())
		return
	}

	log.Printf("[IP-PORT-SCAN] [INFO] Discovered %d live IPs", len(liveIPs))
	updateIPPortScanProgress(scanID, "running", len(networkRanges), len(networkRanges), len(liveIPs), 0, 0)
	ReportScanProgress(scanCtx, "ip_port_scan", scanID, len(networkRanges), len(networkRanges), "Scanning ports", "")

	// Phase 2: Port scan for web services
	liveWebServers, err := discoverLiveWebServers(scanCtx, scanID, liveIPs, plan)
	if err != nil {
		totalPortsScanned := len(liveIPs) * len(plan.WebPorts)
		if cause, ok := ScanStopCauseOf(scanCtx); ok && cause.By == "limit" {
			RecordScanStop(context.Background(), "ip_port_scan", scanID, cause)
			updateIPPortScanProgress(scanID, "cancelled", len(networkRanges), len(networkRanges), len(liveIPs), totalPortsScanned, len(liveWebServers))
			updateIPPortScanExecutionTime(scanID, time.Since(startTime).String())
			return
		}
		if ScanStopped(scanCtx, "ip_port_scan", scanID) {
			updateIPPortScanProgress(scanID, "cancelled", len(networkRanges), len(networkRanges), len(liveIPs), totalPortsScanned, len(liveWebServers))
			updateIPPortScanExecutionTime(scanID, time.Since(startTime).String())
			return
		}
		updateIPPortScanStatus(scanID, "error", fmt.Sprintf("Port scanning failed: %v", err))
		return
	}

	if ScanStopped(scanCtx, "ip_port_scan", scanID) {
		totalPortsScanned := len(liveIPs) * len(plan.WebPorts)
		updateIPPortScanProgress(scanID, "cancelled", len(networkRanges), len(networkRanges), len(liveIPs), totalPortsScanned, len(liveWebServers))
		updateIPPortScanExecutionTime(scanID, time.Since(startTime).String())
		return
	}

	log.Printf("[IP-PORT-SCAN] [INFO] Found %d live web servers", len(liveWebServers))

	totalPortsScanned := len(liveIPs) * len(plan.WebPorts)
	updateIPPortScanProgress(scanID, "success", len(networkRanges), len(networkRanges), len(liveIPs), totalPortsScanned, len(liveWebServers))
	updateIPPortScanExecutionTime(scanID, time.Since(startTime).String())

	log.Printf("[IP-PORT-SCAN] [INFO] IP/Port scan completed in %s", time.Since(startTime).String())
}

// Get consolidated network ranges for a scope target
func getConsolidatedNetworkRanges(scopeTargetID string) ([]ConsolidatedNetworkRange, error) {
	query := `SELECT cidr_block, asn, organization, description, country, source, scan_type 
			  FROM consolidated_network_ranges 
			  WHERE scope_target_id = $1 
			  ORDER BY cidr_block ASC`

	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		return nil, fmt.Errorf("failed to query consolidated network ranges: %v", err)
	}
	defer rows.Close()

	var networkRanges []ConsolidatedNetworkRange
	for rows.Next() {
		var networkRange ConsolidatedNetworkRange
		var scanType *string
		if err := rows.Scan(&networkRange.CIDRBlock, &networkRange.ASN, &networkRange.Organization,
			&networkRange.Description, &networkRange.Country, &networkRange.Source, &scanType); err != nil {
			continue
		}
		if scanType != nil {
			networkRange.ScanType = *scanType
		}
		networkRanges = append(networkRanges, networkRange)
	}

	return networkRanges, nil
}

// mergeHostDiscoveryPorts appends common alternate web ports that are in webPorts so a host
// listening only on e.g. 8080/8443/3000 is not silently dropped as dead during Phase 1 discovery.
func mergeHostDiscoveryPorts(discoveryPorts, candidateWebPorts []int) []int {
	commonAltWeb := map[int]bool{
		8080: true, 8443: true, 8000: true, 8008: true, 8888: true,
		9000: true, 9080: true, 9443: true, 3000: true, 5000: true,
	}
	seen := make(map[int]bool, len(discoveryPorts)+len(commonAltWeb))
	out := make([]int, 0, len(discoveryPorts)+len(commonAltWeb))
	for _, p := range discoveryPorts {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range candidateWebPorts {
		if commonAltWeb[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func (p ipPortScanPlan) portsInScope(ip string, ports []int) []int {
	kept, _ := KeepInScope(p.Scope, ports, func(port int) string {
		return "https://" + net.JoinHostPort(ip, strconv.Itoa(port)) + "/"
	})
	return kept
}

// Discover live IPs using a bounded worker pool and concurrent per-host TCP connect probes.
func discoverLiveIPs(ctx context.Context, scanID string, networkRanges []ConsolidatedNetworkRange, plan ipPortScanPlan) ([]string, error) {
	log.Printf("[IP-PORT-SCAN] [INFO] Starting IP discovery for %d network ranges", len(networkRanges))

	loadOwnServiceAddrs()
	config := plan.Config
	probePorts := mergeHostDiscoveryPorts(plan.HostDiscoveryPorts, plan.WebPorts)

	type ipJob struct {
		ip   string
		cidr string
	}
	var jobs []ipJob
	leftOut := 0

	for rangeIdx, networkRange := range networkRanges {
		log.Printf("[IP-PORT-SCAN] [DEBUG] Processing network range %d/%d: %s", rangeIdx+1, len(networkRanges), networkRange.CIDRBlock)

		_, ipNet, err := net.ParseCIDR(networkRange.CIDRBlock)
		if err != nil {
			log.Printf("[IP-PORT-SCAN] [ERROR] Invalid CIDR %s: %v", networkRange.CIDRBlock, err)
			continue
		}

		ips := generateIPsFromCIDR(ipNet)
		log.Printf("[IP-PORT-SCAN] [DEBUG] Generated %d IPs from CIDR %s", len(ips), networkRange.CIDRBlock)

		if config.MaxIPsPerRange > 0 && len(ips) > config.MaxIPsPerRange {
			log.Printf("[IP-PORT-SCAN] [INFO] Limiting scan to first %d IPs in range %s", config.MaxIPsPerRange, networkRange.CIDRBlock)
			ips = ips[:config.MaxIPsPerRange]
		}

		for _, ip := range ips {
			if plan.ShutOut[ip] || len(plan.portsInScope(ip, probePorts)) == 0 {
				leftOut++
				continue
			}
			jobs = append(jobs, ipJob{ip: ip, cidr: networkRange.CIDRBlock})
		}
	}
	NoteLeftOut("ip_port_scan", scanID, leftOut)

	if len(jobs) == 0 {
		if leftOut > 0 {
			return nil, nothingInScope{plan.Scope}
		}
		return nil, nil
	}

	workers := config.MaxConcurrentIPs
	if workers <= 0 {
		workers = 50
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}

	jobCh := make(chan ipJob, workers*2)
	var allLiveIPs []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobCh {
				if ctx.Err() != nil {
					return
				}
				if isHostAlive(ctx, job.ip, plan.portsInScope(job.ip, probePorts), config.HostProbeTimeout) {
					mu.Lock()
					allLiveIPs = append(allLiveIPs, job.ip)
					mu.Unlock()
					insertDiscoveredIP(scanID, job.ip, job.cidr)
					log.Printf("[IP-PORT-SCAN] [DEBUG] Live IP discovered: %s", job.ip)
				}
			}
		}()
	}

feedLoop:
	for _, j := range jobs {
		select {
		case <-ctx.Done():
			break feedLoop
		case jobCh <- j:
		}
	}
	close(jobCh)
	wg.Wait()

	uniqueIPs := removeDuplicateIPs(allLiveIPs)
	if ctx.Err() != nil {
		return uniqueIPs, ctx.Err()
	}

	log.Printf("[IP-PORT-SCAN] [INFO] Total unique live IPs discovered: %d (from %d probed)", len(uniqueIPs), len(jobs))
	return uniqueIPs, nil
}

// isHostAlive concurrently probes discoveryPorts on ip and cancels remaining dials on the first
// successful TCP connect, bounding worst-case dead-host latency to ~1x timeout instead of len(ports)*timeout.
func isHostAlive(ctx context.Context, ip string, discoveryPorts []int, timeout time.Duration) bool {
	if len(discoveryPorts) == 0 || ctx.Err() != nil {
		return false
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	dial := TargetEgressDialContext(&net.Dialer{Timeout: timeout})
	found := make(chan struct{}, 1)
	var wg sync.WaitGroup

	for _, port := range discoveryPorts {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			address := net.JoinHostPort(ip, strconv.Itoa(p))
			conn, err := dial(probeCtx, "tcp", address)
			if err == nil {
				_ = conn.Close()
				select {
				case found <- struct{}{}:
					cancel()
				default:
				}
			}
		}(port)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-found:
		<-done
		return true
	case <-done:
		select {
		case <-found:
			return true
		default:
			return false
		}
	}
}

// Generate all usable IPv4 addresses from a CIDR block, handling /32 (single host) and /31
// (RFC 3021 point-to-point pair) without skipping them.
func generateIPsFromCIDR(ipNet *net.IPNet) []string {
	var ips []string

	ip := ipNet.IP.To4()
	if ip == nil {
		// IPv6 not supported for now
		return ips
	}

	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return ips
	}

	if ones == 32 {
		return []string{ip.String()}
	}
	if ones == 31 {
		second := make(net.IP, 4)
		copy(second, ip)
		second[3]++
		return []string{ip.String(), second.String()}
	}

	networkSize := 1 << (bits - ones)
	maxIPs := 65536
	if networkSize > maxIPs {
		networkSize = maxIPs
	}

	for i := 1; i < networkSize-1; i++ {
		newIP := make(net.IP, 4)
		copy(newIP, ip)

		carry := i
		for j := 3; j >= 0 && carry > 0; j-- {
			sum := int(newIP[j]) + carry
			newIP[j] = byte(sum & 0xFF)
			carry = sum >> 8
		}

		if ipNet.Contains(newIP) {
			ips = append(ips, newIP.String())
		}
	}

	return ips
}

// Port scan live IPs for web services using a bounded worker pool and shared HTTP client/transport.
func discoverLiveWebServers(ctx context.Context, scanID string, liveIPs []string, plan ipPortScanPlan) ([]LiveWebServer, error) {
	log.Printf("[IP-PORT-SCAN] [INFO] Starting port scanning for %d live IPs", len(liveIPs))
	if len(liveIPs) == 0 {
		return nil, nil
	}

	config := plan.Config
	transport := &http.Transport{
		DialContext: TargetEgressDialContext(nil),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
	}
	defer transport.CloseIdleConnections()

	httpClient := &http.Client{
		Timeout:       config.WebServiceTimeout,
		Transport:     transport,
		CheckRedirect: plan.Scope.FollowInScope(10),
	}

	workers := config.MaxConcurrentPorts
	if workers <= 0 {
		workers = 20
	}
	if workers > len(liveIPs) {
		workers = len(liveIPs)
	}

	ipCh := make(chan string, workers*2)
	var allWebServers []LiveWebServer
	var mu sync.Mutex
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ipAddr := range ipCh {
				if ctx.Err() != nil {
					return
				}
				openPorts := scanTCPPorts(ctx, ipAddr, plan.portsInScope(ipAddr, plan.WebPorts), config.PortScanTimeout)
				for _, port := range openPorts {
					if ctx.Err() != nil {
						return
					}
					webServer := checkForWebServiceWithClient(ctx, httpClient, scanID, ipAddr, port)
					if webServer != nil {
						mu.Lock()
						allWebServers = append(allWebServers, *webServer)
						mu.Unlock()
						insertLiveWebServer(scanID, *webServer)
					}
				}
			}
		}()
	}

feedIPs:
	for _, ip := range liveIPs {
		select {
		case <-ctx.Done():
			break feedIPs
		case ipCh <- ip:
		}
	}
	close(ipCh)
	wg.Wait()

	if ctx.Err() != nil {
		return allWebServers, ctx.Err()
	}

	log.Printf("[IP-PORT-SCAN] [INFO] Total live web servers found: %d", len(allWebServers))
	return allWebServers, nil
}

// TCP port scanner using a bounded worker pool per IP.
func scanTCPPorts(ctx context.Context, ip string, ports []int, timeout time.Duration) []int {
	if len(ports) == 0 || ctx.Err() != nil {
		return nil
	}
	if timeout <= 0 {
		timeout = time.Second
	}
	workers := 10
	if workers > len(ports) {
		workers = len(ports)
	}
	portCh := make(chan int, len(ports))
	for _, p := range ports {
		portCh <- p
	}
	close(portCh)

	dial := TargetEgressDialContext(&net.Dialer{Timeout: timeout})
	var openPorts []int
	var mu sync.Mutex
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range portCh {
				if ctx.Err() != nil {
					return
				}
				address := net.JoinHostPort(ip, strconv.Itoa(p))
				conn, err := dial(ctx, "tcp", address)
				if err == nil {
					_ = conn.Close()
					mu.Lock()
					openPorts = append(openPorts, p)
					mu.Unlock()
				}
			}
		}()
	}

	wg.Wait()
	return openPorts
}

// protocolsForPort returns protocol probe order, trying HTTPS first on standard TLS ports so TLS
// ports do not record misleading HTTP 400 "plain HTTP sent to HTTPS port" errors as HTTP servers.
func protocolsForPort(port int) []string {
	switch port {
	case 443, 8443, 9443, 4443, 10443:
		return []string{"https", "http"}
	default:
		return []string{"http", "https"}
	}
}

// Check if an open port is running a web service (standalone wrapper for tests/direct callers).
func checkForWebService(scanID, ipAddr string, port int, timeout time.Duration) *LiveWebServer {
	tr := &http.Transport{
		DialContext:     TargetEgressDialContext(nil),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
	return checkForWebServiceWithClient(context.Background(), client, scanID, ipAddr, port)
}

// Check if an open port is running a web service using the shared HTTP client.
func checkForWebServiceWithClient(ctx context.Context, client *http.Client, scanID, ipAddr string, port int) *LiveWebServer {
	for _, protocol := range protocolsForPort(port) {
		targetURL := fmt.Sprintf("%s://%s:%d", protocol, ipAddr, port)

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		if err := labelRequest(ctx, req); err != nil {
			log.Printf("[ERROR] %v", err)
			return nil
		}
		startTime := time.Now()

		resp, err := DoFollowing(paceRedirects(ctx, client), req)
		responseTime := float64(time.Since(startTime).Nanoseconds()) / 1e6
		if err != nil {
			continue
		}

		webServer := &LiveWebServer{
			ScanID:       scanID,
			IPAddress:    ipAddr,
			Port:         port,
			Protocol:     protocol,
			URL:          targetURL,
			StatusCode:   &resp.StatusCode,
			ResponseTime: &responseTime,
			LastChecked:  time.Now(),
		}
		if server := resp.Header.Get("Server"); server != "" {
			webServer.ServerHeader = server
		}
		if resp.ContentLength > 0 {
			cl := resp.ContentLength
			webServer.ContentLength = &cl
		}
		if title := extractPageTitle(resp); title != "" {
			webServer.Title = title
		}
		if technologies := detectTechnologies(resp); len(technologies) > 0 {
			webServer.Technologies = technologies
		}
		_ = resp.Body.Close()
		return webServer
	}
	return nil
}

// Extract page title from HTTP response
func extractPageTitle(resp *http.Response) string {
	contentType := resp.Header.Get("Content-Type")
	if contentType == "" || !strings.Contains(strings.ToLower(contentType), "text/html") {
		return ""
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192)) // Read first 8KB only
	if err != nil {
		return ""
	}

	titleRegex := regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)
	matches := titleRegex.FindStringSubmatch(string(body))
	if len(matches) > 1 {
		return strings.TrimSpace(matches[1])
	}

	return ""
}

// Detect technologies from HTTP headers
func detectTechnologies(resp *http.Response) []string {
	var technologies []string

	// Check Server header
	if server := resp.Header.Get("Server"); server != "" {
		technologies = append(technologies, server)
	}

	// Check X-Powered-By header
	if poweredBy := resp.Header.Get("X-Powered-By"); poweredBy != "" {
		technologies = append(technologies, poweredBy)
	}

	// Check other technology indicators
	for header, values := range resp.Header {
		switch strings.ToLower(header) {
		case "x-aspnet-version":
			if len(values) > 0 {
				technologies = append(technologies, fmt.Sprintf("ASP.NET %s", values[0]))
			}
		case "x-generator":
			if len(values) > 0 {
				technologies = append(technologies, values[0])
			}
		case "x-drupal-cache":
			technologies = append(technologies, "Drupal")
		case "x-powered-cms":
			if len(values) > 0 {
				technologies = append(technologies, values[0])
			}
		}
	}

	return technologies
}

// Database helper functions
func createIPPortScanTables() {
	// Schema and indexes are created upfront by server/migrations/0001_v2_0_baseline.sql.
}

func insertDiscoveredIP(scanID, ipAddress, networkRange string) {
	// Resolve hostname for the IP address
	hostname := resolveHostname(ipAddress)

	query := `INSERT INTO discovered_live_ips (scan_id, ip_address, hostname, network_range) VALUES ($1, $2, $3, $4)`
	_, err := dbPool.Exec(context.Background(), query, scanID, ipAddress, hostname, networkRange)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to insert discovered IP: %v", err)
	} else if hostname != "" {
		log.Printf("[IP-PORT-SCAN] [DEBUG] Resolved hostname for %s: %s", ipAddress, hostname)
	}
}

func insertLiveWebServer(scanID string, webServer LiveWebServer) {
	// Resolve hostname for the IP address if not already set
	if webServer.Hostname == "" {
		webServer.Hostname = resolveHostname(webServer.IPAddress)
	}

	query := `INSERT INTO live_web_servers (scan_id, ip_address, hostname, port, protocol, url, status_code, title, server_header, content_length, technologies, response_time_ms) 
			  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			  ON CONFLICT (scan_id, ip_address, port, protocol) DO UPDATE SET
			  hostname = EXCLUDED.hostname, status_code = EXCLUDED.status_code, title = EXCLUDED.title, server_header = EXCLUDED.server_header,
			  content_length = EXCLUDED.content_length, technologies = EXCLUDED.technologies, 
			  response_time_ms = EXCLUDED.response_time_ms, last_checked = NOW()`

	technologiesJSON, _ := json.Marshal(webServer.Technologies)

	_, err := dbPool.Exec(context.Background(), query,
		scanID, webServer.IPAddress, webServer.Hostname, webServer.Port, webServer.Protocol, webServer.URL,
		webServer.StatusCode, webServer.Title, webServer.ServerHeader, webServer.ContentLength,
		technologiesJSON, webServer.ResponseTime)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to insert live web server: %v", err)
	} else if webServer.Hostname != "" {
		log.Printf("[IP-PORT-SCAN] [DEBUG] Resolved hostname for %s: %s", webServer.IPAddress, webServer.Hostname)
	}
}

// updateIPPortScanCommand records WHAT THIS SCAN ACTUALLY RAN, for a scanner that has no command
// line to record.
//
// ip_port_scans.command has existed since the table was created and has never been written, because
// there is no argv to put in it. Every other tool in the workflow answers "what did this actually
// run" from that column and this one could not answer it at all, which was tolerable while the
// answer was always the same six constants and stops being tolerable the moment they are
// configurable.
//
// Called ONLY when a stored setting changed something, so a target that has configured nothing
// leaves the column NULL exactly as before.
func updateIPPortScanCommand(scanID, summary string, notes []string) {
	if len(notes) > 0 {
		summary += "\nNotes:\n  - " + strings.Join(notes, "\n  - ")
	}
	query := `UPDATE ip_port_scans SET command = $1 WHERE scan_id = $2`
	if _, err := dbPool.Exec(context.Background(), query, summary, scanID); err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to record the effective scan configuration: %v", err)
	}
}

func updateIPPortScanStatus(scanID, status, errorMessage string) {
	query := `UPDATE ip_port_scans SET status = $1, error_message = $2 WHERE scan_id = $3` + scanStatusGuardParam
	_, err := SaveScanRow(query, status, errorMessage, scanID)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to update scan status: %v", err)
	}
}

func updateIPPortScanProgress(scanID string, status string, totalRanges, processedRanges, totalIPs, totalPorts, liveServers int) {
	query := `UPDATE ip_port_scans SET 
			  status = $1, 
			  total_network_ranges = $2, 
			  processed_network_ranges = $3, 
			  total_ips_discovered = $4, 
			  total_ports_scanned = $5, 
			  live_web_servers_found = $6 
			  WHERE scan_id = $7` + scanStatusGuardParam

	_, err := dbPool.Exec(context.Background(), query, status, totalRanges, processedRanges, totalIPs, totalPorts, liveServers, scanID)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to update scan progress: %v", err)
	}
}

func updateIPPortScanExecutionTime(scanID, executionTime string) {
	query := `UPDATE ip_port_scans SET execution_time = $1 WHERE scan_id = $2`
	_, err := dbPool.Exec(context.Background(), query, executionTime, scanID)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to update execution time: %v", err)
	}
}

func removeDuplicateIPs(ips []string) []string {
	keys := make(map[string]bool)
	var unique []string

	for _, ip := range ips {
		if !keys[ip] {
			keys[ip] = true
			unique = append(unique, ip)
		}
	}

	return unique
}

// Resolve hostname for an IP address with timeout
func resolveHostname(ipAddr string) string {
	// Set a timeout for DNS resolution
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 2 * time.Second, // 2 second timeout for DNS resolution
			}
			return d.DialContext(ctx, network, address)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	names, err := resolver.LookupAddr(ctx, ipAddr)
	if err != nil || len(names) == 0 {
		return "" // No hostname found
	}

	// Return the first hostname, removing trailing dot
	hostname := names[0]
	if strings.HasSuffix(hostname, ".") {
		hostname = hostname[:len(hostname)-1]
	}
	return hostname
}

// API handlers
func GetIPPortScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	query := `SELECT scan_id, COALESCE(scope_target_id::text, ''), status, total_network_ranges, processed_network_ranges, 
			  total_ips_discovered, total_ports_scanned, live_web_servers_found, error_message, 
			  execution_time, created_at, auto_scan_session_id FROM ip_port_scans WHERE scan_id = $1`

	var scan IPPortScan
	var autoScanSessionID *string
	var errorMessage *string
	var executionTime *string
	err := dbPool.QueryRow(context.Background(), query, scanID).Scan(
		&scan.ScanID, &scan.ScopeTargetID, &scan.Status, &scan.TotalNetworkRanges,
		&scan.ProcessedRanges, &scan.TotalIPsDiscovered, &scan.TotalPortsScanned,
		&scan.LiveWebServersFound, &errorMessage, &executionTime,
		&scan.CreatedAt, &autoScanSessionID)

	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to get scan status: %v", err)
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	if autoScanSessionID != nil {
		scan.AutoScanSessionID = *autoScanSessionID
	}
	if errorMessage != nil {
		scan.ErrorMessage = *errorMessage
	}
	if executionTime != nil {
		scan.ExecutionTime = *executionTime
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scan)
}

func GetLiveWebServers(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	log.Printf("[IP-PORT-SCAN] [DEBUG] Fetching live web servers for scan ID: %s", scanID)

	query := `SELECT scan_id, ip_address, hostname, port, protocol, url, status_code, title, 
			  server_header, content_length, technologies, response_time_ms, last_checked 
			  FROM live_web_servers WHERE scan_id = $1 ORDER BY ip_address, port`

	rows, err := dbPool.Query(context.Background(), query, scanID)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to get live web servers: %v", err)
		http.Error(w, "Failed to get live web servers", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var webServers = []LiveWebServer{}
	for rows.Next() {
		var ws LiveWebServer
		var technologiesJSON *string
		var ipAddress net.IP
		var hostname *string

		err := rows.Scan(&ws.ScanID, &ipAddress, &hostname, &ws.Port, &ws.Protocol, &ws.URL,
			&ws.StatusCode, &ws.Title, &ws.ServerHeader, &ws.ContentLength,
			&technologiesJSON, &ws.ResponseTime, &ws.LastChecked)
		if err != nil {
			log.Printf("[IP-PORT-SCAN] [ERROR] Error scanning web server row: %v", err)
			continue
		}

		// Convert net.IP to string
		ws.IPAddress = ipAddress.String()

		// Set hostname if available
		if hostname != nil {
			ws.Hostname = *hostname
		}

		// Parse technologies JSON
		if technologiesJSON != nil && *technologiesJSON != "" {
			json.Unmarshal([]byte(*technologiesJSON), &ws.Technologies)
		}

		webServers = append(webServers, ws)
	}

	log.Printf("[IP-PORT-SCAN] [DEBUG] Found %d live web servers for scan %s", len(webServers), scanID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(webServers)
}

func GetIPPortScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	query := `SELECT scan_id, scope_target_id, status, total_network_ranges, processed_network_ranges,
			  total_ips_discovered, total_ports_scanned, live_web_servers_found, error_message,
			  execution_time, created_at, auto_scan_session_id FROM ip_port_scans 
			  WHERE scope_target_id = $1 ORDER BY created_at DESC`

	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to get IP/Port scans: %v", err)
		http.Error(w, "Failed to get IP/Port scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans []IPPortScan
	for rows.Next() {
		var scan IPPortScan
		var autoScanSessionID *string
		var errorMessage *string
		var executionTime *string
		err := rows.Scan(&scan.ScanID, &scan.ScopeTargetID, &scan.Status, &scan.TotalNetworkRanges,
			&scan.ProcessedRanges, &scan.TotalIPsDiscovered, &scan.TotalPortsScanned,
			&scan.LiveWebServersFound, &errorMessage, &executionTime,
			&scan.CreatedAt, &autoScanSessionID)
		if err != nil {
			log.Printf("[IP-PORT-SCAN] [ERROR] Error scanning IP/Port scan row: %v", err)
			continue
		}

		if autoScanSessionID != nil {
			scan.AutoScanSessionID = *autoScanSessionID
		}
		if errorMessage != nil {
			scan.ErrorMessage = *errorMessage
		}
		if executionTime != nil {
			scan.ExecutionTime = *executionTime
		}

		scans = append(scans, scan)
	}

	// Return scans wrapped in a "scans" object to match frontend expectations
	response := map[string]interface{}{
		"scans": scans,
		"count": len(scans),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func GetDiscoveredIPs(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	if scanID == "" {
		http.Error(w, "Scan ID is required", http.StatusBadRequest)
		return
	}

	log.Printf("[IP-PORT-SCAN] [DEBUG] Fetching discovered IPs for scan ID: %s", scanID)

	query := `SELECT scan_id, ip_address, hostname, network_range, ping_time_ms, discovered_at 
			  FROM discovered_live_ips WHERE scan_id = $1 ORDER BY ip_address`

	rows, err := dbPool.Query(context.Background(), query, scanID)
	if err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to get discovered IPs: %v", err)
		http.Error(w, "Failed to get discovered IPs", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var discoveredIPs = []DiscoveredIP{}
	for rows.Next() {
		var ip DiscoveredIP
		var ipAddress net.IP
		var hostname *string

		err := rows.Scan(&ip.ScanID, &ipAddress, &hostname, &ip.NetworkRange, &ip.PingTime, &ip.DiscoveredAt)
		if err != nil {
			log.Printf("[IP-PORT-SCAN] [ERROR] Error scanning discovered IP row: %v", err)
			continue
		}

		// Convert net.IP to string
		ip.IPAddress = ipAddress.String()

		// Set hostname if available
		if hostname != nil {
			ip.Hostname = *hostname
		}

		discoveredIPs = append(discoveredIPs, ip)
	}

	log.Printf("[IP-PORT-SCAN] [DEBUG] Found %d discovered IPs for scan %s", len(discoveredIPs), scanID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(discoveredIPs)
}
