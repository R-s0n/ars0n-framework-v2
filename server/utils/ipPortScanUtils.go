package utils

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"log"
	"maps"
	"math"
	"net"
	"net/http"
	"regexp"
	"slices"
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
	OpenPorts    []int     `json:"open_ports"`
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
		MaxIPsPerRange:     65534,           // Every address of a range up to a /16
		MaxConcurrentIPs:   200,             // Max concurrent IP probes; portChecker sets the speed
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

	if ScanStopped(ctx, "ip_port_scan", scanID) {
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
	plan.ShutOut = addressesOfDeniedNames(ctx, scopeTargetID, plan.Scope)

	run := newIPPortScanRun(ctx, scanID, networkRanges, plan)
	log.Printf("[IP-PORT-SCAN] [INFO] %d addresses to check, %.0f connections a second", run.addresses, run.checker.rate())
	defer func() { updateIPPortScanExecutionTime(scanID, time.Since(startTime).String()) }()
	noteWhatIsLeftOut := func() {
		NoteLeftOut("ip_port_scan", scanID, run.outOfScope)
		noteOnRun("ip_port_scan", scanID, cutShortNote(run.cutShort, plan.addressLimit()))
	}
	if run.addresses == 0 && run.outOfScope > 0 {
		updateIPPortScanStatus(scanID, "error", nothingInScope{plan.Scope}.Error())
		return
	}

	scanCtx, scanCancel := RunWithTimeLimit(ctx, ScanWallClockTimeout(run.timeLimit()))
	defer scanCancel()
	run.save("running")
	noteWhatIsLeftOut()
	err = run.scan(scanCtx)

	cause, stopped := ScanStopCauseOf(scanCtx)
	switch {
	case stopped && cause.By == "limit":
		RecordScanStop(context.Background(), "ip_port_scan", scanID, cause)
		run.save("cancelled")
	case ScanStopped(scanCtx, "ip_port_scan", scanID):
		run.save("cancelled")
	case err != nil:
		run.save("running")
		updateIPPortScanStatus(scanID, "error", fmt.Sprintf(
			"%s, so the scan ended early. What it found until then is kept. Start it again when the connection is back.",
			upperFirst(err.Error())))
		noteWhatIsLeftOut()
	default:
		run.save("success")
	}
	// Also after a scan that ended early: the servers it found count, and none are taken away.
	if snapErr := RecordWebServersSnapshot(context.Background(), scopeTargetID, "Company", time.Now().UTC()); snapErr != nil {
		log.Printf("[IP-PORT-SCAN] [WARN] Failed to record Company web_servers snapshot: %v", snapErr)
	}
	log.Printf("[IP-PORT-SCAN] [INFO] IP/Port scan of %d addresses ended in %s: %d live hosts, %d web servers",
		run.addresses, time.Since(startTime), len(run.hosts), run.webServers)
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

// ipPortScanRun is one scan. It looks for hosts in parts of a few seconds and scans the hosts of a part
// right after it, so results come in early and stay when the scan is stopped.
type ipPortScanRun struct {
	scanID  string
	ranges  []ConsolidatedNetworkRange
	plan    ipPortScanPlan
	checker *portChecker
	client  *http.Client

	addresses  int // to check
	outOfScope int
	cutShort   []string // ranges with more addresses than the limit

	portsDone, portsTotal int
	hosts                 map[string]*scannedHost
	portsScanned          int
	webServers            int
}

type scannedHost struct {
	ip, cidr string
	open     map[int]bool
	web      map[int]bool
}

func newIPPortScanRun(ctx context.Context, scanID string, ranges []ConsolidatedNetworkRange, plan ipPortScanPlan) *ipPortScanRun {
	loadOwnServiceAddrs()
	transport := &http.Transport{
		DialContext:         TargetEgressDialContext(nil),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
	}
	r := &ipPortScanRun{
		scanID: scanID, ranges: ranges, plan: plan, checker: choosePortChecker(ctx), hosts: map[string]*scannedHost{},
		client: &http.Client{
			Timeout:       plan.Config.WebServiceTimeout,
			Transport:     transport,
			CheckRedirect: plan.Scope.FollowInScope(10),
		},
	}
	ports := r.discoveryPorts()
	for range r.eachAddress(func(ip string) bool {
		if plan.ShutOut[ip] || !plan.anyPortInScope(ip, ports) {
			r.outOfScope++
			return false
		}
		return true
	}) {
		r.addresses++
	}
	for _, networkRange := range ranges {
		if _, ipNet, err := net.ParseCIDR(networkRange.CIDRBlock); err == nil {
			if usableAddresses(ipNet) > plan.addressLimit() {
				r.cutShort = append(r.cutShort, networkRange.CIDRBlock)
			}
		}
	}
	r.portsTotal = r.addresses * len(ports)
	return r
}

func (p ipPortScanPlan) addressLimit() int {
	if p.Config.MaxIPsPerRange > 0 {
		return min(p.Config.MaxIPsPerRange, maxAddressesPerRange)
	}
	return maxAddressesPerRange
}

func (p ipPortScanPlan) anyPortInScope(ip string, ports []int) bool {
	return len(ports) > 0 && (len(p.portsInScope(ip, ports[:1])) > 0 || len(p.portsInScope(ip, ports[1:])) > 0)
}

func cutShortNote(ranges []string, limit int) string {
	if len(ranges) == 0 {
		return ""
	}
	names := strings.Join(ranges[:min(5, len(ranges))], ", ")
	if more := len(ranges) - 5; more > 0 {
		names += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("Only the first %d addresses were scanned of %s.", limit, names)
}

// eachAddress walks through the addresses of all ranges. An address in two ranges comes once.
func (r *ipPortScanRun) eachAddress(wanted func(ip string) bool) iter.Seq2[string, string] {
	type span struct{ first, last uint32 }
	return func(yield func(ip, cidr string) bool) {
		var walked []span
		for _, networkRange := range r.ranges {
			_, ipNet, err := net.ParseCIDR(networkRange.CIDRBlock)
			if err != nil {
				log.Printf("[IP-PORT-SCAN] [ERROR] Invalid CIDR %s: %v", networkRange.CIDRBlock, err)
				continue
			}
			ips := generateIPsFromCIDR(ipNet)
			if limit := r.plan.addressLimit(); len(ips) > limit {
				ips = ips[:limit]
			}
			if len(ips) == 0 {
				continue
			}
			this := span{ipv4Number(ips[0]), ipv4Number(ips[len(ips)-1])}
			var overlapping []span
			for _, earlier := range walked {
				if earlier.first <= this.last && this.first <= earlier.last {
					overlapping = append(overlapping, earlier)
				}
			}
			walked = append(walked, this)
			for i, ip := range ips {
				number := this.first + uint32(i)
				if slices.ContainsFunc(overlapping, func(s span) bool { return s.first <= number && number <= s.last }) {
					continue
				}
				if wanted(ip) && !yield(ip, networkRange.CIDRBlock) {
					return
				}
			}
		}
	}
}

func ipv4Number(ip string) uint32 {
	return binary.BigEndian.Uint32(net.ParseIP(ip).To4())
}

func (r *ipPortScanRun) discoveryPorts() []int {
	return mergeHostDiscoveryPorts(r.plan.HostDiscoveryPorts, r.plan.WebPorts)
}

// discoveryPasses puts the two ports nearly every web server has first, over all ranges, so that most
// of the results are there after a tenth of the time.
func discoveryPasses(ports []int) [][]int {
	var first, rest []int
	for _, port := range ports {
		if port == 443 || port == 80 {
			first = append(first, port)
		} else {
			rest = append(rest, port)
		}
	}
	return slices.DeleteFunc([][]int{first, rest}, func(pass []int) bool { return len(pass) == 0 })
}

// timeLimit is three times what the scan should take, because a weak connection slows it down. It is an
// hour at least and a day at most.
func (r *ipPortScanRun) timeLimit() time.Duration {
	hours := 3 * float64(r.portsTotal) / r.checker.rate() / 3600
	return time.Duration(math.Min(math.Max(hours, 1), 24) * float64(time.Hour))
}

const secondsPerPart = 10

func (r *ipPortScanRun) scan(ctx context.Context) error {
	for _, ports := range discoveryPasses(r.discoveryPorts()) {
		var part []*scannedHost
		scanPart := func() error {
			if len(part) == 0 {
				return nil
			}
			ReportScanProgress(ctx, "ip_port_scan", r.scanID, r.portsDone, r.portsTotal, "Finding live hosts on "+portNames(ports), part[0].cidr)
			if err := r.findHosts(ctx, part, ports); err != nil {
				return err
			}
			r.portsDone += len(part) * len(ports)
			part = nil
			return nil
		}
		size := max(1, int(r.checker.rate()*secondsPerPart)/len(ports))
		for ip, cidr := range r.eachAddress(func(ip string) bool { return !r.plan.ShutOut[ip] && r.plan.anyPortInScope(ip, r.discoveryPorts()) }) {
			host := r.hosts[ip]
			if host != nil {
				r.portsDone += len(ports) // scanHosts has checked these ports.
				continue
			}
			if part = append(part, &scannedHost{ip: ip, cidr: cidr, open: map[int]bool{}, web: map[int]bool{}}); len(part) >= size {
				if err := scanPart(); err != nil {
					return err
				}
			}
		}
		if err := scanPart(); err != nil {
			return err
		}
	}
	ReportScanProgress(ctx, "ip_port_scan", r.scanID, r.portsTotal, r.portsTotal, "Finished", "")
	return nil
}

func portNames(ports []int) string {
	if len(ports) <= 2 {
		names := make([]string, len(ports))
		for i, port := range ports {
			names[i] = strconv.Itoa(port)
		}
		return "port " + strings.Join(names, " and ")
	}
	return fmt.Sprintf("%d other ports", len(ports))
}

// findHosts checks the ports of the addresses of one part, and scans the hosts it finds.
func (r *ipPortScanRun) findHosts(ctx context.Context, part []*scannedHost, ports []int) error {
	var mu sync.Mutex
	silent := part
	err := r.checker.repeatUntilHeld(ctx, func() {
		eachAtOnce(ctx, silent, r.plan.Config.MaxConcurrentIPs, func(host *scannedHost) {
			open := r.openPorts(ctx, host.ip, r.plan.portsInScope(host.ip, ports), len(ports), r.plan.Config.HostProbeTimeout)
			mu.Lock()
			defer mu.Unlock()
			for _, port := range open {
				host.open[port] = true
			}
		})
		silent = slices.DeleteFunc(slices.Clone(silent), func(h *scannedHost) bool { return len(h.open) > 0 })
	})
	var found []*scannedHost
	for _, host := range part {
		if len(host.open) > 0 {
			found = append(found, host)
			r.hosts[host.ip] = host
			log.Printf("[IP-PORT-SCAN] [DEBUG] Live IP discovered: %s, open: %v", host.ip, sortedPorts(host.open))
		}
	}
	if len(found) == 0 {
		return err
	}
	eachAtOnce(ctx, found, r.plan.Config.MaxConcurrentPorts, func(host *scannedHost) {
		insertDiscoveredIP(r.scanID, host.ip, host.cidr, sortedPorts(host.open))
	})
	if err != nil {
		return err
	}
	err = r.scanHosts(ctx, found)
	r.save("running")
	return err
}

// scanHosts asks for a page on the ports that are known to be open first: a firewall that has had enough
// of the scan closes them soon after.
func (r *ipPortScanRun) scanHosts(ctx context.Context, hosts []*scannedHost) error {
	ReportScanStep(ctx, "ip_port_scan", r.scanID, r.portsDone, r.portsTotal, "Scanning ports", hosts[0].ip)
	workers := r.plan.Config.MaxConcurrentPorts
	eachAtOnce(ctx, hosts, workers, func(host *scannedHost) { r.findWebServers(ctx, host) })
	err := r.checker.repeatUntilHeld(ctx, func() {
		eachAtOnce(ctx, hosts, workers, func(host *scannedHost) {
			var unknown []int
			for _, port := range append(slices.Clone(r.plan.WebPorts), r.discoveryPorts()...) {
				if !host.open[port] && !slices.Contains(unknown, port) {
					unknown = append(unknown, port)
				}
			}
			open := r.openPorts(ctx, host.ip, r.plan.portsInScope(host.ip, unknown), 10, r.plan.Config.PortScanTimeout)
			for _, port := range open {
				host.open[port] = true
			}
			if len(open) > 0 {
				updateDiscoveredIPPorts(r.scanID, host.ip, sortedPorts(host.open))
				r.findWebServers(ctx, host)
			}
		})
	})
	for _, host := range hosts {
		r.portsScanned += len(r.plan.WebPorts)
		r.webServers += len(host.web)
	}
	return err
}

func (r *ipPortScanRun) findWebServers(ctx context.Context, host *scannedHost) {
	for _, port := range sortedPorts(host.open) {
		if ctx.Err() != nil {
			return
		}
		if _, checked := host.web[port]; checked || !slices.Contains(r.plan.WebPorts, port) {
			continue
		}
		if webServer := checkForWebServiceWithClient(ctx, r.client, r.scanID, host.ip, port); webServer != nil {
			host.web[port] = true
			insertLiveWebServer(r.scanID, *webServer)
		}
	}
}

// openPorts checks up to atOnce ports of one address at the same time.
func (r *ipPortScanRun) openPorts(ctx context.Context, ip string, ports []int, atOnce int, timeout time.Duration) []int {
	if timeout <= 0 {
		timeout = time.Second
	}
	var mu sync.Mutex
	var open []int
	eachAtOnce(ctx, ports, atOnce, func(port int) {
		if r.checker.isOpen(ctx, ip, port, timeout) {
			mu.Lock()
			defer mu.Unlock()
			open = append(open, port)
		}
	})
	return open
}

// eachAtOnce runs work for every item, at most workers at a time, and stops handing out when ctx ends.
func eachAtOnce[T any](ctx context.Context, items []T, workers int, work func(T)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, max(1, workers))
	for _, item := range items {
		select {
		case <-ctx.Done():
		case slots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				work(item)
			}()
			continue
		}
		break
	}
	wg.Wait()
}

func sortedPorts(ports map[int]bool) []int {
	return slices.Sorted(maps.Keys(ports))
}

func (r *ipPortScanRun) save(status string) {
	done := len(r.ranges)
	if status != "success" && r.portsTotal > 0 {
		done = len(r.ranges) * r.portsDone / r.portsTotal
	}
	updateIPPortScanProgress(r.scanID, status, len(r.ranges), done, len(r.hosts), r.portsScanned, r.webServers)
}

// maxAddressesPerRange is a /16.
const maxAddressesPerRange = 65534

func usableAddresses(ipNet *net.IPNet) int {
	ones, bits := ipNet.Mask.Size()
	switch {
	case bits != 32:
		return 0
	case ones >= 31:
		return 1 << (bits - ones)
	}
	return 1<<(bits-ones) - 2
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

func updateDiscoveredIPPorts(scanID, ipAddress string, openPorts []int) {
	if _, err := dbPool.Exec(context.Background(),
		`UPDATE discovered_live_ips SET open_ports = $3 WHERE scan_id = $1 AND ip_address = $2::inet`, scanID, ipAddress, openPorts); err != nil {
		log.Printf("[IP-PORT-SCAN] [ERROR] Failed to save the open ports of %s: %v", ipAddress, err)
	}
}

func insertDiscoveredIP(scanID, ipAddress, networkRange string, openPorts []int) {
	// Resolve hostname for the IP address
	hostname := resolveHostname(ipAddress)

	query := `INSERT INTO discovered_live_ips (scan_id, ip_address, hostname, network_range, open_ports) VALUES ($1, $2, $3, $4, $5)`
	_, err := dbPool.Exec(context.Background(), query, scanID, ipAddress, hostname, networkRange, openPorts)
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

	query := `SELECT scan_id, ip_address, hostname, network_range, open_ports, ping_time_ms, discovered_at 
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

		err := rows.Scan(&ip.ScanID, &ipAddress, &hostname, &ip.NetworkRange, &ip.OpenPorts, &ip.PingTime, &ip.DiscoveredAt)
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
