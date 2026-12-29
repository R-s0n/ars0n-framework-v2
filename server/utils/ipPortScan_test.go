package utils

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func testRun(checker *portChecker, limit int, cidrs ...string) *ipPortScanRun {
	plan := ipPortScanDefaultPlan()
	plan.Config.MaxIPsPerRange = limit
	r := &ipPortScanRun{plan: plan, checker: checker, hosts: map[string]*scannedHost{}}
	for _, cidr := range cidrs {
		r.ranges = append(r.ranges, ConsolidatedNetworkRange{CIDRBlock: cidr})
	}
	return r
}

func TestPortScanWalksEveryAddressOnce(t *testing.T) {
	anyAddress := func(string) bool { return true }
	count := func(r *ipPortScanRun) (n int, last string) {
		seen := map[string]bool{}
		for ip := range r.eachAddress(anyAddress) {
			if seen[ip] {
				t.Fatalf("%s came twice", ip)
			}
			seen[ip], last = true, ip
			n++
		}
		return n, last
	}
	if n, last := count(testRun(nil, 65534, "198.18.0.0/17")); n != 32766 || last != "198.18.127.254" {
		t.Errorf("a /17 gave %d addresses up to %s, want 32766 up to 198.18.127.254", n, last)
	}
	// .1 to .254 are in the /23 too. .255 and .0 are not hosts of the /24.
	if n, _ := count(testRun(nil, 65534, "198.18.0.0/24", "198.18.0.0/23", "bad", "2001:db8::/32")); n != 510 {
		t.Errorf("a /24 inside a /23 gave %d addresses, want 510", n)
	}
	// The first range stops after 10 addresses, so the second one must bring the rest of its own.
	if n, _ := count(testRun(nil, 10, "198.18.0.0/23", "198.18.1.0/24")); n != 20 {
		t.Errorf("two ranges with a limit of 10 gave %d addresses, want 20", n)
	}
	if got := cutShortNote([]string{"a", "b", "c", "d", "e", "f", "g"}, 10); got != "Only the first 10 addresses were scanned of a, b, c, d, e and 2 more." {
		t.Errorf("the note does not say what was left out: %q", got)
	}
}

func TestPortScanAsksForWebPortsFirst(t *testing.T) {
	got := discoveryPasses([]int{22, 443, 8080, 80})
	if want := [][]int{{443, 80}, {22, 8080}}; !reflect.DeepEqual(got, want) {
		t.Errorf("passes = %v, want %v", got, want)
	}
	if got := discoveryPasses([]int{22}); !reflect.DeepEqual(got, [][]int{{22}}) {
		t.Errorf("passes = %v, want one", got)
	}
}

// crowdedConnection imitates the way out of Docker Desktop: only so many connections can be half open,
// they stay after the caller gave up, and beyond that every new connection is dropped.
type crowdedConnection struct {
	limit    int64
	stays    time.Duration
	halfOpen atomic.Int64
	open     map[string]bool
	dropped  atomic.Int64
}

func (c *crowdedConnection) connect(ctx context.Context, addr string) error {
	if c.halfOpen.Add(1) > c.limit {
		c.halfOpen.Add(-1)
		c.dropped.Add(1)
		<-ctx.Done()
		return ctx.Err()
	}
	if c.open[addr] {
		c.halfOpen.Add(-1)
		return nil
	}
	time.AfterFunc(c.stays, func() { c.halfOpen.Add(-1) })
	<-ctx.Done()
	return ctx.Err()
}

func TestPortScanFindsHostsOnACrowdedConnection(t *testing.T) {
	way := &crowdedConnection{limit: 200, stays: 500 * time.Millisecond, open: map[string]bool{"control:443": true}}
	var part []*scannedHost
	for i := range 400 {
		ip := fmt.Sprintf("198.18.%d.%d", i/250, i%250+1)
		part = append(part, &scannedHost{ip: ip, open: map[int]bool{}, web: map[int]bool{}})
		if i%20 == 19 { // 20 hosts
			way.open[ip+":443"] = true
		}
	}
	checker := &portChecker{connect: way.connect, controls: []string{"control:443"}, controlEvery: 50 * time.Millisecond, perSecond: 2400}
	r := testRun(checker, 0)
	silent := part
	err := checker.repeatUntilHeld(t.Context(), func() {
		eachAtOnce(t.Context(), silent, 400, func(h *scannedHost) {
			for _, port := range r.openPorts(t.Context(), h.ip, []int{443, 80}, 2, 300*time.Millisecond) {
				h.open[port] = true
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, h := range part {
		if h.open[443] {
			found++
		}
	}
	if way.dropped.Load() == 0 {
		t.Fatal("nothing was dropped, so this test shows nothing")
	}
	if found != 20 || checker.rate() >= 2400 {
		t.Errorf("found %d of 20 hosts at %.0f connections a second", found, checker.rate())
	}
}

func TestPortScanSaysThatTheConnectionIsGone(t *testing.T) {
	checker := &portChecker{perSecond: 1000, controls: []string{"control:443"}, connect: func(ctx context.Context, _ string) error {
		return errors.New("network is unreachable")
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if checker.connectionHeld(ctx, func() { time.Sleep(2500 * time.Millisecond) }) {
		t.Error("no control point answered, and the connection still counts as working")
	}
	checker.controls = nil
	checker.speedUp()
	if checker.rate() != 1000 {
		t.Errorf("a scan that was never slowed down got faster: %.0f", checker.rate())
	}
	checker.fullSpeed, checker.perSecond = 300, 150
	for range 20 {
		checker.speedUp()
	}
	if checker.rate() != 300 {
		t.Errorf("after 20 good parts the speed is %.0f, want 300 again", checker.rate())
	}
	if !checker.connectionHeld(ctx, func() {}) {
		t.Error("without control points the scan has to go on")
	}
}

func TestDockerDesktopProxyIsFoundBesideTheComputer(t *testing.T) {
	for computer, want := range map[string]string{
		"192.168.65.254": "192.168.65.1:3128",
		"10.20.30.254":   "10.20.30.1:3128",
		"172.17.0.1":     "", // Docker without Docker Desktop
	} {
		if got := proxyBeside(netip.MustParseAddr(computer)); got != want {
			t.Errorf("for the computer at %s the proxy is %q, want %q", computer, got, want)
		}
	}
}

func TestProxyGetsOnlyPublicAddresses(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.Host)
		mu.Unlock()
		if r.Host != "8.8.4.4:443" {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer proxy.Close()
	connect := connectThrough(proxy.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := connect(ctx, "8.8.4.4:443"); err != nil {
		t.Errorf("an open port was reported as closed: %v", err)
	}
	if err := connect(ctx, "8.8.4.4:80"); err == nil {
		t.Error("a port the proxy could not reach was reported as open")
	}
	for _, private := range []string{"127.0.0.1:9", "10.0.0.1:443", "192.168.65.254:22", "169.254.169.254:80", "[::1]:9"} {
		_ = connect(ctx, private)
	}
	if want := []string{"CONNECT 8.8.4.4:443", "CONNECT 8.8.4.4:80"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("the proxy was asked for %v, want only %v", asked, want)
	}
}

// The whole scan, against this computer: a web server far behind the 254th address, one whose port
// closes right after it was found, and a port that is open but never answers a request.
func TestIPPortScanEndToEnd(t *testing.T) {
	ctx := companyTestDB(t)
	target, scan := companyTestTarget(t, ctx), uuid.NewString()

	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<title>Far away</title>")
	}))
	web.Listener.Close()
	listen := func(addr string) net.Listener {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("cannot listen on %s: %v", addr, err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	web.Listener = listen("127.77.1.200:8080")
	web.Start()
	defer web.Close()
	silent := listen("127.77.0.9:9443")
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()

	var mu sync.Mutex
	asked := map[string]int{}
	before := choosePortChecker
	t.Cleanup(func() { choosePortChecker = before })
	choosePortChecker = func(context.Context) *portChecker {
		return &portChecker{perSecond: 50000, connect: func(ctx context.Context, addr string) error {
			mu.Lock()
			asked[addr]++
			again := asked[addr] > 1
			mu.Unlock()
			switch {
			case addr == "127.77.1.200:8080" && again:
				return errors.New("the firewall has had enough")
			case addr == "127.77.1.200:8080", addr == "127.77.0.9:9443":
				return connectDirectly(ctx, addr)
			}
			return errors.New("closed")
		}}
	}
	companyMustExec(t, ctx, `INSERT INTO consolidated_network_ranges (scope_target_id, cidr_block, asn, organization, description, country, source, scan_type) VALUES
		($1, '127.77.0.0/23', '', '', '', '', 'test', 'net'), ($1, '127.77.1.0/24', '', '', '', '', 'test', 'net')`, target)
	companyMustExec(t, ctx, `INSERT INTO company_tool_settings (scope_target_id, tool, settings) VALUES ($1, 'ip_port_scan', '{"webServiceTimeout": 500, "maxIpsPerRange": 500}')`, target)
	companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'pending')`, scan, target)

	ExecuteIPPortScan(scan, target)

	assertStrings(t, companyColumn(t, ctx, `SELECT CONCAT_WS(' ', status, total_ips_discovered, live_web_servers_found, progress_done, progress_total, error_message)
		FROM ip_port_scans WHERE scan_id = $1`, scan), []string{"success 2 1 10200 10200 Only the first 500 addresses were scanned of 127.77.0.0/23."}, "the scan")
	assertStrings(t, companyColumn(t, ctx, `SELECT host(ip_address) || ' ' || open_ports::text FROM discovered_live_ips WHERE scan_id = $1 ORDER BY ip_address`, scan),
		[]string{"127.77.0.9 {9443}", "127.77.1.200 {8080}"}, "live addresses")
	assertStrings(t, companyColumn(t, ctx, `SELECT url || ' ' || title FROM live_web_servers WHERE scan_id = $1`, scan),
		[]string{"http://127.77.1.200:8080 Far away"}, "web servers")
}

func TestMetabigorLeavesOutNamesInTheMiddleOfAWord(t *testing.T) {
	for _, tt := range []struct {
		organization, name string
		want               bool
	}{
		{"ACME-AS Acme Corporation", "acme", true},
		{"ACMESTORES-2", "Acme", true},
		{"AS-ACME Holding", "Acme", true},
		{"BIGACMEPLC-AS-AP BIGACME PLC.", "Acme", false},
		{"BIGACME-AS Acme of Somewhere", "Acme", true},
		{"Example Holding", "Acme", true},
		{"ÉACME", "acme", false},
		{"Acme", "", true},
	} {
		if got := nameStartsAWord(tt.organization, tt.name); got != tt.want {
			t.Errorf("nameStartsAWord(%q, %q) = %v, want %v", tt.organization, tt.name, got, tt.want)
		}
	}
}
