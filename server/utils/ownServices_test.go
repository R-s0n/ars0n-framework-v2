package utils

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// useOwnServiceAddrs answers the lookups of the framework's own services from a map.
func useOwnServiceAddrs(t *testing.T, byName map[string]string) {
	t.Helper()
	prev := lookupOwnService
	forget := func() {
		waitForOwnServiceRefresh()
		ownServiceAddrs.Lock()
		ownServiceAddrs.byName, ownServiceAddrs.loaded = nil, time.Time{}
		ownServiceAddrs.Unlock()
	}
	lookupOwnService = func(_ context.Context, name string) ([]netip.Addr, error) {
		if a, ok := byName[name]; ok {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	forget()
	t.Cleanup(func() { lookupOwnService = prev; forget() })
}

func waitForOwnServiceRefresh() {
	for {
		ownServiceAddrs.Lock()
		busy := ownServiceAddrs.refreshing
		ownServiceAddrs.Unlock()
		if !busy {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func setOwnServiceAddrsAge(age time.Duration) {
	ownServiceAddrs.Lock()
	ownServiceAddrs.loaded = time.Now().Add(-age)
	ownServiceAddrs.Unlock()
}

func TestTargetsCannotBeTheFrameworkItself(t *testing.T) {
	useOwnServiceAddrs(t, map[string]string{"docker-broker": "192.0.2.10", "db": "::ffff:192.0.2.11"})
	modes := map[string][2]string{
		"local":                 {"false", "false"},
		"local, private opt-in": {"false", "true"},
		"public":                {"true", "false"},
		"public, private lab":   {"true", "true"},
	}
	for mode, env := range modes {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("ARS0N_PUBLIC_MODE", env[0])
			t.Setenv("ARS0N_ALLOW_PRIVATE_TARGETS", env[1])
			dial := TargetEgressDialContext(&net.Dialer{Timeout: 200 * time.Millisecond})
			for _, addr := range []string{
				"docker-broker:23750", "Docker-Broker.:23750", "db:5432", "api:8443", "mcp-server:3001", "nginx:8080",
				"192.0.2.10:23750", "[::ffff:192.0.2.10]:23750", "192.0.2.11:5432",
				"127.0.0.1:8443", "0.0.0.0:8443", "[::1]:8443",
			} {
				if _, err := dial(context.Background(), "tcp", addr); !errors.Is(err, ErrBlockedDestination) {
					t.Errorf("%s was not refused: %v", addr, err)
				}
			}
		})
	}
}

func TestOtherPrivateTargetsAndTheOracleStayAllowed(t *testing.T) {
	useOwnServiceAddrs(t, map[string]string{"docker-broker": "192.0.2.10"})
	t.Setenv("ARS0N_PUBLIC_MODE", "false")
	t.Setenv("ARS0N_ALLOW_PRIVATE_TARGETS", "false")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	resp, err := NewNoFollowClient(&http.Client{Timeout: 5 * time.Second}).Get(srv.URL)
	if err != nil {
		t.Fatalf("a lab on this machine was refused: %v", err)
	}
	resp.Body.Close()

	dial := TargetEgressDialContext(&net.Dialer{Timeout: 200 * time.Millisecond})
	for _, addr := range []string{"192.0.2.20:80", "oracle:8000"} {
		if _, err := dial(context.Background(), "tcp", addr); errors.Is(err, ErrBlockedDestination) {
			t.Errorf("%s was refused: %v", addr, err)
		}
	}
}

// A lookup that fails for a moment must not open the door.
func TestOwnServiceAddressesSurviveAFailedLookup(t *testing.T) {
	useOwnServiceAddrs(t, map[string]string{"docker-broker": "192.0.2.10"})
	broker := netip.MustParseAddr("192.0.2.10")
	if !isOwnServiceAddr(broker) {
		t.Fatal("the broker's address was not recognised")
	}
	lookupOwnService = func(context.Context, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	}
	for _, age := range []time.Duration{2 * ownServiceAddrsTooOld, 2 * ownServiceAddrsMaxAge} {
		setOwnServiceAddrsAge(age)
		isOwnServiceAddr(broker)
		waitForOwnServiceRefresh()
		if !isOwnServiceAddr(broker) {
			t.Errorf("the broker's address was forgotten after a failed lookup of a list %v old", age)
		}
	}
}

// A port scan has dial timeouts of a second or less. Waiting for a slow lookup inside a dial would make
// it slow and make it miss open ports.
func TestPortScansDoNotWaitForTheGuard(t *testing.T) {
	useOwnServiceAddrs(t, map[string]string{"docker-broker": "192.0.2.10"})
	loadOwnServiceAddrs()
	lookupOwnService = func(context.Context, string) ([]netip.Addr, error) {
		time.Sleep(300 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("192.0.2.77")}, nil
	}
	setOwnServiceAddrsAge(2 * ownServiceAddrsMaxAge)
	start := time.Now()
	for i := 0; i < 5000; i++ {
		_ = refuseOwnService(context.Background(), "tcp4", "192.0.2.20:80", nil)
	}
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Errorf("5000 checks took %v", took)
	}
	waitForOwnServiceRefresh()
	if !isOwnServiceAddr(netip.MustParseAddr("192.0.2.77")) {
		t.Error("the new address was not picked up")
	}
}

// These two build their own connection, so the guard has to be put in by hand.
func TestScanRequestsCannotReachTheFrameworkItself(t *testing.T) {
	useOwnServiceAddrs(t, nil)
	t.Setenv("ARS0N_PUBLIC_MODE", "false")
	const target = "http://docker-broker:23750/v1/healthz"
	out := NewScanClient(nil, time.Second, "", nil).Do(context.Background(), ScanRequest{URL: target})
	if out.Err == nil || !errors.Is(out.Err, ErrBlockedDestination) {
		t.Errorf("ScanClient: %v", out.Err)
	}
	if _, err := SendOrdered(context.Background(), RequestTemplate{Method: "GET", URL: target}); !errors.Is(err, ErrBlockedDestination) {
		t.Errorf("SendOrdered: %v", err)
	}
	if note := preflightTarget(context.Background(), "http://docker-broker:23750", nil).Note; !strings.Contains(note, "does not send requests to this address") {
		t.Errorf("the ffuf preflight does not say why: %q", note)
	}
}

func TestDialTargetTLSReadsTheCertificateOfTheNameAskedFor(t *testing.T) {
	t.Setenv("ARS0N_PUBLIC_MODE", "false")
	asked := make(chan string, 1)
	srv := httptest.NewUnstartedServer(nil)
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		asked <- h.ServerName
		return nil, nil
	}}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	conn, err := dialTargetTLS(context.Background(), "localhost:"+port, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := <-asked; got != "localhost" || len(conn.ConnectionState().PeerCertificates) == 0 {
		t.Errorf("asked for %q, got %d certificates", got, len(conn.ConnectionState().PeerCertificates))
	}
}
