package utils

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// useOwnServiceAddrs answers the lookups of the framework's own services from a map.
func useOwnServiceAddrs(t *testing.T, byName map[string]string) {
	t.Helper()
	prev := lookupOwnService
	forget := func() {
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
	ownServiceAddrs.Lock()
	ownServiceAddrs.loaded = time.Time{}
	ownServiceAddrs.Unlock()
	if !isOwnServiceAddr(broker) {
		t.Error("the broker's address was forgotten after a failed lookup")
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
}
