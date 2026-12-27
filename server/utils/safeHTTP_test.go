package utils

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.255",
		"192.168.1.1",
		"169.254.169.254", // Cloud IMDS
		"100.64.0.1",      // CGNAT
		"0.0.0.0",
		"224.0.0.1",
		"255.255.255.255",
		"::1",
		"::",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.5",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !IsBlockedIP(ip) {
			t.Errorf("expected IP %s to be blocked", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if IsBlockedIP(ip) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}
}

func TestValidateExternalURL(t *testing.T) {
	bad := []string{
		"",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/",
		"http://localhost/backup.rs0n",
		"https://foo.localhost/backup.rs0n",
		"http://host.docker.internal:8443/backup.rs0n",
		"http://postgres.local/backup.rs0n",
		"http://127.0.0.1:8443/backup.rs0n",
		"http://169.254.169.254/latest/meta-data/backup.rs0n",
		"http://10.0.0.5/backup.rs0n",
		"http://172.17.0.2/backup.rs0n",
		"http://[::1]/backup.rs0n",
		"http://[::ffff:169.254.169.254]/backup.rs0n",
		"https://user:pass@example.com/backup.rs0n",
	}
	for _, raw := range bad {
		if _, err := ValidateExternalURL(raw); err == nil {
			t.Errorf("ValidateExternalURL(%q) unexpectedly succeeded", raw)
		}
	}

	good := []string{
		"https://example.com/snapshots/target.rs0n",
		"http://93.184.216.34/target.rs0n",
	}
	for _, raw := range good {
		if _, err := ValidateExternalURL(raw); err != nil {
			t.Errorf("ValidateExternalURL(%q) failed: %v", raw, err)
		}
	}
}

func TestSafeHTTPClientBlocksLoopbackAndRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewSafeHTTPClient(5*time.Second, 3)
	resp, err := client.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected SafeHTTPClient to block loopback request to %s", srv.URL)
	}
	if !errors.Is(err, ErrBlockedDestination) {
		t.Fatalf("expected ErrBlockedDestination, got: %v", err)
	}

	// Verify SafeDialContext directly rejects localhost DNS and loopback IPs.
	dial := SafeDialContext(&net.Dialer{Timeout: time.Second})
	if _, derr := dial(context.Background(), "tcp", "127.0.0.1:80"); !errors.Is(derr, ErrBlockedDestination) {
		t.Fatalf("expected ErrBlockedDestination on 127.0.0.1, got: %v", derr)
	}
	if _, derr := dial(context.Background(), "tcp", "localhost:80"); !errors.Is(derr, ErrBlockedDestination) {
		t.Fatalf("expected ErrBlockedDestination on localhost, got: %v", derr)
	}
}

func TestDecompressGzipLimitedStopsBomb(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	// Write 64 KB of zeroes (compresses to ~100 bytes).
	payload := bytes.Repeat([]byte("A"), 64*1024)
	if _, err := gz.Write(payload); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	// Cap smaller than payload must fail with ErrDecompressedLimitExceeded.
	if _, err := DecompressGzipLimited(bytes.NewReader(buf.Bytes()), 1024); !errors.Is(err, ErrDecompressedLimitExceeded) {
		t.Fatalf("expected ErrDecompressedLimitExceeded, got: %v", err)
	}

	// Cap equal to payload must succeed cleanly.
	out, err := DecompressGzipLimited(bytes.NewReader(buf.Bytes()), int64(len(payload)))
	if err != nil {
		t.Fatalf("expected clean decompress at exact limit, got: %v", err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("decompressed content mismatch")
	}

	// LimitedStreamReader must also enforce the ceiling without buffering everything.
	gzReader, err := gzip.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gzReader.Close()
	_, err = io.ReadAll(NewLimitedStreamReader(gzReader, 4096))
	if !errors.Is(err, ErrDecompressedLimitExceeded) {
		t.Fatalf("expected ErrDecompressedLimitExceeded from LimitedStreamReader, got: %v", err)
	}
}

func TestTargetEgressDialContextBlocksIMDSAlwaysAndRFC1918InPublicMode(t *testing.T) {
	// 1. Even in local mode with ARS0N_ALLOW_PRIVATE_TARGETS=true, cloud IMDS is ALWAYS blocked.
	t.Setenv("ARS0N_PUBLIC_MODE", "false")
	t.Setenv("ARS0N_ALLOW_PRIVATE_TARGETS", "true")
	dial := TargetEgressDialContext(&net.Dialer{Timeout: time.Second})
	for _, imds := range []string{"169.254.169.254:80", "169.254.170.2:80", "[fd00:ec2::254]:80", "metadata.google.internal:80"} {
		if _, err := dial(context.Background(), "tcp", imds); !errors.Is(err, ErrBlockedDestination) {
			t.Errorf("expected cloud IMDS %s blocked even in local mode, got: %v", imds, err)
		}
	}

	// 2. In public mode without private target opt-in, loopback and RFC1918 are blocked.
	t.Setenv("ARS0N_PUBLIC_MODE", "true")
	t.Setenv("ARS0N_ALLOW_PRIVATE_TARGETS", "false")
	pubDial := TargetEgressDialContext(&net.Dialer{Timeout: time.Second})
	for _, priv := range []string{"127.0.0.1:8080", "10.0.0.5:80", "192.168.1.1:443", "172.16.0.10:80", "localhost:8443"} {
		if _, err := pubDial(context.Background(), "tcp", priv); !errors.Is(err, ErrBlockedDestination) {
			t.Errorf("expected private/loopback %s blocked in public mode, got: %v", priv, err)
		}
	}
}

// A 2 GB bundle takes longer than the 30 seconds allowed for connecting and answering.
func TestImportDownloadMayOutlastTheAnswerTimeout(t *testing.T) {
	client := newImportDownloadClient()
	if client.Timeout != 0 {
		t.Errorf("client timeout %v also covers reading the file", client.Timeout)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr.ResponseHeaderTimeout != 30*time.Second || tr.DialContext == nil {
		t.Errorf("lost the answer timeout or the address checks: %+v", client.Transport)
	}
}
