package utils

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// MaxBundleCompressedBytes caps compressed .rs0n downloads from URLs.
	MaxBundleCompressedBytes int64 = 2 << 30 // 2 GB
	// MaxBundleDecompressedBytes caps in-memory decompression for URL, base64, debug, and legacy v1 imports.
	MaxBundleDecompressedBytes int64 = 512 << 20 // 512 MB
	// MaxBundleStreamBytes caps total decompressed bytes processed by streaming v2 uploads to stop gzip bombs.
	MaxBundleStreamBytes int64 = 4 << 30 // 4 GB
	// MaxBase64ImportBodyBytes caps JSON request bodies carrying base64-encoded .rs0n payloads.
	MaxBase64ImportBodyBytes int64 = 128 << 20 // 128 MB
)

var (
	// ErrBlockedDestination is returned when an outbound URL resolves to a loopback, private, link-local, or reserved IP.
	ErrBlockedDestination = errors.New("destination address is blocked")
	// ErrDecompressedLimitExceeded is returned when decompressed input exceeds the configured safety limit.
	ErrDecompressedLimitExceeded = errors.New("decompressed payload exceeds size limit")
)

var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This" network (RFC 1122)
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / shared address space (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),     // IPv4 loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 link-local / cloud metadata (IMDS)
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918 private
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918 private
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmark testing
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / broadcast
	netip.MustParsePrefix("::/128"),          // IPv6 unspecified
	netip.MustParsePrefix("::1/128"),         // IPv6 loopback
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix
	netip.MustParsePrefix("100::/64"),        // Discard-only
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("fc00::/7"),        // IPv6 unique local (ULA)
	netip.MustParsePrefix("fe80::/10"),       // IPv6 link-local
	netip.MustParsePrefix("ff00::/8"),        // IPv6 multicast
}

// IsBlockedIP reports whether ip belongs to loopback, private, link-local, metadata, multicast, or reserved ranges.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsBlockedAddr(addr)
}

// IsBlockedAddr reports whether addr (including IPv4-mapped IPv6) falls inside any blocked range.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateExternalURL verifies that rawURL is an http/https URL whose hostname is not a local/internal
// alias or a blocked IP literal. Callers should pair this with NewSafeHTTPClient so DNS resolution
// and redirects are also validated against blocked IP ranges.
func ValidateExternalURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid URL format: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("only http and https URLs are supported")
	}
	if u.User != nil {
		return nil, fmt.Errorf("URLs with embedded credentials are not allowed")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return nil, fmt.Errorf("URL host is required")
	}
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") {
		return nil, fmt.Errorf("%w: host %q is not allowed", ErrBlockedDestination, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsBlockedAddr(addr) {
			return nil, fmt.Errorf("%w: IP %s is not allowed", ErrBlockedDestination, addr)
		}
	}
	return u, nil
}

// SafeDialContext resolves host via DNS, rejects any address in blocked ranges, and dials the
// validated IP directly so DNS rebinding cannot redirect the connection to an internal host.
func SafeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}
		cleanHost := strings.ToLower(strings.TrimSuffix(host, "."))
		if cleanHost == "" ||
			cleanHost == "localhost" ||
			strings.HasSuffix(cleanHost, ".localhost") ||
			strings.HasSuffix(cleanHost, ".local") ||
			strings.HasSuffix(cleanHost, ".internal") {
			return nil, fmt.Errorf("%w: host %q is not allowed", ErrBlockedDestination, host)
		}

		// Handle literal IPs directly without DNS lookup.
		if ipAddr, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
			if IsBlockedAddr(ipAddr) {
				return nil, fmt.Errorf("%w: IP %s is not allowed", ErrBlockedDestination, ipAddr)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.Unmap().String(), port))
		}

		ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}

		var allowed []net.IP
		for _, ipAddr := range ips {
			if IsBlockedIP(ipAddr.IP) {
				return nil, fmt.Errorf("%w: host %q resolved to blocked IP %s", ErrBlockedDestination, host, ipAddr.IP)
			}
			allowed = append(allowed, ipAddr.IP)
		}

		var lastErr error
		for _, ip := range allowed {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// IsCloudMetadataAddr reports whether addr targets a cloud instance metadata endpoint
// (AWS/GCP/Azure/DigitalOcean 169.254.169.254, AWS ECS 169.254.170.2, AWS IPv6 IMDS fd00:ec2::254).
func IsCloudMetadataAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a == netip.MustParseAddr("169.254.169.254") ||
		a == netip.MustParseAddr("169.254.170.2") ||
		a == netip.MustParseAddr("fd00:ec2::254") {
		return true
	}
	return false
}

func isCloudMetadataHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "metadata.google.internal" ||
		h == "metadata.goog" ||
		h == "metadata" ||
		h == "instance-data"
}

func allowPrivateTargets() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARS0N_ALLOW_PRIVATE_TARGETS")))
	return v == "true" || v == "1" || v == "yes"
}

// TargetEgressDialContext enforces SSRF egress protection for control-plane target HTTP clients:
//   - The framework's own services (ownServices.go) are ALWAYS blocked, by name and by address.
//   - Cloud IMDS endpoints (169.254.169.254, 169.254.170.2, fd00:ec2::254, metadata.google.internal)
//     are ALWAYS blocked unconditionally (even in local mode or with ARS0N_ALLOW_PRIVATE_TARGETS=true).
//   - In ARS0N_PUBLIC_MODE=true (unless ARS0N_ALLOW_PRIVATE_TARGETS=true), delegates to SafeDialContext
//     to block loopback, RFC1918 private, link-local, CGNAT, and DNS rebinding to internal hosts.
//   - In local dev / lab mode (non-public or ARS0N_ALLOW_PRIVATE_TARGETS=true), pins DNS and blocks
//     only cloud metadata and own services while still allowing localhost/RFC1918 test labs.
func TargetEgressDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	guarded := *dialer
	guarded.ControlContext = refuseOwnService
	dialer = &guarded
	strictDial := SafeDialContext(dialer)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(addr); err == nil && isOwnServiceName(host) {
			return nil, fmt.Errorf("%w: %q is a service of the framework itself", ErrBlockedDestination, host)
		}
		if IsPublicMode() && !allowPrivateTargets() {
			return strictDial(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}
		if isCloudMetadataHostname(host) {
			return nil, fmt.Errorf("%w: cloud metadata host %q is blocked", ErrBlockedDestination, host)
		}
		cleanHost := strings.ToLower(strings.TrimSuffix(host, "."))
		if ipAddr, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
			if IsCloudMetadataAddr(ipAddr) {
				return nil, fmt.Errorf("%w: cloud metadata IP %s is blocked", ErrBlockedDestination, ipAddr)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		for _, ipAddr := range ips {
			if a, ok := netip.AddrFromSlice(ipAddr.IP); ok && IsCloudMetadataAddr(a) {
				return nil, fmt.Errorf("%w: host %q resolved to cloud metadata IP %s", ErrBlockedDestination, host, ipAddr.IP)
			}
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// dialTargetTLS opens a TLS connection to a target and accepts any certificate.
func dialTargetTLS(ctx context.Context, addr string, timeout time.Duration) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	raw, err := TargetEgressDialContext(nil)(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// WrapTransportWithEgressGuard returns a cloned *http.Transport with TargetEgressDialContext wired
// whenever base is nil or an *http.Transport without an explicit DialContext. Custom mock
// RoundTrippers (used in unit tests) pass through untouched.
func WrapTransportWithEgressGuard(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.DialContext = TargetEgressDialContext(&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second})
		return tr
	}
	if tr, ok := base.(*http.Transport); ok && tr.DialContext == nil {
		cloned := tr.Clone()
		cloned.DialContext = TargetEgressDialContext(&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second})
		return cloned
	}
	return base
}

// anyCertificateTransport is the guarded transport for looking at a target's sites. It takes any certificate,
// as httpx does: a site whose certificate is expired or made for another name still answers, and its answer
// is what the scan is there to record. The certificate itself is judged separately.
func anyCertificateTransport() http.RoundTripper {
	transport := WrapTransportWithEgressGuard(nil).(*http.Transport)
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	return transport
}

// NewSafeHTTPClient builds an HTTP client that blocks SSRF to loopback, RFC 1918, link-local,
// cloud metadata, and internal hosts on both the initial request and every redirect hop.
func NewSafeHTTPClient(timeout time.Duration, maxRedirects int) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if maxRedirects < 0 {
		maxRedirects = 0
	}
	transport := &http.Transport{
		DialContext:           SafeDialContext(&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			if _, err := ValidateExternalURL(req.URL.String()); err != nil {
				return fmt.Errorf("redirect target rejected: %w", err)
			}
			return nil
		},
	}
}

// ReadAllLimited reads from r up to maxBytes, returning ErrDecompressedLimitExceeded if more bytes exist.
func ReadAllLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, ErrDecompressedLimitExceeded
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w (max %d bytes)", ErrDecompressedLimitExceeded, maxBytes)
	}
	return data, nil
}

// DecompressGzipLimited decompresses a gzip stream with a hard upper bound on output bytes.
func DecompressGzipLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	return ReadAllLimited(gz, maxBytes)
}

// LimitedStreamReader wraps r and returns ErrDecompressedLimitExceeded once more than maxBytes are read.
type LimitedStreamReader struct {
	R         io.Reader
	Remaining int64
	Max       int64
}

func NewLimitedStreamReader(r io.Reader, maxBytes int64) *LimitedStreamReader {
	return &LimitedStreamReader{R: r, Remaining: maxBytes, Max: maxBytes}
}

func (l *LimitedStreamReader) Read(p []byte) (int, error) {
	if l.Remaining <= 0 {
		var probe [1]byte
		n, err := l.R.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("%w (max %d bytes)", ErrDecompressedLimitExceeded, l.Max)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.Remaining {
		p = p[:l.Remaining]
	}
	n, err := l.R.Read(p)
	l.Remaining -= int64(n)
	return n, err
}
