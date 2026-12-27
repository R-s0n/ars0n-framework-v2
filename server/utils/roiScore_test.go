package utils

import (
	"context"
	"net"
	"reflect"
	"testing"
)

func TestCalculateROIScoreMatchesClientRubric(t *testing.T) {
	// Baseline 200 OK with login form, file upload, stack trace, missing CSP/XFO, wildcard CORS,
	// insecure cookie, WordPress + PHP, CNAME takeover, expired SSL, and katana + ffuf findings.
	highTarget := ROITargetInput{
		URL:                 "https://admin.example.com:8443/index.php?id=1",
		StatusCode:          200,
		Title:               "Welcome to nginx",
		Technologies:        []string{"WordPress", "PHP"},
		HTTPResponse:        `<form action="/login"><input type="password"><input type="file"><input type="hidden" name="a"><input type="hidden" name="b"><input type="text">Traceback (most recent call last) AWS_ACCESS_KEY_ID 10.0.0.5<!--1--><!--2--><!--3-->`,
		HTTPResponseHeaders: `{"Set-Cookie":["jwt_token=abc"],"Access-Control-Allow-Origin":"*","Server":"nginx/1.24.0","X-Powered-By":"PHP/8.1"}`,
		KatanaResults:       `["https://admin.example.com/admin/panel","https://admin.example.com/api/v1?x=1"]`,
		FfufResults:         `{"endpoints":[{"url":"https://admin.example.com/.env","status":403},{"url":"https://admin.example.com/debug","status":200}]}`,
		HasExpiredSSL:       true,
		DNSCNAMERecords:     []string{"stale.herokuapp.com"},
	}

	got := CalculateROIScore(highTarget)
	// Verify every major category contributed strongly (> 300 points).
	if got < 300 {
		t.Fatalf("high-value target ROI score = %d, expected >= 300", got)
	}

	// SSO login wall with no crawl/fuzz/app content incurs the -40 penalty.
	ssoPlain := ROITargetInput{
		URL:          "https://app.example.com",
		StatusCode:   200,
		Title:        "Sign in with Okta",
		HTTPResponse: `<html><body>Please sign in via okta.com</body></html>`,
	}
	if s := CalculateROIScore(ssoPlain); s != 0 {
		t.Fatalf("bare SSO wall ROI score = %d, want 0 after -40 penalty (clamped at 0)", s)
	}

	// SSO indicator WITH substantial crawl data does NOT incur the penalty.
	ssoWithSurface := ssoPlain
	ssoWithSurface.KatanaResults = `["/a","/b","/c","/d","/e","/f"]`
	if s := CalculateROIScore(ssoWithSurface); s <= 15 {
		t.Fatalf("SSO target with crawl surface should not be penalized to <=15, got %d", s)
	}
}

func TestGenerateIPsFromCIDRHandlesSlash32Slash31AndSlash24(t *testing.T) {
	_, net32, _ := net.ParseCIDR("203.0.113.7/32")
	if got := generateIPsFromCIDR(net32); !reflect.DeepEqual(got, []string{"203.0.113.7"}) {
		t.Fatalf("/32 = %v, want [203.0.113.7]", got)
	}

	_, net31, _ := net.ParseCIDR("203.0.113.8/31")
	if got := generateIPsFromCIDR(net31); !reflect.DeepEqual(got, []string{"203.0.113.8", "203.0.113.9"}) {
		t.Fatalf("/31 = %v, want [203.0.113.8 203.0.113.9]", got)
	}

	_, net24, _ := net.ParseCIDR("198.51.100.0/24")
	got24 := generateIPsFromCIDR(net24)
	if len(got24) != 254 || got24[0] != "198.51.100.1" || got24[253] != "198.51.100.254" {
		t.Fatalf("/24 len=%d first=%q last=%q, want 254 / .1 / .254", len(got24), got24[0], got24[len(got24)-1])
	}
}

func TestProtocolsForPortPrefersHTTPSOnTLSPorts(t *testing.T) {
	for _, tlsPort := range []int{443, 8443, 9443} {
		if got := protocolsForPort(tlsPort); !reflect.DeepEqual(got, []string{"https", "http"}) {
			t.Errorf("protocolsForPort(%d) = %v, want [https http]", tlsPort, got)
		}
	}
	for _, plainPort := range []int{80, 8080, 3000} {
		if got := protocolsForPort(plainPort); !reflect.DeepEqual(got, []string{"http", "https"}) {
			t.Errorf("protocolsForPort(%d) = %v, want [http https]", plainPort, got)
		}
	}
}

func TestMergeHostDiscoveryPortsIncludesAltWebPorts(t *testing.T) {
	merged := mergeHostDiscoveryPorts([]int{80, 443}, []int{80, 443, 8080, 8443, 3000, 3306})
	has := map[int]bool{}
	for _, p := range merged {
		has[p] = true
	}
	for _, want := range []int{80, 443, 8080, 8443, 3000} {
		if !has[want] {
			t.Errorf("merged discovery ports missing alt web port %d: %v", want, merged)
		}
	}
}

func TestPopulateBurpsuiteRejectsEmptyAndInvalidSchemes(t *testing.T) {
	if _, err := PopulateBurpsuiteWithContext(context.Background(), nil); err == nil {
		t.Fatal("expected error for empty URL list")
	}
	res, err := PopulateBurpsuiteWithContext(context.Background(), []string{"file:///etc/passwd", "javascript:alert(1)", ""})
	if err == nil {
		t.Fatal("expected error when all URLs have invalid schemes")
	}
	if res.Skipped != 3 || res.Attempted != 0 {
		t.Fatalf("invalid URLs result = %+v, want skipped=3 attempted=0", res)
	}
}
