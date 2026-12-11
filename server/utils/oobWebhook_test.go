package utils

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMaskOOBSecret(t *testing.T) {
	if got := maskOOBSecret("rsk_live_0123456789abcdef9876"); strings.Contains(got, "0123456789") || !strings.HasSuffix(got, "9876") {
		t.Fatalf("unexpected masked api key: %q", got)
	}
	if got := maskOOBSecret("Authorization: Bearer rsk_live_supersecretvalue42ab"); strings.Contains(got, "supersecret") || !strings.HasPrefix(got, "Authorization:") || !strings.HasSuffix(got, "42ab") {
		t.Fatalf("unexpected masked auth header: %q", got)
	}
	if got := maskOOBSecret("short"); got != "****" {
		t.Fatalf("expected **** for short secret, got %q", got)
	}
}

func TestAppendPollAfterParam(t *testing.T) {
	since := time.Date(2026, 12, 11, 10, 30, 0, 0, time.UTC)
	got := appendPollAfterParam("https://api.rs0n.io/v1/webhook/captures", "after", since)
	if !strings.Contains(got, "after=2026-12-11T10%3A30%3A00Z") {
		t.Fatalf("expected RFC3339 after param, got %q", got)
	}
	// Existing param must not be clobbered
	existing := appendPollAfterParam("https://api.rs0n.io/v1/webhook/captures?after=2026-01-01T00:00:00Z", "after", since)
	if !strings.Contains(existing, "2026-01-01T00:00:00Z") {
		t.Fatalf("expected existing after param preserved, got %q", existing)
	}
}

func TestCheckWebhookResultsSince_Rs0nIO_HTTPAndDNS(t *testing.T) {
	var seenAuth, seenAfter string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenAfter = r.URL.Query().Get("after")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count": 2,
			"now":   "2026-12-11T11:00:00.000Z",
			"data": []map[string]any{
				{
					"id":         "cap-http",
					"receivedAt": "2026-12-11T10:59:10Z",
					"protocol":   "https",
					"sourceIp":   "203.0.113.42",
					"label":      "hunterbox",
					"sealed":     "server",
					"record": map[string]any{
						"protocol": "https",
						"http": map[string]any{
							"method": "GET",
							"host":   "hunterbox.rs0n.observer",
							"path":   "/rs0nabcd1234efgh5678p000",
						},
					},
				},
				{
					"id":         "cap-dns",
					"receivedAt": "2026-12-11T10:59:20Z",
					"protocol":   "dns",
					"sourceIp":   "198.51.100.9",
					"label":      "hunterbox",
					"sealed":     "server",
					"record": map[string]any{
						"protocol": "dns",
						"dns": map[string]any{
							"qname":      "rs0nabcd1234efgh5678p001.hunterbox.rs0n.observer",
							"qtype":      "A",
							"exfilLabel": "rs0nabcd1234efgh5678p001",
							"labels":     []string{"rs0nabcd1234efgh5678p001"},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	since := time.Date(2026, 12, 11, 10, 55, 0, 0, time.UTC)
	hits, err := CheckWebhookResultsSince(context.Background(), map[string]any{
		"resultsWebhookURL":     srv.URL,
		"resultsAuthHeader":     "Authorization: Bearer rsk_live_testtoken",
		"webhookProvider":       OOBProviderRs0nIO,
		"webhookPollAfterParam": "after",
	}, map[string]string{
		"rs0nabcd1234efgh5678p000": "vec-http",
		"rs0nabcd1234efgh5678p001": "vec-dns",
		"rs0nabcd1234efgh5678p999": "vec-miss",
	}, since)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if seenAuth != "Bearer rsk_live_testtoken" {
		t.Fatalf("expected bearer auth header, got %q", seenAuth)
	}
	if seenAfter != "2026-12-11T10:55:00Z" {
		t.Fatalf("expected ?after cursor, got %q", seenAfter)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 hits (HTTP + DNS), got %d: %+v", len(hits), hits)
	}
	byTok := map[string]WebhookHit{}
	for _, h := range hits {
		byTok[h.Token] = h
	}
	if !strings.Contains(byTok["rs0nabcd1234efgh5678p000"].Detail, "HTTPS callback from 203.0.113.42") {
		t.Fatalf("missing HTTP hit detail: %+v", byTok["rs0nabcd1234efgh5678p000"])
	}
	if !strings.Contains(byTok["rs0nabcd1234efgh5678p001"].Detail, "DNS callback from 198.51.100.9") {
		t.Fatalf("missing DNS hit detail: %+v", byTok["rs0nabcd1234efgh5678p001"])
	}
}

func TestCheckWebhookResultsSince_GenericAndErrors(t *testing.T) {
	// Generic plain-text / webhook.site fallback
	genericSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"url":"https://webhook.site/abc/rs0n11112222p000"}]}`))
	}))
	defer genericSrv.Close()

	hits, err := CheckWebhookResultsSince(context.Background(), map[string]any{
		"resultsWebhookURL": genericSrv.URL,
	}, map[string]string{"rs0n11112222p000": "vec-1"}, time.Time{})
	if err != nil || len(hits) != 1 || hits[0].Raw != "vec-1" {
		t.Fatalf("expected generic fallback hit, got hits=%+v err=%v", hits, err)
	}

	// 302 login redirect must fail explicitly
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://webhook.site/login", http.StatusFound)
	}))
	defer redirSrv.Close()
	if _, err := CheckWebhookResultsSince(context.Background(), map[string]any{"resultsWebhookURL": redirSrv.URL}, map[string]string{"tok": "v"}, time.Time{}); err == nil || !strings.Contains(err.Error(), "redirected") {
		t.Fatalf("expected 302 redirect error, got %v", err)
	}

	// 401 unauthorized must surface clear auth error
	unauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauthSrv.Close()
	if _, err := CheckWebhookResultsSince(context.Background(), map[string]any{"resultsWebhookURL": unauthSrv.URL}, map[string]string{"tok": "v"}, time.Time{}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 auth error, got %v", err)
	}
}
