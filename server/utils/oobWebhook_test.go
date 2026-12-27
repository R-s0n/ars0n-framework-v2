package utils

import (
	"bytes"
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

// A saved key was sent to whatever results URL was being tested, so trying out another provider
// handed that provider the rs0n.io key.
func TestSavedWebhookKeyOnlyGoesWhereItWasSavedFor(t *testing.T) {
	ctx := triageTestDB(t)
	seen := map[string]string{}
	receiver := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen[name] = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"data":[]}`))
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	mine, other := receiver("mine"), receiver("other")
	t.Cleanup(func() {
		_, _ = dbPool.Exec(ctx, `UPDATE oob_webhook_settings SET provider = '', listening_url = '', results_url = '', auth_header = '', api_key = ''`)
	})
	post := func(h http.HandlerFunc, body map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/oob-webhook", strings.NewReader(string(raw))))
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		out["http"] = rec.Code
		return out
	}
	save := func(provider, results, header string) map[string]any {
		return post(SaveOOBWebhookSettings, map[string]any{"provider": provider, "listening_url": "https://in.example.com/a", "results_url": results, "auth_header": header})
	}
	if got := save(OOBProviderCustom, mine.URL+"/r", "Authorization: Bearer KEY-1"); got["saved"] != true {
		t.Fatalf("save: %v", got)
	}

	for _, c := range []struct {
		name, provider, url, server, want string
	}{
		{"the saved provider and host", OOBProviderCustom, mine.URL + "/r2", "mine", "Bearer KEY-1"},
		{"another provider", OOBProviderWebhookSite, mine.URL + "/r", "mine", ""},
		{"another host", OOBProviderCustom, other.URL + "/r", "other", ""},
	} {
		seen[c.server] = "not called"
		got := post(TestOOBWebhook, map[string]any{"provider": c.provider, "results_url": c.url, "send_canary": false})
		if seen[c.server] != c.want {
			t.Errorf("testing %s sent %q, want %q (%v)", c.name, seen[c.server], c.want, got)
		}
	}
	if got := resolveRs0nAPIKey(ctx, ""); got != "" {
		t.Errorf("a key saved for another provider would go to rs0n.io: %q", got)
	}

	target := triageTestTarget(t, ctx)
	if _, err := dbPool.Exec(ctx, `INSERT INTO vector_section_settings (scope_target_id, category, settings) VALUES ($1, 'redirect-ssrf', $2)`,
		target, `{"resultsWebhookURL":"`+other.URL+`"}`); err != nil {
		t.Fatal(err)
	}
	section := loadVectorSectionSettings(ctx, target, "redirect-ssrf")
	if section["resultsWebhookURL"] != mine.URL+"/r" || section["resultsAuthHeader"] != "Authorization: Bearer KEY-1" {
		t.Errorf("the global key is mixed with the target's own URL: %v", section)
	}

	if got := save(OOBProviderCustom, mine.URL+"/new", ""); loadGlobalOOBWebhook(ctx).AuthHeader != "Authorization: Bearer KEY-1" {
		t.Errorf("a new path on the same host lost the key: %v", got)
	}

	// With another encryption key the header cannot be read. It is kept on a save, and never sent.
	rightKey := SetTestMasterKEK(bytes.Repeat([]byte{9}, 32), false)
	view := save(OOBProviderCustom, mine.URL+"/other", "")
	if raw, _ := json.Marshal(view["settings"]); !strings.Contains(string(raw), "cannot be read") || strings.Contains(string(raw), "enc:") {
		t.Errorf("the settings do not say that the header cannot be read: %s", raw)
	}
	seen["mine"] = "not called"
	post(TestOOBWebhook, map[string]any{"provider": OOBProviderCustom, "results_url": mine.URL + "/other", "send_canary": false})
	if seen["mine"] != "" {
		t.Errorf("the stored form of the header was sent: %q", seen["mine"])
	}
	rightKey()
	if got := loadGlobalOOBWebhook(ctx).AuthHeader; got != "Authorization: Bearer KEY-1" {
		t.Errorf("saving with another encryption key lost the header: %q", got)
	}
	got := save(OOBProviderWebhookSite, other.URL+"/r", "")
	if rec := loadGlobalOOBWebhook(ctx); rec.hasSecret() {
		t.Errorf("the old key was kept for the new provider: %q %q", rec.AuthHeader, rec.APIKey)
	}
	if msg, _ := got["message"].(string); !strings.Contains(msg, "old key was removed") {
		t.Errorf("the user is not told: %v", got)
	}
}
