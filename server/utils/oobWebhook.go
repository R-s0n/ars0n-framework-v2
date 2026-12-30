package utils

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Global Out-of-Band (OOB) & Webhook configuration for Ars0n Framework v2.
//
// Supports any HTTP-pollable OOB receiver (rs0n.io OAST, Webhook.site, Interactsh, Burp
// Collaborator, Pipedream, RequestBin, or self-hosted receivers). Stored once globally in
// oob_webhook_settings and inherited automatically by per-target SSRF / Open Redirect scans
// unless overridden on a specific target. Secrets (API keys, auth headers) are NEVER echoed
// back in plaintext on GET responses and never logged.

const (
	OOBProviderRs0nIO           = "rs0n_io"
	OOBProviderWebhookSite      = "webhook_site"
	OOBProviderInteractsh       = "interactsh"
	OOBProviderBurpCollaborator = "burp_collaborator"
	OOBProviderCustom           = "custom"

	rs0nAPIBaseURL = "https://api.rs0n.io/v1/webhook"
)

var validOOBProviders = map[string]bool{
	"":                          true,
	OOBProviderRs0nIO:           true,
	OOBProviderWebhookSite:      true,
	OOBProviderInteractsh:       true,
	OOBProviderBurpCollaborator: true,
	OOBProviderCustom:           true,
}

// OOBWebhookRecord is the internal DB representation (may carry live secrets in memory only).
type OOBWebhookRecord struct {
	Provider       string
	ListeningURL   string
	ResultsURL     string
	AuthHeader     string
	APIKey         string
	CollectorLabel string
	CollectorHost  string
	EncryptionMode string
	WildcardDNS    bool
	PollAfterParam string
	VerifiedAt     *time.Time
	UpdatedAt      *time.Time
	// The stored value of a secret that the encryption key in use cannot open. It is never sent
	// anywhere, only kept when the settings are saved again.
	sealedAuthHeader string
	sealedAPIKey     string
}

// unreadableSecretPreview stands where the last characters of a saved secret normally do.
const unreadableSecretPreview = "cannot be read with the current encryption key"

// OOBWebhookPublicView is the safe, secret-masked view returned to the UI and MCP server.
type OOBWebhookPublicView struct {
	Provider          string `json:"provider"`
	ListeningURL      string `json:"listening_url"`
	ResultsURL        string `json:"results_url"`
	HasAuthHeader     bool   `json:"has_auth_header"`
	AuthHeaderPreview string `json:"auth_header_preview,omitempty"`
	HasAPIKey         bool   `json:"has_api_key"`
	APIKeyPreview     string `json:"api_key_preview,omitempty"`
	CollectorLabel    string `json:"collector_label,omitempty"`
	CollectorHost     string `json:"collector_host,omitempty"`
	EncryptionMode    string `json:"encryption_mode,omitempty"`
	WildcardDNS       bool   `json:"wildcard_dns"`
	PollAfterParam    string `json:"poll_after_param,omitempty"`
	Configured        bool   `json:"configured"`
	CanPoll           bool   `json:"can_poll"`
	VerifiedAt        string `json:"verified_at,omitempty"`
	UpdatedAt         string `json:"updated_at,omitempty"`
}

func maskOOBSecret(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if name, val, ok := strings.Cut(s, ":"); ok {
		v := strings.TrimSpace(val)
		if len(v) <= 8 {
			return strings.TrimSpace(name) + ": ****"
		}
		return fmt.Sprintf("%s: %s...%s", strings.TrimSpace(name), v[:minInt(10, len(v)-4)], v[len(v)-4:])
	}
	if len(s) <= 8 {
		return "****"
	}
	prefixLen := minInt(9, len(s)-4)
	return fmt.Sprintf("%s...%s", s[:prefixLen], s[len(s)-4:])
}

func (r OOBWebhookRecord) effectiveAuthHeader() string {
	if r.Provider == OOBProviderRs0nIO && strings.TrimSpace(r.APIKey) != "" {
		return "Authorization: Bearer " + strings.TrimSpace(r.APIKey)
	}
	return strings.TrimSpace(r.AuthHeader)
}

func (r OOBWebhookRecord) effectiveResultsURL() string {
	if r.Provider == OOBProviderRs0nIO && strings.TrimSpace(r.ResultsURL) == "" && (strings.TrimSpace(r.APIKey) != "" || r.sealedAPIKey != "") {
		return rs0nAPIBaseURL + "/captures"
	}
	return strings.TrimSpace(r.ResultsURL)
}

func (r OOBWebhookRecord) effectiveListeningURL() string {
	if strings.TrimSpace(r.ListeningURL) != "" {
		return strings.TrimSpace(r.ListeningURL)
	}
	if strings.TrimSpace(r.CollectorHost) != "" {
		return "https://" + strings.TrimSpace(r.CollectorHost)
	}
	return ""
}

// keepsSecretFor reports whether the saved key or auth header may be sent to this results URL. A key
// belongs to the provider and the host it was saved for, and to nothing else.
func (r OOBWebhookRecord) keepsSecretFor(provider, resultsURL string) bool {
	if provider == "" || provider != r.Provider {
		return false
	}
	saved, err := url.Parse(r.effectiveResultsURL())
	if err != nil || saved.Host == "" {
		return false
	}
	next, err := url.Parse(strings.TrimSpace(resultsURL))
	return err == nil && strings.EqualFold(saved.Scheme, next.Scheme) && strings.EqualFold(saved.Host, next.Host)
}

func (r OOBWebhookRecord) hasSecret() bool {
	return strings.TrimSpace(r.APIKey) != "" || strings.TrimSpace(r.AuthHeader) != "" || r.sealedAPIKey != "" || r.sealedAuthHeader != ""
}

func (r OOBWebhookRecord) toPublicView() OOBWebhookPublicView {
	listen := r.effectiveListeningURL()
	results := r.effectiveResultsURL()
	v := OOBWebhookPublicView{
		Provider:          r.Provider,
		ListeningURL:      listen,
		ResultsURL:        results,
		HasAuthHeader:     strings.TrimSpace(r.AuthHeader) != "",
		AuthHeaderPreview: maskOOBSecret(r.AuthHeader),
		HasAPIKey:         strings.TrimSpace(r.APIKey) != "",
		APIKeyPreview:     maskOOBSecret(r.APIKey),
		CollectorLabel:    r.CollectorLabel,
		CollectorHost:     r.CollectorHost,
		EncryptionMode:    r.EncryptionMode,
		WildcardDNS:       r.WildcardDNS,
		PollAfterParam:    r.PollAfterParam,
		Configured:        listen != "" && results != "",
		CanPoll:           results != "",
	}
	if r.sealedAuthHeader != "" {
		v.HasAuthHeader, v.AuthHeaderPreview = true, unreadableSecretPreview
	}
	if r.sealedAPIKey != "" {
		v.HasAPIKey, v.APIKeyPreview = true, unreadableSecretPreview
	}
	if r.VerifiedAt != nil && !r.VerifiedAt.IsZero() {
		v.VerifiedAt = r.VerifiedAt.UTC().Format(time.RFC3339)
	}
	if r.UpdatedAt != nil && !r.UpdatedAt.IsZero() {
		v.UpdatedAt = r.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return v
}

// loadGlobalOOBWebhook reads the global OOB webhook record from Postgres.
func loadGlobalOOBWebhook(ctx context.Context) OOBWebhookRecord {
	var rec OOBWebhookRecord
	if dbPool == nil {
		return rec
	}
	var verifiedAt, updatedAt *time.Time
	err := dbPool.QueryRow(ctx, `
		SELECT COALESCE(provider, ''),
		       COALESCE(listening_url, ''),
		       COALESCE(results_url, ''),
		       COALESCE(auth_header, ''),
		       COALESCE(api_key, ''),
		       COALESCE(collector_label, ''),
		       COALESCE(collector_host, ''),
		       COALESCE(encryption_mode, 'server'),
		       COALESCE(wildcard_dns, FALSE),
		       COALESCE(poll_after_param, ''),
		       verified_at,
		       updated_at
		  FROM oob_webhook_settings
		 LIMIT 1`).Scan(
		&rec.Provider, &rec.ListeningURL, &rec.ResultsURL, &rec.AuthHeader,
		&rec.APIKey, &rec.CollectorLabel, &rec.CollectorHost, &rec.EncryptionMode,
		&rec.WildcardDNS, &rec.PollAfterParam, &verifiedAt, &updatedAt,
	)
	if err != nil {
		return OOBWebhookRecord{}
	}
	if decAuth, derr := DecryptSecretString("oob_webhook_settings", "global", "auth_header", rec.AuthHeader); derr == nil {
		rec.AuthHeader = decAuth
	} else {
		rec.AuthHeader, rec.sealedAuthHeader = "", rec.AuthHeader
	}
	if decKey, derr := DecryptSecretString("oob_webhook_settings", "global", "api_key", rec.APIKey); derr == nil {
		rec.APIKey = decKey
	} else {
		rec.APIKey, rec.sealedAPIKey = "", rec.APIKey
	}
	rec.VerifiedAt = verifiedAt
	rec.UpdatedAt = updatedAt
	return rec
}

// loadGlobalOOBWebhookSectionMap turns the global record into the redirect-ssrf section map
// used by REcollapse execution and CheckWebhookResults.
func loadGlobalOOBWebhookSectionMap(ctx context.Context) map[string]any {
	rec := loadGlobalOOBWebhook(ctx)
	listen := rec.effectiveListeningURL()
	results := rec.effectiveResultsURL()
	if listen == "" && results == "" {
		return map[string]any{}
	}
	out := map[string]any{}
	if listen != "" {
		out["listeningWebhookURL"] = listen
	}
	if results != "" {
		out["resultsWebhookURL"] = results
	}
	if auth := rec.effectiveAuthHeader(); auth != "" {
		out["resultsAuthHeader"] = auth
	}
	if rec.Provider != "" {
		out["webhookProvider"] = rec.Provider
	}
	if rec.WildcardDNS || rec.Provider == OOBProviderRs0nIO {
		out["webhookWildcardDNS"] = true
	}
	if rec.PollAfterParam != "" {
		out["webhookPollAfterParam"] = rec.PollAfterParam
	} else if rec.Provider == OOBProviderRs0nIO {
		out["webhookPollAfterParam"] = "after"
	}
	out["_source"] = "global"
	return out
}

// loadGlobalOOBWebhookPublicSummary returns the safe non-secret summary for per-target settings views.
func loadGlobalOOBWebhookPublicSummary(ctx context.Context) OOBWebhookPublicView {
	return loadGlobalOOBWebhook(ctx).toPublicView()
}

// GetOOBWebhookSettings answers GET /api/oob-webhook.
func GetOOBWebhookSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	rec := loadGlobalOOBWebhook(r.Context())
	json.NewEncoder(w).Encode(map[string]any{
		"settings": rec.toPublicView(),
		"providers": []map[string]any{
			{
				"id":          OOBProviderRs0nIO,
				"name":        "rs0n.io OAST Webhook",
				"protocols":   []string{"DNS", "HTTP", "HTTPS", "SMTP", "LDAP"},
				"auto_poll":   true,
				"wildcard":    true,
				"docs_url":    "https://rs0n.io/docs/api",
				"description": "A private collector from rs0n.io. An API key fills in the other fields.",
			},
			{
				"id":          OOBProviderWebhookSite,
				"name":        "Webhook.site",
				"protocols":   []string{"HTTP", "HTTPS"},
				"auto_poll":   true,
				"wildcard":    false,
				"description": "A free public inbox. Paste its address to fill in the other fields.",
			},
			{
				"id":          OOBProviderInteractsh,
				"name":        "Interactsh / Self-Hosted OAST",
				"protocols":   []string{"DNS", "HTTP", "HTTPS"},
				"auto_poll":   true,
				"wildcard":    true,
				"description": "Your own or a public Interactsh server with a URL that returns the received requests.",
			},
			{
				"id":          OOBProviderBurpCollaborator,
				"name":        "Burp Collaborator",
				"protocols":   []string{"DNS", "HTTP", "HTTPS"},
				"auto_poll":   false,
				"wildcard":    true,
				"description": "Uses your Collaborator address. The received requests appear in Burp.",
			},
			{
				"id":          OOBProviderCustom,
				"name":        "Custom / Self-Hosted / Pipedream",
				"protocols":   []string{"HTTP", "HTTPS", "DNS"},
				"auto_poll":   true,
				"wildcard":    false,
				"description": "Any server that the target can reach, with a URL that returns the received requests.",
			},
		},
	})
}

// SaveOOBWebhookSettings answers POST /api/oob-webhook.
func SaveOOBWebhookSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Provider        string `json:"provider"`
		ListeningURL    string `json:"listening_url"`
		ResultsURL      string `json:"results_url"`
		AuthHeader      string `json:"auth_header"`
		APIKey          string `json:"api_key"`
		CollectorLabel  string `json:"collector_label"`
		CollectorHost   string `json:"collector_host"`
		EncryptionMode  string `json:"encryption_mode"`
		WildcardDNS     *bool  `json:"wildcard_dns"`
		PollAfterParam  string `json:"poll_after_param"`
		ClearAPIKey     bool   `json:"clear_api_key"`
		ClearAuthHeader bool   `json:"clear_auth_header"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "Invalid request body.")
		return
	}

	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if !validOOBProviders[provider] {
		writeJSONError(w, http.StatusBadRequest, "invalid_provider", "Unsupported OOB webhook provider.")
		return
	}

	existing := loadGlobalOOBWebhook(r.Context())
	listen := strings.TrimSpace(req.ListeningURL)
	results := strings.TrimSpace(req.ResultsURL)
	label := strings.TrimSpace(req.CollectorLabel)
	host := strings.TrimSpace(req.CollectorHost)
	encMode := strings.TrimSpace(req.EncryptionMode)
	if encMode == "" {
		encMode = existing.EncryptionMode
		if encMode == "" {
			encMode = "server"
		}
	}

	wildcard := existing.WildcardDNS
	if req.WildcardDNS != nil {
		wildcard = *req.WildcardDNS
	}
	pollAfter := strings.TrimSpace(req.PollAfterParam)

	if provider == OOBProviderRs0nIO {
		if listen == "" && host != "" {
			listen = "https://" + strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
		}
		if results == "" {
			results = rs0nAPIBaseURL + "/captures"
		}
		if req.WildcardDNS == nil {
			wildcard = true
		}
		if pollAfter == "" {
			pollAfter = "after"
		}
	}

	if problems := validateSectionWebhook(map[string]any{
		"listeningWebhookURL": listen,
		"resultsWebhookURL":   results,
	}); len(problems) > 0 {
		writeJSONError(w, http.StatusBadRequest, "invalid_webhook", strings.Join(problems, " "))
		return
	}

	apiKey, authHeader := "", ""
	sameReceiver := existing.keepsSecretFor(provider, results)
	if sameReceiver {
		// Encrypting leaves a value that is still encrypted as it is. At most one of each pair is set.
		apiKey, authHeader = existing.APIKey+existing.sealedAPIKey, existing.AuthHeader+existing.sealedAuthHeader
	}
	if req.ClearAPIKey {
		apiKey = ""
	} else if strings.TrimSpace(req.APIKey) != "" {
		apiKey = strings.TrimSpace(req.APIKey)
	}
	if req.ClearAuthHeader {
		authHeader = ""
	} else if strings.TrimSpace(req.AuthHeader) != "" {
		authHeader = strings.TrimSpace(req.AuthHeader)
	}
	message := ""
	if !sameReceiver && existing.hasSecret() && !req.ClearAPIKey && !req.ClearAuthHeader && apiKey == "" && authHeader == "" {
		message = "Saved. The old key was removed because it belongs to another provider or host. Enter the key for this one if it needs one."
	}

	encAuthHeader, encErr := EncryptSecretString("oob_webhook_settings", "global", "auth_header", authHeader)
	if encErr != nil {
		WriteSecretNotSaved(w, encErr)
		return
	}
	encAPIKey, encErr := EncryptSecretString("oob_webhook_settings", "global", "api_key", apiKey)
	if encErr != nil {
		WriteSecretNotSaved(w, encErr)
		return
	}

	if _, err := dbPool.Exec(r.Context(), `
		UPDATE oob_webhook_settings
		   SET provider = $1,
		       listening_url = $2,
		       results_url = $3,
		       auth_header = $4,
		       api_key = $5,
		       collector_label = $6,
		       collector_host = $7,
		       encryption_mode = $8,
		       wildcard_dns = $9,
		       poll_after_param = $10,
		       updated_at = NOW()`,
		provider, listen, results, encAuthHeader, encAPIKey, label, host, encMode, wildcard, pollAfter,
	); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "db_error", "Could not save the webhook settings.")
		return
	}

	updated := loadGlobalOOBWebhook(r.Context())
	go BackfillVectorNothingMarks(context.Background())
	json.NewEncoder(w).Encode(map[string]any{
		"saved":    true,
		"message":  message,
		"settings": updated.toPublicView(),
	})
}

type rs0nCollectorAPIResponse struct {
	Collector *struct {
		ID             string `json:"id"`
		EncryptionMode string `json:"encryptionMode"`
		Zone           string `json:"zone"`
		LabelsMax      int    `json:"labelsMax"`
		CaptureMax     int    `json:"captureMax"`
		Labels         []struct {
			ID        string `json:"id"`
			Label     string `json:"label"`
			Host      string `json:"host"`
			CreatedAt string `json:"createdAt"`
		} `json:"labels"`
	} `json:"collector"`
	Error *struct {
		Type    string `json:"type"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func resolveRs0nAPIKey(ctx context.Context, override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	saved := loadGlobalOOBWebhook(ctx)
	if saved.Provider != OOBProviderRs0nIO {
		return "" // A key that was saved for another provider is not for rs0n.io.
	}
	return strings.TrimSpace(saved.APIKey)
}

func callRs0nWebhookAPI(ctx context.Context, method, path, apiKey string, body any) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rs0nAPIBaseURL+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := NewNoFollowClient(&http.Client{Timeout: 15 * time.Second})
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, raw, err
}

// SyncRs0nWebhookCollector answers POST /api/oob-webhook/rs0n/sync.
// Fetches the operator's active collector & *.rs0n.observer subdomains from api.rs0n.io/v1/webhook/collector.
func SyncRs0nWebhookCollector(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		APIKey string `json:"api_key"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	apiKey := resolveRs0nAPIKey(r.Context(), req.APIKey)
	if apiKey == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_api_key", "Provide an rs0n.io API key (rsk_live_...) with webhook:collector.get and webhook:captures.poll scopes.")
		return
	}

	status, raw, err := callRs0nWebhookAPI(r.Context(), http.MethodGet, "/collector", apiKey, nil)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "rs0n_unreachable", "Could not reach api.rs0n.io: "+err.Error())
		return
	}
	var parsed rs0nCollectorAPIResponse
	_ = json.Unmarshal(raw, &parsed)

	if status == http.StatusNotFound && parsed.Error != nil && parsed.Error.Code == "no_collector" {
		json.NewEncoder(w).Encode(map[string]any{
			"ok":            true,
			"has_collector": false,
			"message":       "The API key works, but this account has no collector yet. Create one below.",
		})
		return
	}
	if status < 200 || status >= 300 || parsed.Collector == nil {
		msg := fmt.Sprintf("api.rs0n.io returned HTTP %d.", status)
		code := "rs0n_api_error"
		if parsed.Error != nil {
			if parsed.Error.Code != "" {
				code = parsed.Error.Code
			}
			if parsed.Error.Message != "" {
				msg = parsed.Error.Message
			}
		}
		writeJSONError(w, http.StatusBadGateway, code, msg)
		return
	}

	var warning string
	if parsed.Collector.EncryptionMode == "client" {
		warning = "This collector encrypts requests in the browser, so scans cannot read them. Set its encryption mode to server at rs0n.io."
	}

	json.NewEncoder(w).Encode(map[string]any{
		"ok":              true,
		"has_collector":   true,
		"encryption_mode": parsed.Collector.EncryptionMode,
		"zone":            parsed.Collector.Zone,
		"labels_max":      parsed.Collector.LabelsMax,
		"capture_max":     parsed.Collector.CaptureMax,
		"labels":          parsed.Collector.Labels,
		"results_url":     rs0nAPIBaseURL + "/captures",
		"warning":         warning,
	})
}

// CreateRs0nWebhookCollector answers POST /api/oob-webhook/rs0n/create.
// Provisions a new server-mode collector subdomain on api.rs0n.io/v1/webhook/collector.
func CreateRs0nWebhookCollector(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		APIKey string `json:"api_key"`
		Label  string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "Invalid request body.")
		return
	}
	apiKey := resolveRs0nAPIKey(r.Context(), req.APIKey)
	label := strings.ToLower(strings.TrimSpace(req.Label))
	if apiKey == "" || label == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_fields", "Enter an API key and a name of 3 to 32 lowercase letters, numbers or hyphens.")
		return
	}

	status, raw, err := callRs0nWebhookAPI(r.Context(), http.MethodPost, "/collector", apiKey, map[string]any{
		"label":          label,
		"encryptionMode": "server",
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "rs0n_unreachable", "Could not reach api.rs0n.io: "+err.Error())
		return
	}
	var parsed rs0nCollectorAPIResponse
	_ = json.Unmarshal(raw, &parsed)
	if status < 200 || status >= 300 || parsed.Collector == nil {
		msg := fmt.Sprintf("api.rs0n.io returned HTTP %d.", status)
		code := "rs0n_api_error"
		if parsed.Error != nil {
			if parsed.Error.Code != "" {
				code = parsed.Error.Code
			}
			if parsed.Error.Message != "" {
				msg = parsed.Error.Message
			}
		}
		writeJSONError(w, http.StatusBadGateway, code, msg)
		return
	}

	json.NewEncoder(w).Encode(map[string]any{
		"ok":              true,
		"has_collector":   true,
		"encryption_mode": parsed.Collector.EncryptionMode,
		"zone":            parsed.Collector.Zone,
		"labels":          parsed.Collector.Labels,
		"results_url":     rs0nAPIBaseURL + "/captures",
	})
}

// TestOOBWebhook answers POST /api/oob-webhook/test.
// Verifies results polling auth and optionally executes a live canary round-trip to prove callbacks work.
func TestOOBWebhook(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Provider       string `json:"provider"`
		ListeningURL   string `json:"listening_url"`
		ResultsURL     string `json:"results_url"`
		AuthHeader     string `json:"auth_header"`
		APIKey         string `json:"api_key"`
		PollAfterParam string `json:"poll_after_param"`
		SendCanary     *bool  `json:"send_canary"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	existing := loadGlobalOOBWebhook(r.Context())
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	if provider == "" {
		provider = existing.Provider
	}
	listen := strings.TrimSpace(req.ListeningURL)
	results := strings.TrimSpace(req.ResultsURL)
	if provider == existing.Provider {
		if listen == "" {
			listen = existing.effectiveListeningURL()
		}
		if results == "" {
			results = existing.effectiveResultsURL()
		}
	}
	if results == "" && provider == OOBProviderRs0nIO {
		results = rs0nAPIBaseURL + "/captures"
	}
	sameReceiver := existing.keepsSecretFor(provider, results)
	apiKey := strings.TrimSpace(req.APIKey)
	if apiKey == "" && sameReceiver {
		apiKey = existing.APIKey
	}
	authHeader := strings.TrimSpace(req.AuthHeader)
	if provider == OOBProviderRs0nIO && apiKey != "" {
		authHeader = "Authorization: Bearer " + apiKey
	} else if authHeader == "" && sameReceiver {
		authHeader = existing.effectiveAuthHeader()
	}
	pollAfter := strings.TrimSpace(req.PollAfterParam)
	if pollAfter == "" {
		if provider == OOBProviderRs0nIO {
			pollAfter = "after"
		} else {
			pollAfter = existing.PollAfterParam
		}
	}

	if results == "" {
		writeJSONError(w, http.StatusBadRequest, "missing_results_url", "Enter the URL with the received requests, or an rs0n.io API key, before you test.")
		return
	}

	testSettings := map[string]any{
		"listeningWebhookURL":   listen,
		"resultsWebhookURL":     results,
		"resultsAuthHeader":     authHeader,
		"webhookProvider":       provider,
		"webhookPollAfterParam": pollAfter,
	}

	// Step 1: verify results endpoint is readable (HTTP 2xx, not 302 login or 401/403).
	since := time.Now().UTC().Add(-5 * time.Second)
	if _, err := CheckWebhookResultsSince(r.Context(), testSettings, map[string]string{}, since); err != nil {
		problem := err.Error()
		if authHeader == "" && !sameReceiver && existing.hasSecret() {
			problem += " The saved key was not sent, because it belongs to another provider or host. Enter the key for this one and test again."
		}
		json.NewEncoder(w).Encode(map[string]any{
			"ok":            false,
			"poll_ok":       false,
			"round_trip_ok": false,
			"error":         problem,
		})
		return
	}

	// Step 2: send a live self-test canary to the listening URL and verify it arrives in the inbox.
	sendCanary := req.SendCanary == nil || *req.SendCanary
	roundTripOK := false
	canaryNote := ""
	if sendCanary && listen != "" {
		buf := make([]byte, 6)
		_, _ = rand.Read(buf)
		canary := "rs0nselftest" + hex.EncodeToString(buf)
		probeURL := strings.TrimRight(listen, "/") + "/" + canary
		probeReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, probeURL, nil)
		if err == nil {
			probeReq.Header.Set("User-Agent", "Ars0n-Framework-Webhook-Check/2.0")
			probeClient := &http.Client{
				Timeout:   10 * time.Second,
				Transport: WrapTransportWithEgressGuard(nil),
			}
			resp, probeErr := probeClient.Do(probeReq)
			if probeErr != nil {
				canaryNote = "The received requests can be read, but the test request to the webhook failed: " + probeErr.Error()
			} else {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				// Brief settle before polling back (up to 2 attempts, ~3s total)
				for attempt := 0; attempt < 2; attempt++ {
					time.Sleep(1500 * time.Millisecond)
					hits, pollErr := CheckWebhookResultsSince(r.Context(), testSettings, map[string]string{canary: "selftest"}, since)
					if pollErr == nil && len(hits) > 0 {
						roundTripOK = true
						canaryNote = fmt.Sprintf("The webhook works (%s).", hits[0].DetailOrDefault("HTTP callback received"))
						break
					}
				}
				if !roundTripOK && canaryNote == "" {
					canaryNote = "The webhook accepted the test request, but it did not show up within 3 seconds. Try again, and check that the encryption mode of the collector is set to server."
				}
			}
		}
	}

	if roundTripOK && dbPool != nil {
		_, _ = dbPool.Exec(r.Context(), `UPDATE oob_webhook_settings SET verified_at = NOW()`)
	}

	json.NewEncoder(w).Encode(map[string]any{
		"ok":            true,
		"poll_ok":       true,
		"round_trip_ok": roundTripOK,
		"message":       canaryNote,
	})
}

// appendPollAfterParam appends ?after=<RFC3339> (or configured param name) cleanly onto a poll URL.
func appendPollAfterParam(rawURL, paramName string, since time.Time) string {
	if paramName == "" || since.IsZero() {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	if q.Get(paramName) == "" {
		q.Set(paramName, since.UTC().Format(time.RFC3339))
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// matchRs0nCaptureBody structurally inspects api.rs0n.io/v1/webhook/captures JSON responses so
// HTTP paths, queries, headers, bodies, and DNS qnames / exfilLabels all match cleanly with
// rich protocol & source IP attribution. Returns nil if the body is not an rs0n.io capture envelope.
func matchRs0nCaptureBody(body []byte, tokens map[string]string) ([]WebhookHit, bool) {
	var env struct {
		Data []struct {
			ID         string `json:"id"`
			ReceivedAt string `json:"receivedAt"`
			Protocol   string `json:"protocol"`
			SourceIP   string `json:"sourceIp"`
			Label      string `json:"label"`
			Sealed     string `json:"sealed"`
			Record     *struct {
				Protocol string `json:"protocol"`
				HTTP     *struct {
					Method   string         `json:"method"`
					Path     string         `json:"path"`
					RawQuery string         `json:"rawQuery"`
					Host     string         `json:"host"`
					Headers  map[string]any `json:"headers"`
					Body     string         `json:"body"`
				} `json:"http"`
				DNS *struct {
					QName      string   `json:"qname"`
					QType      string   `json:"qtype"`
					ExfilLabel string   `json:"exfilLabel"`
					Labels     []string `json:"labels"`
				} `json:"dns"`
				SMTP *struct {
					Helo     string   `json:"helo"`
					MailFrom string   `json:"mailFrom"`
					RcptTo   []string `json:"rcptTo"`
					Data     string   `json:"data"`
				} `json:"smtp"`
				LDAP *struct {
					DN         string   `json:"dn"`
					BaseObject string   `json:"baseObject"`
					Strings    []string `json:"strings"`
				} `json:"ldap"`
			} `json:"record"`
		} `json:"data"`
		Now string `json:"now"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.Now == "" {
		return nil, false
	}

	matched := map[string]WebhookHit{}
	for _, capItem := range env.Data {
		if capItem.Record == nil {
			continue
		}
		var hay strings.Builder
		if h := capItem.Record.HTTP; h != nil {
			hay.WriteString(h.Host)
			hay.WriteByte(' ')
			hay.WriteString(h.Path)
			hay.WriteByte(' ')
			hay.WriteString(h.RawQuery)
			hay.WriteByte(' ')
			hay.WriteString(h.Body)
			if len(h.Headers) > 0 {
				if hb, err := json.Marshal(h.Headers); err == nil {
					hay.WriteByte(' ')
					hay.Write(hb)
				}
			}
		}
		if d := capItem.Record.DNS; d != nil {
			hay.WriteByte(' ')
			hay.WriteString(d.QName)
			hay.WriteByte(' ')
			hay.WriteString(d.ExfilLabel)
			for _, l := range d.Labels {
				hay.WriteByte(' ')
				hay.WriteString(l)
			}
		}
		if s := capItem.Record.SMTP; s != nil {
			hay.WriteByte(' ')
			hay.WriteString(s.Helo)
			hay.WriteByte(' ')
			hay.WriteString(s.MailFrom)
			hay.WriteByte(' ')
			hay.WriteString(strings.Join(s.RcptTo, " "))
			hay.WriteByte(' ')
			hay.WriteString(s.Data)
		}
		if l := capItem.Record.LDAP; l != nil {
			hay.WriteByte(' ')
			hay.WriteString(l.DN)
			hay.WriteByte(' ')
			hay.WriteString(l.BaseObject)
			hay.WriteByte(' ')
			hay.WriteString(strings.Join(l.Strings, " "))
		}
		hayLower := strings.ToLower(hay.String())
		for token, vectorID := range tokens {
			if _, already := matched[token]; already {
				continue
			}
			if strings.Contains(hayLower, strings.ToLower(token)) {
				proto := strings.ToUpper(strings.TrimSpace(capItem.Protocol))
				if proto == "" {
					proto = "OOB"
				}
				detail := fmt.Sprintf("%s callback from %s via rs0n.io (%s)", proto, capItem.SourceIP, capItem.ReceivedAt)
				matched[token] = WebhookHit{Token: token, Raw: vectorID, Detail: detail}
			}
		}
	}

	hits := make([]WebhookHit, 0, len(matched))
	for _, h := range matched {
		hits = append(hits, h)
	}
	return hits, true
}
