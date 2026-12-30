package utils

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gorilla/mux"
)

// Settings that belong to a SECTION rather than to one tool.
//
// The open redirect and SSRF section needs a webhook, and both of its working tools need the same
// one: REcollapse builds its payloads out of it, and the scanner asks it afterwards whether anything
// arrived. Storing that per tool would mean entering it twice and having the two copies disagree.

// VectorSectionField is one setting on the section, typed so the modal is generated rather than
// written, exactly like the per-tool vocabulary.
type VectorSectionField struct {
	Kind        string `json:"kind"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder,omitempty"`
	Help        string `json:"help,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// VectorSectionFields is the vocabulary, per category. Only the sections that need one appear.
var VectorSectionFields = map[string][]struct {
	Key   string             `json:"key"`
	Field VectorSectionField `json:"field"`
}{
	"redirect-ssrf": {
		{"listeningWebhookURL", VectorSectionField{
			Kind:        "string",
			Label:       "Webhook URL",
			Placeholder: "https://webhook.site/your-id",
			Help: "The payloads point here. A request that arrives proves the finding, so the " +
				"address must be reachable from the internet.",
			Required: true,
		}},
		{"resultsWebhookURL", VectorSectionField{
			Kind:        "string",
			Label:       "URL with the received requests",
			Placeholder: "https://webhook.site/token/your-id/requests",
			Help: "The framework reads this page after the scan to see which payloads arrived. It " +
				"can return text or JSON.",
			Required: true,
		}},
		{"resultsAuthHeader", VectorSectionField{
			Kind:        "string",
			Label:       "Header for reading the results",
			Placeholder: "Api-Key: your-key",
			Help:        "Needed if the inbox is private.",
		}},
	},
}

// loadRawVectorSectionSettings returns ONLY the target-specific section row from Postgres
// (no global fallback). Used by settings GET/POST forms so saving a per-target form never
// copies global secrets into vector_section_settings.
func loadRawVectorSectionSettings(ctx context.Context, scopeTargetID, category string) map[string]any {
	var raw []byte
	err := dbPool.QueryRow(ctx, `
		SELECT COALESCE(settings, '{}'::jsonb) FROM vector_section_settings
		WHERE scope_target_id = $1 AND category = $2`, scopeTargetID, category).Scan(&raw)
	if err != nil {
		return map[string]any{}
	}
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

// loadVectorSectionSettings returns the effective section settings for execution & eligibility.
// For redirect-ssrf, if the target has no per-target override configured, it inherits the global
// OOB webhook configuration from Settings -> OOB & Webhooks (rs0n.io, Webhook.site, Interactsh,
// or Custom).
func loadVectorSectionSettings(ctx context.Context, scopeTargetID, category string) map[string]any {
	out := loadRawVectorSectionSettings(ctx, scopeTargetID, category)
	if category == "redirect-ssrf" && !sectionWebhookConfigured(out) &&
		strings.TrimSpace(stringifySetting(out["listeningWebhookURL"])) == "" {
		if global := loadGlobalOOBWebhookSectionMap(ctx); len(global) > 0 {
			// The URLs and the auth header are one set. Mixed, the global key would go to this
			// target's own results URL.
			for _, k := range []string{"listeningWebhookURL", "resultsWebhookURL", "resultsAuthHeader", "webhookProvider", "webhookPollAfterParam"} {
				delete(out, k)
			}
			for k, v := range global {
				out[k] = v
			}
		}
	}
	return out
}

// GetVectorSectionSettings answers GET /{category}/{scope_target_id}/section-settings.
func GetVectorSectionSettings(category string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		scopeTargetID := mux.Vars(r)["scope_target_id"]
		rawSettings := loadRawVectorSectionSettings(context.Background(), scopeTargetID, category)
		effective := loadVectorSectionSettings(context.Background(), scopeTargetID, category)
		resp := map[string]interface{}{
			"category":   category,
			"settings":   rawSettings,
			"fields":     VectorSectionFields[category],
			"configured": sectionWebhookConfigured(effective),
			"note":       "These values are for this target only. Leave them empty to use the webhook from Settings.",
		}
		if category == "redirect-ssrf" {
			resp["global_webhook"] = loadGlobalOOBWebhookPublicSummary(context.Background())
			resp["using_global"] = !sectionWebhookConfigured(rawSettings) && sectionWebhookConfigured(effective)
		}
		json.NewEncoder(w).Encode(resp)
	}
}

// SaveVectorSectionSettings answers POST /{category}/{scope_target_id}/section-settings.
func SaveVectorSectionSettings(category string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		scopeTargetID := mux.Vars(r)["scope_target_id"]

		var req struct {
			Settings map[string]any `json:"settings"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_body", "Invalid request body")
			return
		}
		if req.Settings == nil {
			req.Settings = map[string]any{}
		}

		// Validated before it is stored, because a webhook that is not a URL fails silently later: the
		// payloads go out pointing at nothing and the results check finds nothing, which is
		// indistinguishable from a target that simply did not call out.
		if problems := validateSectionWebhook(req.Settings); len(problems) > 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid_webhook", strings.Join(problems, " "))
			return
		}

		encoded, err := json.Marshal(req.Settings)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_settings", err.Error())
			return
		}
		if _, err := dbPool.Exec(context.Background(), `
			INSERT INTO vector_section_settings (scope_target_id, category, settings, updated_at)
			VALUES ($1, $2, $3, NOW())
			ON CONFLICT (scope_target_id, category)
			DO UPDATE SET settings = EXCLUDED.settings, updated_at = NOW()`,
			scopeTargetID, category, encoded); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}

		effective := loadVectorSectionSettings(context.Background(), scopeTargetID, category)
		RefreshVectorNothingMarks(context.Background(), scopeTargetID)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"saved":      true,
			"settings":   req.Settings,
			"configured": sectionWebhookConfigured(effective),
		})
	}
}

// validateSectionWebhook rejects what cannot work, with the reason.
func validateSectionWebhook(settings map[string]any) []string {
	var problems []string
	listening := strings.TrimSpace(stringifySetting(settings["listeningWebhookURL"]))
	results := strings.TrimSpace(stringifySetting(settings["resultsWebhookURL"]))

	for label, value := range map[string]string{
		"The webhook URL":                    listening,
		"The URL with the received requests": results,
	} {
		if value == "" {
			continue
		}
		if !strings.HasPrefix(value, "http://") && !strings.HasPrefix(value, "https://") {
			problems = append(problems, label+" must start with http:// or https://.")
		}
	}

	// A listening URL on localhost is the mistake worth catching: the request that proves an SSRF is
	// made BY THE TARGET, so it has to reach a host on the internet. Pointed at 127.0.0.1 the scan
	// runs, nothing arrives, and the result reads as "no SSRF found".
	for _, local := range []string{"127.0.0.1", "localhost", "0.0.0.0", "::1"} {
		if strings.Contains(listening, local) {
			problems = append(problems, "The target cannot reach "+local+". Use a webhook URL "+
				"that is reachable from the internet.")
			break
		}
	}
	return problems
}

// sectionWebhookConfigured reports whether both halves are present. The card and the eligibility
// report both key on this, because a tool that needs a webhook and has none should say so rather
// than run.
func sectionWebhookConfigured(settings map[string]any) bool {
	return strings.TrimSpace(stringifySetting(settings["listeningWebhookURL"])) != "" &&
		strings.TrimSpace(stringifySetting(settings["resultsWebhookURL"])) != ""
}
