package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// toolAPIKey is a saved key. Censys also needs the ID of the organization that pays for the searches.
type toolAPIKey struct {
	APIKey         string `json:"api_key"`
	OrganizationID string `json:"organization_id"`
	// AppID is left from the time when Censys used an App ID and secret. It only tells an old key apart.
	AppID string `json:"app_id"`
}

// loadToolAPIKey returns the key chosen in Settings for a tool, or its newest one while none is chosen.
// The error is written for the scan row: it says what to do next.
func loadToolAPIKey(ctx context.Context, toolName string) (toolAPIKey, error) {
	var id, stored string
	err := dbPool.QueryRow(ctx, `
		SELECT id::text, api_key_value
		  FROM api_keys
		 WHERE tool_name = $1
		 ORDER BY is_selected DESC, created_at DESC
		 LIMIT 1`, toolName).Scan(&id, &stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return toolAPIKey{}, fmt.Errorf("No %s API key found. Add one in Settings, API keys.", toolName)
	}
	if err != nil {
		return toolAPIKey{}, fmt.Errorf("The %s API key could not be loaded: %w", toolName, err)
	}

	var key toolAPIKey
	plain, err := DecryptSecretString("api_keys", id, "api_key_value", stored)
	if err == nil {
		err = json.Unmarshal([]byte(plain), &key)
	}
	if err != nil {
		log.Printf("[API-KEYS] The %s key %s could not be read: %v", toolName, id, err)
		return toolAPIKey{}, fmt.Errorf("The %s API key could not be read. Save it again in Settings, API keys.", toolName)
	}
	key.APIKey = strings.TrimSpace(key.APIKey)
	key.OrganizationID = strings.TrimSpace(key.OrganizationID)
	if toolName == "Censys" && key.APIKey == "" && key.AppID != "" {
		return toolAPIKey{}, errors.New("Censys no longer accepts an App ID and secret. Create a personal access token on accounts.censys.io, add it in Settings, API keys, and delete the old key.")
	}
	if key.APIKey == "" {
		return toolAPIKey{}, fmt.Errorf("The %s API key is empty. Save it again in Settings, API keys.", toolName)
	}
	if toolName == "Censys" && key.OrganizationID == "" {
		return toolAPIKey{}, errors.New("The Censys key has no organization ID, which a search needs. Only paid Censys plans have one. Add the key again with it in Settings, API keys.")
	}
	return key, nil
}

// ToolKeyUsable reports whether the scans of a tool can work with the key they use now.
func ToolKeyUsable(ctx context.Context, toolName string) bool {
	_, err := loadToolAPIKey(ctx, toolName)
	return err == nil
}

// GetAPIKeyStatus handles GET /api/api-keys/status: which tools have a key their scans can use. Any
// signed-in user may ask, so it says nothing else about the keys.
func GetAPIKeyStatus(w http.ResponseWriter, r *http.Request) {
	type toolStatus struct {
		ToolName string `json:"tool_name"`
		HasKey   bool   `json:"has_key"`
	}
	status := []toolStatus{}
	for _, toolName := range []string{"SecurityTrails", "GitHub", "Shodan", "Censys"} {
		_, err := loadToolAPIKey(r.Context(), toolName)
		// Only a failed query wraps another error. It says nothing about the key.
		if cause := errors.Unwrap(err); cause != nil {
			log.Printf("[API-KEYS] Failed to look up the %s key: %v", toolName, cause)
			WriteError(w, http.StatusInternalServerError, "db_error", "Could not look up the API keys. Try again.")
			return
		}
		status = append(status, toolStatus{ToolName: toolName, HasKey: err == nil})
	}
	WriteJSON(w, http.StatusOK, status)
}

// SelectAPIKey handles PUT /api/api-keys/{id}/select: the scans of the key's tool use this key from now on.
func SelectAPIKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := mux.Vars(r)["id"]
	if _, err := uuid.Parse(id); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_id", "Invalid API key ID")
		return
	}

	err := pgx.BeginFunc(ctx, dbPool, func(tx pgx.Tx) error {
		var toolName string
		if err := tx.QueryRow(ctx, `SELECT tool_name FROM api_keys WHERE id = $1`, id).Scan(&toolName); err != nil {
			return err
		}
		// Two choices for one tool take turns, so the old one is always cleared before the new one is set.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM api_keys WHERE tool_name = $1 ORDER BY id FOR UPDATE`, toolName); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE api_keys SET is_selected = FALSE WHERE tool_name = $1 AND is_selected`, toolName); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE api_keys SET is_selected = TRUE WHERE id = $1`, id)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "That API key no longer exists. Open Settings again.")
		return
	}
	if err != nil {
		log.Printf("[API-KEYS] Failed to select key %s: %v", id, err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Could not save the key choice. Try again.")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"id": id, "is_selected": true})
}
