package utils

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

var toolPreferenceKeyRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// ToolPreferenceEntry describes one turned-off tool returned by GET /tool-preferences/{scope_target_id}.
type ToolPreferenceEntry struct {
	ToolKey string `json:"tool_key"`
	Scope   string `json:"scope"` // "target" | "everywhere"
}

// ToolPreferencesResponse is the JSON payload for GET and POST /tool-preferences/{scope_target_id}.
type ToolPreferencesResponse struct {
	TurnedOff []ToolPreferenceEntry `json:"turned_off"`
	CanWrite  bool                  `json:"can_write"`
}

// IsToolTurnedOff reports whether toolKey is turned off for scopeTargetID or globally.
func IsToolTurnedOff(ctx context.Context, scopeTargetID, toolKey string) (bool, error) {
	toolKey = strings.TrimSpace(toolKey)
	if toolKey == "" || dbPool == nil {
		return false, nil
	}
	var off bool
	var err error
	if _, perr := uuid.Parse(strings.TrimSpace(scopeTargetID)); perr == nil {
		err = dbPool.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM tool_preferences
				WHERE turned_off = TRUE
				  AND tool_key = $1
				  AND (scope_target_id IS NULL OR scope_target_id = $2::uuid)
			)`, toolKey, strings.TrimSpace(scopeTargetID)).Scan(&off)
	} else {
		err = dbPool.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM tool_preferences
				WHERE turned_off = TRUE
				  AND tool_key = $1
				  AND scope_target_id IS NULL
			)`, toolKey).Scan(&off)
	}
	return off, err
}

func loadToolPreferences(ctx context.Context, scopeTargetID string) ([]ToolPreferenceEntry, error) {
	rows, err := dbPool.Query(ctx, `
		SELECT tool_key, CASE WHEN scope_target_id IS NULL THEN 'everywhere' ELSE 'target' END AS scope
		FROM tool_preferences
		WHERE turned_off = TRUE
		  AND (scope_target_id IS NULL OR scope_target_id = $1::uuid)
		ORDER BY tool_key ASC, scope_target_id NULLS LAST
	`, scopeTargetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	entries := []ToolPreferenceEntry{}
	for rows.Next() {
		var e ToolPreferenceEntry
		if err := rows.Scan(&e.ToolKey, &e.Scope); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// GetToolPreferences answers GET /tool-preferences/{scope_target_id}.
func GetToolPreferences(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	targetID := strings.TrimSpace(mux.Vars(r)["scope_target_id"])
	if _, err := uuid.Parse(targetID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "scope_target_id must be a valid UUID")
		return
	}

	ctx := r.Context()
	entries, err := loadToolPreferences(ctx, targetID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading tool preferences")
		return
	}

	canWrite := false
	if user := AuthUserFromContext(ctx); user != nil {
		if allowed, _, _, aerr := CanAccessScopeTarget(ctx, user, targetID, true); aerr == nil && allowed {
			canWrite = true
		}
	}

	json.NewEncoder(w).Encode(ToolPreferencesResponse{
		TurnedOff: entries,
		CanWrite:  canWrite,
	})
}

// SetToolPreference answers POST /tool-preferences/{scope_target_id}.
func SetToolPreference(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	targetID := strings.TrimSpace(mux.Vars(r)["scope_target_id"])
	if _, err := uuid.Parse(targetID); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scope_target_id", "scope_target_id must be a valid UUID")
		return
	}

	var req struct {
		ToolKey   string `json:"tool_key"`
		Scope     string `json:"scope"`
		TurnedOff bool   `json:"turned_off"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Request body must be valid JSON")
		return
	}

	toolKey := strings.TrimSpace(req.ToolKey)
	if !toolPreferenceKeyRE.MatchString(toolKey) {
		WriteError(w, http.StatusBadRequest, "invalid_tool_key", "tool_key must match ^[a-z0-9][a-z0-9-]{0,63}$")
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope != "target" && scope != "everywhere" {
		WriteError(w, http.StatusBadRequest, "invalid_scope", "scope must be 'target' or 'everywhere'")
		return
	}

	ctx := r.Context()
	user := AuthUserFromContext(ctx)
	if user == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
		return
	}
	allowed, _, _, aerr := CanAccessScopeTarget(ctx, user, targetID, true)
	if aerr != nil || !allowed {
		WriteError(w, http.StatusForbidden, "target_access_denied", "You do not have write permission for this scope target")
		return
	}
	if scope == "everywhere" && !user.IsAdmin() {
		WriteError(w, http.StatusForbidden, "forbidden", "Only an admin can change tool preferences for every target")
		return
	}

	var updatedBy interface{}
	if _, uerr := uuid.Parse(user.ID); uerr == nil {
		updatedBy = user.ID
	}

	var execErr error
	if req.TurnedOff {
		if scope == "everywhere" {
			_, execErr = dbPool.Exec(ctx, `
				INSERT INTO tool_preferences (scope_target_id, tool_key, turned_off, updated_by, updated_at)
				VALUES (NULL, $1, TRUE, $2, NOW())
				ON CONFLICT (tool_key) WHERE scope_target_id IS NULL
				DO UPDATE SET turned_off = TRUE, updated_by = EXCLUDED.updated_by, updated_at = NOW()
			`, toolKey, updatedBy)
		} else {
			_, execErr = dbPool.Exec(ctx, `
				INSERT INTO tool_preferences (scope_target_id, tool_key, turned_off, updated_by, updated_at)
				VALUES ($1::uuid, $2, TRUE, $3, NOW())
				ON CONFLICT (scope_target_id, tool_key) WHERE scope_target_id IS NOT NULL
				DO UPDATE SET turned_off = TRUE, updated_by = EXCLUDED.updated_by, updated_at = NOW()
			`, targetID, toolKey, updatedBy)
		}
	} else {
		if scope == "everywhere" {
			_, execErr = dbPool.Exec(ctx, `
				DELETE FROM tool_preferences WHERE scope_target_id IS NULL AND tool_key = $1
			`, toolKey)
		} else {
			_, execErr = dbPool.Exec(ctx, `
				DELETE FROM tool_preferences WHERE scope_target_id = $1::uuid AND tool_key = $2
			`, targetID, toolKey)
		}
	}
	if execErr != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed updating tool preference")
		return
	}

	entries, err := loadToolPreferences(ctx, targetID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading tool preferences")
		return
	}
	json.NewEncoder(w).Encode(ToolPreferencesResponse{
		TurnedOff: entries,
		CanWrite:  true,
	})
}
