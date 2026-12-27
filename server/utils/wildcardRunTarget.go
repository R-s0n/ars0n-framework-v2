package utils

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// wildcardRunTarget says which target a Wildcard tool run belongs to, and which domain to scan.
func wildcardRunTarget(w http.ResponseWriter, r *http.Request, scopeTargetID, fqdn string) (targetID, domain string, ok bool) {
	return runTarget(w, r, "Wildcard", scopeTargetID, "fqdn", strings.TrimPrefix(strings.TrimSpace(fqdn), "*."))
}

// companyRunTarget says which target a Company tool run belongs to, and which name to look for.
func companyRunTarget(w http.ResponseWriter, r *http.Request, scopeTargetID, companyName string) (targetID, company string, ok bool) {
	return runTarget(w, r, "Company", scopeTargetID, "company_name", companyName)
}

// runTarget finds the target of a run. Two people can each hold a target with the same name, so a run
// belongs to a target id. The name is only a fallback for callers that send nothing else. When it
// answers false it has already written the refusal.
func runTarget(w http.ResponseWriter, r *http.Request, wantType, scopeTargetID, nameField, name string) (targetID, value string, ok bool) {
	ctx := r.Context()
	user := AuthUserFromContext(ctx)
	scopeTargetID = strings.TrimSpace(scopeTargetID)

	if scopeTargetID == "" {
		if name == "" {
			http.Error(w, "Invalid request body. `scope_target_id` or `"+nameField+"` is required.", http.StatusBadRequest)
			return "", "", false
		}
		id, stored, err := targetByName(ctx, user, wantType, name)
		if err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				log.Printf("[ERROR] %s target lookup for %q failed: %v", wantType, name, err)
			}
			http.Error(w, "No matching "+strings.ToLower(wantType)+" scope target found.", http.StatusBadRequest)
			return "", "", false
		}
		return id, strings.TrimPrefix(stored, "*."), true
	}

	if _, err := uuid.Parse(scopeTargetID); err != nil {
		http.Error(w, "`scope_target_id` is not a valid target id.", http.StatusBadRequest)
		return "", "", false
	}
	// A request always carries its user. The api's own calls, such as Auto scan's, carry none, and the
	// person who started that scan was checked when it started.
	if user != nil {
		allowed, _, _, err := CanAccessScopeTarget(ctx, user, scopeTargetID, true)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			log.Printf("[ERROR] Access check for target %s failed: %v", scopeTargetID, err)
			http.Error(w, "Could not check access to this target. Try again.", http.StatusInternalServerError)
			return "", "", false
		}
		if err == nil && !allowed {
			WriteError(w, http.StatusForbidden, "target_access_denied", "You do not have permission to run scans on this target.")
			return "", "", false
		}
	}

	var targetType, stored string
	err := dbPool.QueryRow(ctx,
		`SELECT id::text, type, scope_target FROM scope_targets WHERE id = $1`, scopeTargetID).
		Scan(&targetID, &targetType, &stored)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "This target does not exist. It may have been deleted.", http.StatusNotFound)
		return "", "", false
	}
	if err != nil {
		log.Printf("[ERROR] Reading target %s failed: %v", scopeTargetID, err)
		http.Error(w, "Could not read this target. Try again.", http.StatusInternalServerError)
		return "", "", false
	}
	if targetType != wantType {
		http.Error(w, "This tool runs on "+wantType+" targets only. This is a "+targetType+" target.", http.StatusBadRequest)
		return "", "", false
	}
	value = strings.TrimPrefix(stored, "*.")
	if name != "" && !strings.EqualFold(name, value) {
		http.Error(w, "`"+nameField+"` and `scope_target_id` name two different targets.", http.StatusBadRequest)
		return "", "", false
	}
	return targetID, value, true
}

// targetByName picks the target a caller means when it sends only a name: one the caller may run scans
// on, their own before a shared one, and the oldest when that still leaves several.
func targetByName(ctx context.Context, user *AuthUser, targetType, name string) (id, stored string, err error) {
	userID, seesAll := "", true
	if user != nil {
		userID, seesAll = user.ID, user.IsAdmin()
	}
	err = dbPool.QueryRow(ctx, `
		SELECT st.id::text, st.scope_target
		  FROM scope_targets st
		  LEFT JOIN scope_target_members m
		    ON m.scope_target_id = st.id AND m.user_id::text = $2
		 WHERE st.type = $4
		   AND (st.scope_target = $1 OR ($4 = 'Wildcard' AND LOWER(st.scope_target) = LOWER('*.' || $1::text)))
		   AND ($3
		        OR st.created_by::text = $2
		        OR m.access_role IN ('owner', 'editor')
		        OR (m.access_role IS NULL AND COALESCE(st.visibility, 'workspace') = 'workspace'))
		 ORDER BY (st.created_by::text = $2) IS TRUE DESC,
		          (m.access_role IN ('owner', 'editor')) IS TRUE DESC,
		          st.created_at, st.id
		 LIMIT 1`, name, userID, seesAll, targetType).Scan(&id, &stored)
	return id, stored, err
}

// noLiveServersReason says why a tool that works on httpx's results has none to work on.
func noLiveServersReason(err error) string {
	if errors.Is(err, pgx.ErrNoRows) {
		return "No httpx results for this target yet. Run httpx first."
	}
	if errors.Is(err, ErrLastHttpxFoundNothing) {
		return "The last httpx run found no live web servers. Run httpx again, or check its ports and filters."
	}
	if errors.Is(err, errNothingInScope) {
		return err.Error()
	}
	return fmt.Sprintf("Could not read the httpx results: %v", err)
}
