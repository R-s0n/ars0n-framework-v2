package utils

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// AuthenticateRequest resolves the caller's identity from either:
//  1. Authorization: Bearer ars0n_... scoped personal token (api_tokens)
//  2. Session cookie (__Host-ars0n_session or ars0n_session) against auth_sessions
//
// Returns (nil, nil) when no credentials are provided, or (nil, err) when credentials are invalid/expired.
func AuthenticateRequest(ctx context.Context, r *http.Request) (*AuthUser, error) {
	if dbPool == nil {
		return nil, errors.New("database not initialized")
	}
	// 1. Bearer token authentication (Extension, MCP, API)
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		rawTok := strings.TrimSpace(authz[7:])
		if rawTok == "" {
			return nil, errors.New("empty bearer token")
		}
		var (
			tokenID, userID, email, displayName, role, clientType string
			totpEnabled                                           bool
			scopes                                                []string
			disabledAt                                            *time.Time
		)
		err := dbPool.QueryRow(ctx, `
			SELECT t.id::text, u.id::text, u.email, u.display_name, u.role, u.totp_enabled, u.disabled_at,
			       t.client_type, t.scopes
			  FROM api_tokens t
			  JOIN users u ON u.id = t.user_id
			 WHERE t.token_hash = $1
			   AND t.revoked_at IS NULL
			   AND (t.expires_at IS NULL OR t.expires_at > NOW())
		`, HashSecretToken(rawTok)).Scan(&tokenID, &userID, &email, &displayName, &role, &totpEnabled, &disabledAt, &clientType, &scopes)
		if err != nil || disabledAt != nil {
			return nil, errors.New("invalid or expired API token")
		}
		_, _ = dbPool.Exec(ctx, `UPDATE api_tokens SET last_used_at = NOW() WHERE id = $1`, tokenID)
		return &AuthUser{
			ID:              userID,
			Email:           email,
			DisplayName:     displayName,
			Role:            role,
			TOTPEnabled:     totpEnabled,
			AuthMethod:      "token",
			TokenID:         tokenID,
			TokenClientType: clientType,
			TokenScopes:     scopes,
		}, nil
	}

	// 2. Session cookie authentication (Browser SPA)
	rawSess := ReadSessionCookie(r)
	if rawSess == "" {
		return nil, nil
	}
	var (
		sessID, userID, email, displayName, role, csrfToken string
		totpEnabled                                         bool
		disabledAt                                          *time.Time
		lastSeenAt                                          time.Time
	)
	err := dbPool.QueryRow(ctx, `
		SELECT s.id::text, u.id::text, u.email, u.display_name, u.role, u.totp_enabled, u.disabled_at,
		       s.csrf_token, s.last_seen_at
		  FROM auth_sessions s
		  JOIN users u ON u.id = s.user_id
		 WHERE s.token_hash = $1
		   AND s.revoked_at IS NULL
		   AND s.expires_at > NOW()
		   AND s.absolute_expires_at > NOW()
	`, HashSecretToken(rawSess)).Scan(&sessID, &userID, &email, &displayName, &role, &totpEnabled, &disabledAt, &csrfToken, &lastSeenAt)
	if err != nil || disabledAt != nil {
		return nil, errors.New("invalid or expired session")
	}

	// Slide idle expiration forward every 5 minutes (capped at absolute_expires_at).
	if time.Since(lastSeenAt) > 5*time.Minute {
		newIdle := time.Now().UTC().Add(SessionIdleTTL)
		_, _ = dbPool.Exec(ctx, `
			UPDATE auth_sessions
			   SET last_seen_at = NOW(),
			       expires_at = LEAST($1, absolute_expires_at)
			 WHERE id = $2
		`, newIdle, sessID)
	}
	return &AuthUser{
		ID:          userID,
		Email:       email,
		DisplayName: displayName,
		Role:        role,
		TOTPEnabled: totpEnabled,
		AuthMethod:  "session",
		SessionID:   sessID,
		CSRFToken:   csrfToken,
	}, nil
}

// VerifyCSRF checks Origin / Sec-Fetch-Site and X-CSRF-Token on mutating cookie-authenticated requests.
// Bearer token calls are exempt because browsers never attach Authorization headers automatically.
func VerifyCSRF(r *http.Request, user *AuthUser) error {
	return VerifyCSRFWithWrite(r, user, false)
}

// VerifyCSRFWithWrite enforces CSRF on HTTP write methods as well as legacy mutating GET routes
// flagged with forceWrite=true (such as legacy GET /consolidate-*).
func VerifyCSRFWithWrite(r *http.Request, user *AuthUser, forceWrite bool) error {
	if user == nil || user.AuthMethod != "session" {
		return nil
	}
	if !forceWrite {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			return nil
		}
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "same-site" && sfs != "none" {
			return errors.New("cross-site request blocked by Sec-Fetch-Site")
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !IsAllowedRequestOrigin(r, origin) {
			return errors.New("cross-origin request blocked by Origin check")
		}
	}
	headerTok := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if headerTok == "" || user.CSRFToken == "" || subtle.ConstantTimeCompare([]byte(headerTok), []byte(user.CSRFToken)) != 1 {
		return errors.New("missing or invalid X-CSRF-Token")
	}
	return nil
}

// IsAllowedRequestOrigin validates Origin against ARS0N_ALLOWED_ORIGINS or exact same-host origin.
func IsAllowedRequestOrigin(r *http.Request, origin string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Host == "" {
		return false
	}
	if env := strings.TrimSpace(os.Getenv("ARS0N_ALLOWED_ORIGINS")); env != "" {
		for _, item := range strings.Split(env, ",") {
			if strings.EqualFold(strings.TrimSpace(item), origin) {
				return true
			}
		}
	}
	reqHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if reqHost == "" {
		reqHost = strings.TrimSpace(r.Host)
	}
	if strings.EqualFold(u.Host, reqHost) {
		return true
	}
	// In local dev (React dev server on :3000 talking to nginx :80 / API :8443), allow localhost loopback ports.
	if !IsPublicMode() {
		h := strings.ToLower(u.Hostname())
		reqH := strings.ToLower(strings.Split(reqHost, ":")[0])
		if (h == "localhost" || h == "127.0.0.1") && (reqH == "localhost" || reqH == "127.0.0.1") {
			return true
		}
	}
	return false
}

// --- Per-Scope-Target RBAC (Creator-Controlled + Admin Override) ---

// CanAccessScopeTarget evaluates whether user may read (or mutate when requireWrite=true) targetID.
// Admin users always have access (with adminOverride=true when accessing a restricted target they
// did not create and are not explicitly listed on).
func CanAccessScopeTarget(ctx context.Context, user *AuthUser, scopeTargetID string, requireWrite bool) (allowed bool, accessRole string, adminOverride bool, err error) {
	if user == nil || strings.TrimSpace(scopeTargetID) == "" {
		return false, "", false, nil
	}
	if dbPool == nil {
		return user.IsAdmin(), user.Role, false, nil
	}

	var (
		visibility string
		createdBy  sql.NullString
	)
	err = dbPool.QueryRow(ctx, `
		SELECT COALESCE(visibility, 'workspace'), created_by::text
		  FROM scope_targets
		 WHERE id = $1
	`, scopeTargetID).Scan(&visibility, &createdBy)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, "", false, pgx.ErrNoRows
		}
		return false, "", false, err
	}

	isCreator := createdBy.Valid && createdBy.String == user.ID
	var memberRole sql.NullString
	_ = dbPool.QueryRow(ctx, `
		SELECT access_role FROM scope_target_members WHERE scope_target_id = $1 AND user_id = $2
	`, scopeTargetID, user.ID).Scan(&memberRole)

	if user.IsAdmin() {
		if isCreator {
			return true, "owner", false, nil
		}
		if memberRole.Valid {
			return true, memberRole.String, false, nil
		}
		return true, "admin", visibility == "restricted", nil
	}

	if isCreator {
		return true, "owner", false, nil
	}
	if memberRole.Valid {
		switch memberRole.String {
		case "owner", "editor":
			return true, memberRole.String, false, nil
		case "viewer":
			return !requireWrite, "viewer", false, nil
		}
	}
	if visibility == "workspace" {
		return true, "editor", false, nil
	}
	return false, "", false, nil
}

// CanManageScopeTargetAccess reports whether user can change visibility or membership on targetID
// (creator/owner OR instance admin).
func CanManageScopeTargetAccess(ctx context.Context, user *AuthUser, scopeTargetID string) (allowed bool, adminOverride bool, err error) {
	if user == nil || strings.TrimSpace(scopeTargetID) == "" {
		return false, false, nil
	}
	var createdBy sql.NullString
	if err := dbPool.QueryRow(ctx, `SELECT created_by::text FROM scope_targets WHERE id = $1`, scopeTargetID).Scan(&createdBy); err != nil {
		return false, false, err
	}
	if createdBy.Valid && createdBy.String == user.ID {
		return true, false, nil
	}
	var role string
	if err := dbPool.QueryRow(ctx, `SELECT access_role FROM scope_target_members WHERE scope_target_id = $1 AND user_id = $2`, scopeTargetID, user.ID).Scan(&role); err == nil && role == "owner" {
		return true, false, nil
	}
	if user.IsAdmin() {
		return true, true, nil
	}
	return false, false, nil
}

// ResolveScopeTargetIDByDomain looks up a scope_targets.id from a domain/target string (used by
// legacy scan launch routes that send {"fqdn":"example.com"} or {"company_name":"Acme"} in JSON).
func ResolveScopeTargetIDByDomain(ctx context.Context, targetValue string) (string, error) {
	if dbPool == nil || strings.TrimSpace(targetValue) == "" {
		return "", pgx.ErrNoRows
	}
	v := strings.TrimSpace(targetValue)
	var id string
	err := dbPool.QueryRow(ctx, `
		SELECT id::text
		  FROM scope_targets
		 WHERE scope_target = $1
		    OR scope_target = '*.' || $1
		    OR LTRIM(scope_target, '*.') = LTRIM($1, '*.')
		 ORDER BY active DESC, created_at DESC
		 LIMIT 1
	`, v).Scan(&id)
	return id, err
}

// ChildTargetLookup defines how a child resource row maps back to scope_targets.id.
type ChildTargetLookup struct {
	Table        string
	IDColumn     string
	TargetColumn string // defaults to "scope_target_id"
	// Optional 2-hop join when the child table links to an intermediate parent carrying scope_target_id.
	ParentTable  string
	ParentFKCol  string
	ParentIDCol  string
}

// ResolveChildScopeTargetID looks up the owning scope_target_id for a child resource ID.
func ResolveChildScopeTargetID(ctx context.Context, spec ChildTargetLookup, resourceID string) (string, error) {
	if dbPool == nil || strings.TrimSpace(resourceID) == "" {
		return "", pgx.ErrNoRows
	}
	targetCol := spec.TargetColumn
	if targetCol == "" {
		targetCol = "scope_target_id"
	}
	var q string
	if spec.ParentTable != "" {
		parentIDCol := spec.ParentIDCol
		if parentIDCol == "" {
			parentIDCol = "id"
		}
		q = fmt.Sprintf(
			`SELECT p.%s::text FROM %s c JOIN %s p ON p.%s = c.%s WHERE c.%s::text = $1 LIMIT 1`,
			targetCol, spec.Table, spec.ParentTable, parentIDCol, spec.ParentFKCol, spec.IDColumn,
		)
	} else {
		q = fmt.Sprintf(
			`SELECT %s::text FROM %s WHERE %s::text = $1 LIMIT 1`,
			targetCol, spec.Table, spec.IDColumn,
		)
	}
	var targetID string
	err := dbPool.QueryRow(ctx, q, resourceID).Scan(&targetID)
	return targetID, err
}

// ResolveDiscoveryScanTargetID resolves a {tool}/{scan_id} route to its owning scope_target_id.
func ResolveDiscoveryScanTargetID(ctx context.Context, tool, scanID string) (string, error) {
	if dbPool == nil || scanID == "" {
		return "", pgx.ErrNoRows
	}
	tableByTool := map[string]string{
		"amass":                 "amass_scans",
		"amass-intel":           "amass_intel_scans",
		"amass-enum-company":    "amass_enum_company_scans",
		"assetfinder":           "assetfinder_scans",
		"gau":                   "gau_scans",
		"ctl":                   "ctl_scans",
		"ctl-company":           "ctl_company_scans",
		"subfinder":             "subfinder_scans",
		"sublist3r":             "sublist3r_scans",
		"httpx":                 "httpx_scans",
		"shuffledns":            "shuffledns_scans",
		"shufflednscustom":      "shufflednscustom_scans",
		"cewl":                  "cewl_scans",
		"gospider":              "gospider_scans",
		"subdomainizer":         "subdomainizer_scans",
		"nuclei-screenshot":     "nuclei_screenshots",
		"nuclei":                "nuclei_scans",
		"metadata":              "metadata_scans",
		"company-metadata":      "company_metadata_scans",
		"investigate":           "investigate_scans",
		"metabigor-company":     "metabigor_company_scans",
		"cloud-enum":            "cloud_enum_scans",
		"securitytrails-company": "securitytrails_company_scans",
		"censys-company":        "censys_company_scans",
		"shodan-company":        "shodan_company_scans",
		"github-recon":          "github_recon_scans",
		"ip-port":               "ip_port_scans",
		"dnsx-company":          "dnsx_company_scans",
		"katana-company":        "katana_company_scans",
		"katana-url":            "katana_url_scans",
		"linkfinder-url":        "linkfinder_url_scans",
		"waybackurls":           "waybackurls_scans",
		"gau-url":               "gau_url_scans",
		"gospider-url":          "gospider_url_scans",
		"ffuf-url":              "ffuf_url_scans",
		"waf-probe":             "waf_probe_scans",
		"arjun":                 "arjun_scans",
		"x8":                    "x8_scans",
	}
	tbl, ok := tableByTool[strings.ToLower(strings.TrimSpace(tool))]
	if !ok {
		return "", pgx.ErrNoRows
	}
	return ResolveChildScopeTargetID(ctx, ChildTargetLookup{Table: tbl, IDColumn: "scan_id"}, scanID)
}

// --- Scope Target Access Control API Handlers ---

func HandleGetScopeTargetAccess(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	targetID := mux.Vars(r)["id"]
	canManage, _, err := CanManageScopeTargetAccess(r.Context(), u, targetID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			WriteError(w, http.StatusNotFound, "not_found", "Scope target not found")
			return
		}
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking access")
		return
	}
	if !canManage {
		// Allow regular authorized viewers/editors to read visibility metadata without editing.
		allowed, _, _, aerr := CanAccessScopeTarget(r.Context(), u, targetID, false)
		if aerr != nil || !allowed {
			WriteError(w, http.StatusForbidden, "forbidden", "Access denied")
			return
		}
	}

	var visibility string
	var createdBy sql.NullString
	var creatorEmail sql.NullString
	err = dbPool.QueryRow(r.Context(), `
		SELECT COALESCE(st.visibility, 'workspace'), st.created_by::text, u.email
		  FROM scope_targets st
		  LEFT JOIN users u ON u.id = st.created_by
		 WHERE st.id = $1
	`, targetID).Scan(&visibility, &createdBy, &creatorEmail)
	if err != nil {
		WriteError(w, http.StatusNotFound, "not_found", "Scope target not found")
		return
	}

	rows, err := dbPool.Query(r.Context(), `
		SELECT m.user_id::text, u.email, u.display_name, u.role, m.access_role, m.created_at
		  FROM scope_target_members m
		  JOIN users u ON u.id = m.user_id
		 WHERE m.scope_target_id = $1
		 ORDER BY m.created_at ASC
	`, targetID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading target members")
		return
	}
	defer rows.Close()
	members := []map[string]interface{}{}
	for rows.Next() {
		var uid, email, displayName, sysRole, accessRole string
		var created time.Time
		if rows.Scan(&uid, &email, &displayName, &sysRole, &accessRole, &created) == nil {
			members = append(members, map[string]interface{}{
				"user_id":      uid,
				"email":        email,
				"display_name": displayName,
				"system_role":  sysRole,
				"access_role":  accessRole,
				"created_at":   created,
			})
		}
	}

	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"scope_target_id": targetID,
		"visibility":      visibility,
		"created_by":      createdBy.String,
		"creator_email":   creatorEmail.String,
		"can_manage":      canManage,
		"members":         members,
	})
}

func HandleUpdateScopeTargetAccess(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	targetID := mux.Vars(r)["id"]
	canManage, adminOverride, err := CanManageScopeTargetAccess(r.Context(), u, targetID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			WriteError(w, http.StatusNotFound, "not_found", "Scope target not found")
			return
		}
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking access")
		return
	}
	if !canManage {
		WriteError(w, http.StatusForbidden, "forbidden", "Only the target creator or an admin can change target visibility")
		return
	}
	var req struct {
		Visibility string `json:"visibility"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	vis := strings.ToLower(strings.TrimSpace(req.Visibility))
	if vis != "workspace" && vis != "restricted" {
		WriteError(w, http.StatusBadRequest, "invalid_visibility", "visibility must be 'workspace' or 'restricted'")
		return
	}
	if _, err := dbPool.Exec(r.Context(), `UPDATE scope_targets SET visibility = $1 WHERE id = $2`, vis, targetID); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed updating visibility")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "target_visibility_updated", "scope_target", targetID, ClientIPFromRequest(r), map[string]interface{}{
		"visibility":     vis,
		"admin_override": adminOverride,
	})
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"scope_target_id": targetID,
		"visibility":      vis,
		"admin_override":  adminOverride,
	})
}

func HandleUpsertScopeTargetMember(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	targetID := mux.Vars(r)["id"]
	canManage, adminOverride, err := CanManageScopeTargetAccess(r.Context(), u, targetID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			WriteError(w, http.StatusNotFound, "not_found", "Scope target not found")
			return
		}
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking access")
		return
	}
	if !canManage {
		WriteError(w, http.StatusForbidden, "forbidden", "Only the target creator or an admin can manage target members")
		return
	}
	var req struct {
		UserID     string `json:"user_id"`
		Email      string `json:"email"`
		AccessRole string `json:"access_role"` // owner, editor, viewer
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.AccessRole))
	if role == "" {
		role = "editor"
	}
	if role != "owner" && role != "editor" && role != "viewer" {
		WriteError(w, http.StatusBadRequest, "invalid_role", "access_role must be owner, editor, or viewer")
		return
	}
	memberID := strings.TrimSpace(req.UserID)
	if memberID == "" && strings.TrimSpace(req.Email) != "" {
		_ = dbPool.QueryRow(r.Context(), `SELECT id::text FROM users WHERE LOWER(email) = $1`, strings.ToLower(strings.TrimSpace(req.Email))).Scan(&memberID)
	}
	if memberID == "" {
		WriteError(w, http.StatusNotFound, "user_not_found", "Specified user was not found")
		return
	}
	_, err = dbPool.Exec(r.Context(), `
		INSERT INTO scope_target_members (scope_target_id, user_id, access_role, granted_by)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (scope_target_id, user_id) DO UPDATE SET access_role = EXCLUDED.access_role, granted_by = EXCLUDED.granted_by
	`, targetID, memberID, role, u.ID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed updating target member")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "target_member_upserted", "scope_target", targetID, ClientIPFromRequest(r), map[string]interface{}{
		"member_user_id": memberID,
		"access_role":    role,
		"admin_override": adminOverride,
	})
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"scope_target_id": targetID,
		"user_id":         memberID,
		"access_role":     role,
	})
}

func HandleDeleteScopeTargetMember(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	vars := mux.Vars(r)
	targetID := vars["id"]
	memberID := vars["user_id"]
	canManage, adminOverride, err := CanManageScopeTargetAccess(r.Context(), u, targetID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			WriteError(w, http.StatusNotFound, "not_found", "Scope target not found")
			return
		}
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking access")
		return
	}
	if !canManage {
		WriteError(w, http.StatusForbidden, "forbidden", "Only the target creator or an admin can remove target members")
		return
	}
	tag, err := dbPool.Exec(r.Context(), `DELETE FROM scope_target_members WHERE scope_target_id = $1 AND user_id = $2`, targetID, memberID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed removing target member")
		return
	}
	if tag.RowsAffected() == 0 {
		WriteError(w, http.StatusNotFound, "not_found", "Target member not found")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "target_member_removed", "scope_target", targetID, ClientIPFromRequest(r), map[string]interface{}{
		"member_user_id": memberID,
		"admin_override": adminOverride,
	})
	WriteJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}

// HandleListWorkspaceUsers returns minimal collaborator directory (id, email, display_name, role)
// so any target creator can pick teammates to share a restricted target with.
func HandleListWorkspaceUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := dbPool.Query(r.Context(), `
		SELECT id::text, email, display_name, role
		  FROM users
		 WHERE disabled_at IS NULL
		 ORDER BY display_name ASC, email ASC
	`)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed listing collaborators")
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, email, displayName, role string
		if rows.Scan(&id, &email, &displayName, &role) == nil {
			out = append(out, map[string]interface{}{
				"id":           id,
				"email":        email,
				"display_name": displayName,
				"role":         role,
			})
		}
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"users": out})
}

// AccessibleScopeTargetIDSet returns the set of scope_target UUIDs visible to user.
// Returns (nil, nil) for admins (unrestricted access). Non-admin members receive only
// workspace targets, targets they created, and restricted targets where they hold membership.
func AccessibleScopeTargetIDSet(ctx context.Context, user *AuthUser) (map[string]bool, error) {
	if user == nil || user.IsAdmin() || dbPool == nil {
		return nil, nil
	}
	rows, err := dbPool.Query(ctx, `
		SELECT st.id::text
		  FROM scope_targets st
		 WHERE COALESCE(st.visibility, 'workspace') = 'workspace'
		    OR st.created_by = $1::uuid
		    OR EXISTS (
		        SELECT 1 FROM scope_target_members m
		         WHERE m.scope_target_id = st.id AND m.user_id = $1::uuid
		    )
	`, user.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	allowed := make(map[string]bool)
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			allowed[id] = true
		}
	}
	return allowed, nil
}
