package utils

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

const setupAdvisoryLockKey int64 = 0x617273306e5f7374 // "ars0n_st"

func createBrowserSession(ctx context.Context, w http.ResponseWriter, r *http.Request, userID string) (csrfToken, sessionID string, err error) {
	rawToken, err := GenerateRandomToken(32)
	if err != nil {
		return "", "", err
	}
	csrfToken, err = GenerateRandomToken(32)
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	idleExp := now.Add(SessionIdleTTL)
	absExp := now.Add(SessionAbsoluteTTL)
	tokenHash := HashSecretToken(rawToken)
	ua := r.UserAgent()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	err = dbPool.QueryRow(ctx, `
		INSERT INTO auth_sessions (user_id, token_hash, csrf_token, ip_address, user_agent, last_seen_at, expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id::text
	`, userID, tokenHash, csrfToken, ClientIPFromRequest(r), ua, now, idleExp, absExp).Scan(&sessionID)
	if err != nil {
		return "", "", err
	}
	SetSessionCookie(w, r, rawToken, csrfToken, absExp)
	w.Header().Set("X-CSRF-Token", csrfToken)
	return csrfToken, sessionID, nil
}

// HandleAuthStatus answers GET /api/auth/status (public).
// Reports whether first-run setup is needed, whether the caller is authenticated, and the user profile.
func HandleAuthStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	setupRequired := false
	if dbPool != nil {
		var count int
		if err := dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
			WriteDatabaseError(w, err, "Could not check whether there is an account yet")
			return
		}
		setupRequired = count == 0
	}

	user := AuthUserFromContext(ctx)
	if user == nil && dbPool != nil {
		u, err := AuthenticateRequest(ctx, r)
		if errors.Is(err, ErrDatabaseUnavailable) {
			WriteDatabaseUnavailable(w)
			return
		}
		if err == nil && u != nil {
			user = u
		}
	}

	resp := map[string]interface{}{
		"setup_required":       setupRequired,
		"authenticated":        user != nil,
		"public_mode":          IsPublicMode(),
		"custom_tools_enabled": CustomToolsEnabled(),
		"rp_id":                EffectiveWebAuthnRPID(r),
	}
	if user != nil {
		resp["user"] = map[string]interface{}{
			"id":           user.ID,
			"email":        user.Email,
			"display_name": user.DisplayName,
			"role":         user.Role,
			"totp_enabled": user.TOTPEnabled,
			"auth_method":  user.AuthMethod,
		}
		if user.AuthMethod == "token" {
			resp["token"] = map[string]interface{}{
				"id":          user.TokenID,
				"client_type": user.TokenClientType,
				"scopes":      user.TokenScopes,
			}
		}
		if user.CSRFToken != "" {
			resp["csrf_token"] = user.CSRFToken
			w.Header().Set("X-CSRF-Token", user.CSRFToken)
		}
	}
	WriteJSON(w, http.StatusOK, resp)
}

// HandleAuthSetup answers POST /api/auth/setup (public ONLY while users table is empty).
// Serialized with a transaction advisory lock so concurrent requests cannot race to create two admins.
func HandleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BootstrapToken string `json:"bootstrap_token"`
		Email          string `json:"email"`
		DisplayName    string `json:"display_name"`
		Password       string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	if !VerifyBootstrapToken(req.BootstrapToken) {
		WriteError(w, http.StatusForbidden, "invalid_bootstrap_token", "Invalid or expired first-run bootstrap token. Check the API container startup logs.")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") || len(email) > 254 {
		WriteError(w, http.StatusBadRequest, "invalid_email", "A valid email address is required")
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = strings.SplitN(email, "@", 2)[0]
	}
	if len(displayName) > 100 {
		displayName = displayName[:100]
	}
	pwHash, err := HashPassword(req.Password)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	totpSecret, err := GenerateTOTPSecret()
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "mfa_error", "Failed generating TOTP secret")
		return
	}
	recoveryPlain, recoveryHashes, err := GenerateRecoveryCodes(10)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "mfa_error", "Failed generating recovery codes")
		return
	}
	recJSON, _ := json.Marshal(recoveryHashes)

	ctx := r.Context()
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		WriteDatabaseError(w, err, "Failed starting setup transaction")
		return
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, setupAdvisoryLockKey); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed acquiring setup lock")
		return
	}
	var existing int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&existing); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed checking user count")
		return
	}
	if existing > 0 {
		clearBootstrapToken()
		WriteError(w, http.StatusConflict, "already_configured", "Initial admin account already exists; /setup is permanently locked")
		return
	}

	var userID string
	err = tx.QueryRow(ctx, `
		INSERT INTO users (email, display_name, role, password_hash, totp_enabled, totp_recovery_hashes)
		VALUES ($1, $2, 'admin', $3, FALSE, $4::jsonb)
		RETURNING id::text
	`, email, displayName, pwHash, string(recJSON)).Scan(&userID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed creating admin account")
		return
	}
	encTOTP, err := EncryptSecretBytes("users:"+userID+":totp_secret", []byte(totpSecret))
	if err != nil {
		WriteSecretNotSaved(w, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET totp_secret_enc = $1 WHERE id = $2`, encTOTP, userID); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed saving TOTP secret")
		return
	}
	// Claim any pre-upgrade scope_targets with NULL created_by for the initial admin.
	_, _ = tx.Exec(ctx, `UPDATE scope_targets SET created_by = $1 WHERE created_by IS NULL`, userID)

	if err := tx.Commit(ctx); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed committing setup")
		return
	}
	clearBootstrapToken()

	csrfToken, sessID, serr := createBrowserSession(ctx, w, r, userID)
	if serr != nil {
		WriteError(w, http.StatusInternalServerError, "session_error", "Account created but session failed")
		return
	}
	RecordSecurityAudit(ctx, userID, "setup_completed", "user", userID, ClientIPFromRequest(r), map[string]interface{}{"email": email})
	WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"authenticated":  true,
		"csrf_token":     csrfToken,
		"session_id":     sessID,
		"totp_secret":    totpSecret,
		"totp_uri":       BuildTOTPURI(email, totpSecret),
		"recovery_codes": recoveryPlain,
		"user": map[string]interface{}{
			"id":           userID,
			"email":        email,
			"display_name": displayName,
			"role":         "admin",
			"totp_enabled": false,
		},
	})
}

// HandleAuthLogin answers POST /api/auth/login (public).
func HandleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := ClientIPFromRequest(r)
	now := time.Now().UTC()
	if ok, retry := loginRateLimiter.check("ip:"+ip, now); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many failed login attempts. Try again later.")
		return
	}

	var req struct {
		Email        string `json:"email"`
		Password     string `json:"password"`
		TOTPCode     string `json:"totp_code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || req.Password == "" {
		WriteError(w, http.StatusBadRequest, "missing_credentials", "Email and password are required")
		return
	}
	if ok, retry := loginRateLimiter.check("acct:"+email, now); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		WriteError(w, http.StatusTooManyRequests, "rate_limited", "Account temporarily locked after repeated failures. Try again later.")
		return
	}

	ctx := r.Context()
	var (
		userID, displayName, role string
		pwHash                    sql.NullString
		totpEnc                   []byte
		totpEnabled               bool
		recoveryRaw               []byte
		disabledAt                *time.Time
	)
	err := dbPool.QueryRow(ctx, `
		SELECT id::text, display_name, role, password_hash, totp_secret_enc, totp_enabled, totp_recovery_hashes, disabled_at
		  FROM users
		 WHERE LOWER(email) = $1
	`, email).Scan(&userID, &displayName, &role, &pwHash, &totpEnc, &totpEnabled, &recoveryRaw, &disabledAt)
	// Nobody checked the password then, so it is not a failed attempt.
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		WriteDatabaseError(w, err, "Could not check your password")
		return
	}
	if err != nil || disabledAt != nil || !pwHash.Valid || !VerifyPassword(req.Password, pwHash.String) {
		loginRateLimiter.recordFailure("ip:"+ip, now)
		loginRateLimiter.recordFailure("acct:"+email, now)
		RecordSecurityAudit(ctx, userID, "login_failed", "user", email, ip, map[string]interface{}{"reason": "bad_credentials"})
		WriteError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid email or password")
		return
	}

	if totpEnabled {
		totpCode := strings.TrimSpace(req.TOTPCode)
		recCode := strings.TrimSpace(req.RecoveryCode)
		if totpCode == "" && recCode == "" {
			WriteJSON(w, http.StatusUnauthorized, map[string]interface{}{
				"error":        "mfa_required",
				"mfa_required": true,
				"message":      "Enter your 6-digit authenticator code or a recovery code",
			})
			return
		}
		mfaOK := false
		if totpCode != "" && len(totpEnc) > 0 {
			secretBytes, derr := DecryptSecretBytes("users:"+userID+":totp_secret", totpEnc)
			// Without the secret no code can be checked, so this one is not called wrong.
			if derr != nil && recCode == "" {
				log.Printf("[SECURITY] The authenticator of user %s cannot be checked: %v", userID, derr)
				WriteError(w, http.StatusServiceUnavailable, "mfa_unreadable",
					"The server cannot check authenticator codes, because its encryption key is missing or has changed. Use a recovery code, or ask an admin to put the key back.")
				return
			}
			if derr == nil && VerifyTOTPCode(string(secretBytes), totpCode, now) {
				mfaOK = true
			}
		}
		if !mfaOK && recCode != "" {
			var hashes []string
			_ = json.Unmarshal(recoveryRaw, &hashes)
			if remaining, matched := ConsumeRecoveryCode(hashes, recCode); matched {
				remJSON, _ := json.Marshal(remaining)
				_, _ = dbPool.Exec(ctx, `UPDATE users SET totp_recovery_hashes = $1::jsonb, updated_at = NOW() WHERE id = $2`, string(remJSON), userID)
				RecordSecurityAudit(ctx, userID, "mfa_recovery_code_used", "user", userID, ip, map[string]interface{}{"remaining": len(remaining)})
				mfaOK = true
			}
		}
		if !mfaOK {
			loginRateLimiter.recordFailure("ip:"+ip, now)
			loginRateLimiter.recordFailure("acct:"+email, now)
			RecordSecurityAudit(ctx, userID, "login_mfa_failed", "user", userID, ip, nil)
			WriteError(w, http.StatusUnauthorized, "invalid_mfa", "Invalid authenticator or recovery code")
			return
		}
	}

	loginRateLimiter.reset("ip:" + ip)
	loginRateLimiter.reset("acct:" + email)

	csrfToken, sessID, serr := createBrowserSession(ctx, w, r, userID)
	if serr != nil {
		WriteDatabaseError(w, serr, "Failed to create session")
		return
	}
	RecordSecurityAudit(ctx, userID, "login_password", "auth_session", sessID, ip, nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"authenticated": true,
		"csrf_token":    csrfToken,
		"user": map[string]interface{}{
			"id":           userID,
			"email":        email,
			"display_name": displayName,
			"role":         role,
			"totp_enabled": totpEnabled,
		},
	})
}

func HandleAuthLogout(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	if u != nil && u.SessionID != "" && dbPool != nil {
		_, _ = dbPool.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at = NOW() WHERE id = $1`, u.SessionID)
		RecordSecurityAudit(r.Context(), u.ID, "logout", "auth_session", u.SessionID, ClientIPFromRequest(r), nil)
	}
	ClearSessionCookie(w, r)
	WriteJSON(w, http.StatusOK, map[string]interface{}{"authenticated": false})
}

func HandleListAuthSessions(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	rows, err := dbPool.Query(r.Context(), `
		SELECT id::text, ip_address, user_agent, last_seen_at, expires_at, absolute_expires_at, created_at
		  FROM auth_sessions
		 WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW() AND absolute_expires_at > NOW()
		 ORDER BY last_seen_at DESC
	`, u.ID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed to list sessions")
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, ipAddr, ua string
		var lastSeen, exp, absExp, created time.Time
		if rows.Scan(&id, &ipAddr, &ua, &lastSeen, &exp, &absExp, &created) == nil {
			out = append(out, map[string]interface{}{
				"id":                  id,
				"current":             id == u.SessionID,
				"ip_address":          ipAddr,
				"user_agent":          ua,
				"last_seen_at":        lastSeen,
				"expires_at":          exp,
				"absolute_expires_at": absExp,
				"created_at":          created,
			})
		}
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"sessions": out})
}

func HandleRevokeAuthSession(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	id := mux.Vars(r)["id"]
	var tagRows int64
	if u.IsAdmin() {
		tag, err := dbPool.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`, id)
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed to revoke session")
			return
		}
		tagRows = tag.RowsAffected()
	} else {
		tag, err := dbPool.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, id, u.ID)
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed to revoke session")
			return
		}
		tagRows = tag.RowsAffected()
	}
	if tagRows == 0 {
		WriteError(w, http.StatusNotFound, "not_found", "Session not found")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "session_revoked", "auth_session", id, ClientIPFromRequest(r), nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{"revoked": true})
}

func HandleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	var currentHash sql.NullString
	if err := dbPool.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id = $1`, u.ID).Scan(&currentHash); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading user")
		return
	}
	if currentHash.Valid && currentHash.String != "" && !VerifyPassword(req.CurrentPassword, currentHash.String) {
		// Not a 401: that status means the session is gone, and this one is still good.
		WriteError(w, http.StatusBadRequest, "invalid_password", "Current password is incorrect")
		return
	}
	newHash, err := HashPassword(req.NewPassword)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if _, err := dbPool.Exec(r.Context(), `UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`, newHash, u.ID); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed updating password")
		return
	}
	// Revoke all other sessions on password change.
	_, _ = dbPool.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at = NOW() WHERE user_id = $1 AND id::text <> $2 AND revoked_at IS NULL`, u.ID, u.SessionID)
	RecordSecurityAudit(r.Context(), u.ID, "password_changed", "user", u.ID, ClientIPFromRequest(r), nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{"updated": true})
}

// --- TOTP MFA Enrollment & Verification ---

func HandleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	secret, err := GenerateTOTPSecret()
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "mfa_error", "Failed generating TOTP secret")
		return
	}
	encSecret, err := EncryptSecretBytes("users:"+u.ID+":totp_secret", []byte(secret))
	if err != nil {
		WriteSecretNotSaved(w, err)
		return
	}
	// The new secret waits here until a code from it is confirmed. The current authenticator keeps
	// working until then, so closing the dialog halfway locks nobody out.
	if _, err := dbPool.Exec(r.Context(), `UPDATE users SET totp_pending_secret_enc = $1, updated_at = NOW() WHERE id = $2`, encSecret, u.ID); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed storing TOTP secret")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"secret": secret,
		"uri":    BuildTOTPURI(u.Email, secret),
	})
}

func HandleMFAVerify(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	var encSecret []byte
	// First-run setup and an accepted invite store their first secret in totp_secret_enc, which is
	// what a user without a pending one confirms. Once two-factor is on, only a pending secret counts.
	if err := dbPool.QueryRow(r.Context(), `
		SELECT COALESCE(totp_pending_secret_enc, CASE WHEN totp_enabled THEN NULL ELSE totp_secret_enc END)
		  FROM users WHERE id = $1
	`, u.ID).Scan(&encSecret); err != nil {
		WriteDatabaseError(w, err, "Failed loading user")
		return
	}
	if len(encSecret) == 0 {
		WriteError(w, http.StatusBadRequest, "mfa_not_enrolled", "Start MFA enrollment first")
		return
	}
	secretBytes, err := DecryptSecretBytes("users:"+u.ID+":totp_secret", encSecret)
	if err != nil {
		log.Printf("[SECURITY] The new authenticator of user %s cannot be checked: %v", u.ID, err)
		WriteError(w, http.StatusConflict, "mfa_unreadable",
			"The server cannot check this code, because its encryption key is missing or has changed. Set up the authenticator again once the key works.")
		return
	}
	if !VerifyTOTPCode(string(secretBytes), req.Code, time.Now().UTC()) {
		WriteError(w, http.StatusBadRequest, "invalid_code", "Invalid 6-digit authenticator code")
		return
	}
	recoveryPlain, recoveryHashes, err := GenerateRecoveryCodes(10)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "mfa_error", "Failed generating recovery codes")
		return
	}
	recJSON, _ := json.Marshal(recoveryHashes)
	if _, err := dbPool.Exec(r.Context(), `
		UPDATE users
		   SET totp_enabled = TRUE, totp_secret_enc = $1, totp_pending_secret_enc = NULL,
		       totp_recovery_hashes = $2::jsonb, updated_at = NOW()
		 WHERE id = $3
	`, encSecret, string(recJSON), u.ID); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed enabling MFA")
		return
	}
	// Terminate all other pre-existing sessions when MFA is enabled (defense in depth).
	_, _ = dbPool.Exec(r.Context(), `UPDATE auth_sessions SET revoked_at = NOW() WHERE user_id = $1 AND id::text <> $2 AND revoked_at IS NULL`, u.ID, u.SessionID)
	RecordSecurityAudit(r.Context(), u.ID, "mfa_enabled", "user", u.ID, ClientIPFromRequest(r), nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"totp_enabled":   true,
		"recovery_codes": recoveryPlain,
	})
}

func HandleMFARegenerateRecovery(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	recoveryPlain, recoveryHashes, err := GenerateRecoveryCodes(10)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "mfa_error", "Failed generating recovery codes")
		return
	}
	recJSON, _ := json.Marshal(recoveryHashes)
	if _, err := dbPool.Exec(r.Context(), `UPDATE users SET totp_recovery_hashes = $1::jsonb, updated_at = NOW() WHERE id = $2`, string(recJSON), u.ID); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed updating recovery codes")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "mfa_recovery_regenerated", "user", u.ID, ClientIPFromRequest(r), nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{"recovery_codes": recoveryPlain})
}

// --- Scoped Personal API / Extension / MCP Tokens & 1-Click Extension Pairing ---

func HandleListAPITokens(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	rows, err := dbPool.Query(r.Context(), `
		SELECT id::text, name, client_type, token_prefix, scopes, expires_at, last_used_at, created_at
		  FROM api_tokens
		 WHERE user_id = $1 AND revoked_at IS NULL
		 ORDER BY created_at DESC
	`, u.ID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed listing tokens")
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, name, clientType, prefix string
		var scopes []string
		var exp, lastUsed *time.Time
		var created time.Time
		if rows.Scan(&id, &name, &clientType, &prefix, &scopes, &exp, &lastUsed, &created) == nil {
			out = append(out, map[string]interface{}{
				"id":           id,
				"name":         name,
				"client_type":  clientType,
				"token_prefix": prefix,
				"scopes":       scopes,
				"expires_at":   exp,
				"last_used_at": lastUsed,
				"created_at":   created,
			})
		}
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"tokens": out})
}

func HandleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	var req struct {
		Name          string   `json:"name"`
		ClientType    string   `json:"client_type"` // extension, mcp, api
		Scopes        []string `json:"scopes"`
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.ToUpper(req.ClientType) + " Token"
	}
	if len(name) > 100 {
		name = name[:100]
	}
	scopes, err := AllowedTokenScopesForClient(strings.ToLower(strings.TrimSpace(req.ClientType)), u.IsAdmin(), req.Scopes)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_scopes", err.Error())
		return
	}
	clientType := strings.ToLower(strings.TrimSpace(req.ClientType))
	rawSecret, err := GenerateRandomToken(32)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "token_error", "Failed generating token")
		return
	}
	fullToken := TokenPrefixForClient(clientType) + rawSecret
	prefix := fullToken
	if len(prefix) > 18 {
		prefix = prefix[:18]
	}
	var expiresAt *time.Time
	if req.ExpiresInDays > 0 {
		if req.ExpiresInDays > 365 {
			req.ExpiresInDays = 365
		}
		t := time.Now().UTC().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &t
	}
	var rowID string
	err = dbPool.QueryRow(r.Context(), `
		INSERT INTO api_tokens (user_id, name, client_type, token_prefix, token_hash, scopes, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id::text
	`, u.ID, name, clientType, prefix, HashSecretToken(fullToken), scopes, expiresAt).Scan(&rowID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed saving token")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "api_token_created", "api_token", rowID, ClientIPFromRequest(r), map[string]interface{}{"client_type": clientType, "scopes": scopes})
	WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"id":           rowID,
		"name":         name,
		"client_type":  clientType,
		"token":        fullToken, // returned ONCE
		"token_prefix": prefix,
		"scopes":       scopes,
		"expires_at":   expiresAt,
	})
}

func HandleRevokeAPIToken(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	id := mux.Vars(r)["id"]
	var rows int64
	if u.IsAdmin() {
		tag, err := dbPool.Exec(r.Context(), `UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`, id)
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed revoking token")
			return
		}
		rows = tag.RowsAffected()
	} else {
		tag, err := dbPool.Exec(r.Context(), `UPDATE api_tokens SET revoked_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, id, u.ID)
		if err != nil {
			WriteError(w, http.StatusInternalServerError, "db_error", "Failed revoking token")
			return
		}
		rows = tag.RowsAffected()
	}
	if rows == 0 {
		WriteError(w, http.StatusNotFound, "not_found", "Token not found")
		return
	}
	RecordSecurityAudit(r.Context(), u.ID, "api_token_revoked", "api_token", id, ClientIPFromRequest(r), nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{"revoked": true})
}

func HandleCreateExtensionPairCode(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	var req struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Chrome Extension"
	}
	rawCode, err := GenerateRandomToken(24)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "pair_error", "Failed generating pairing code")
		return
	}
	exp := time.Now().UTC().Add(PairCodeTTL)
	scopes := []string{"targets:read", "scope_rules:read", "crawl:write", "auth_recording:write"}
	if _, err := dbPool.Exec(r.Context(), `
		INSERT INTO extension_pair_codes (user_id, code_hash, name, scopes, expires_at)
		VALUES ($1, $2, $3, $4, $5)
	`, u.ID, HashSecretToken(rawCode), name, scopes, exp); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed storing pairing code")
		return
	}
	WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"pair_code":  rawCode,
		"expires_at": exp,
		"scopes":     scopes,
	})
}

func HandleExchangeExtensionPairCode(w http.ResponseWriter, r *http.Request) {
	ip := ClientIPFromRequest(r)
	now := time.Now().UTC()
	if ok, retry := loginRateLimiter.check("pair:"+ip, now); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many pairing attempts")
		return
	}
	var req struct {
		PairCode string `json:"pair_code"`
		Name     string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	code := strings.TrimSpace(req.PairCode)
	if code == "" {
		WriteError(w, http.StatusBadRequest, "missing_pair_code", "pair_code is required")
		return
	}

	ctx := r.Context()
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		WriteDatabaseError(w, err, "Failed starting pairing transaction")
		return
	}
	defer tx.Rollback(ctx)

	var (
		codeID, userID, savedName string
		scopes                    []string
	)
	err = tx.QueryRow(ctx, `
		UPDATE extension_pair_codes
		   SET used_at = NOW()
		 WHERE code_hash = $1 AND used_at IS NULL AND expires_at > NOW()
		RETURNING id::text, user_id::text, name, scopes
	`, HashSecretToken(code)).Scan(&codeID, &userID, &savedName, &scopes)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		WriteDatabaseError(w, err, "Could not check the pairing code")
		return
	}
	if err != nil {
		loginRateLimiter.recordFailure("pair:"+ip, now)
		WriteError(w, http.StatusUnauthorized, "invalid_pair_code", "Pairing code is invalid or expired")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = savedName
	}
	rawSecret, err := GenerateRandomToken(32)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "token_error", "Failed generating extension token")
		return
	}
	fullToken := TokenPrefixForClient("extension") + rawSecret
	prefix := fullToken[:18]
	exp := now.Add(90 * 24 * time.Hour)
	var tokenID string
	err = tx.QueryRow(ctx, `
		INSERT INTO api_tokens (user_id, name, client_type, token_prefix, token_hash, scopes, expires_at)
		VALUES ($1, $2, 'extension', $3, $4, $5, $6)
		RETURNING id::text
	`, userID, name, prefix, HashSecretToken(fullToken), scopes, exp).Scan(&tokenID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed creating extension token")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed committing pairing")
		return
	}
	RecordSecurityAudit(ctx, userID, "extension_paired", "api_token", tokenID, ip, map[string]interface{}{"name": name})
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"token_id":     tokenID,
		"token":        fullToken,
		"token_prefix": prefix,
		"scopes":       scopes,
		"expires_at":   exp,
	})
}

// --- Admin User Management, Invite Links & Audit Log ---

func HandleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := dbPool.Query(r.Context(), `
		SELECT id::text, email, display_name, role, totp_enabled, disabled_at, created_at
		  FROM users
		 ORDER BY created_at ASC
	`)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed listing users")
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, email, displayName, role string
		var totpEnabled bool
		var disabledAt *time.Time
		var createdAt time.Time
		if rows.Scan(&id, &email, &displayName, &role, &totpEnabled, &disabledAt, &createdAt) == nil {
			out = append(out, map[string]interface{}{
				"id":           id,
				"email":        email,
				"display_name": displayName,
				"role":         role,
				"totp_enabled": totpEnabled,
				"disabled":     disabledAt != nil,
				"disabled_at":  disabledAt,
				"created_at":   createdAt,
			})
		}
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"users": out})
}

func HandleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := AuthUserFromContext(r.Context())
	targetUserID := mux.Vars(r)["id"]
	var req struct {
		Role        *string `json:"role"`
		Disabled    *bool   `json:"disabled"`
		DisplayName *string `json:"display_name"`
	}
	// A field this cannot change is refused, not ignored: an ignored one looks like it worked.
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Send only role, disabled or display_name.")
		return
	}

	ctx := r.Context()
	var currentRole string
	var currentDisabled *time.Time
	err := dbPool.QueryRow(ctx, `SELECT role, disabled_at FROM users WHERE id = $1`, targetUserID).Scan(&currentRole, &currentDisabled)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			WriteError(w, http.StatusNotFound, "not_found", "User not found")
			return
		}
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading user")
		return
	}

	nextRole := currentRole
	if req.Role != nil {
		v := strings.ToLower(strings.TrimSpace(*req.Role))
		if v != "admin" && v != "member" {
			WriteError(w, http.StatusBadRequest, "invalid_role", "Role must be admin or member")
			return
		}
		nextRole = v
	}
	nextDisabled := currentDisabled != nil
	if req.Disabled != nil {
		nextDisabled = *req.Disabled
	}

	// Never allow demoting or disabling the last active admin.
	if currentRole == "admin" && currentDisabled == nil && (nextRole != "admin" || nextDisabled) {
		var activeAdmins int
		_ = dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled_at IS NULL`).Scan(&activeAdmins)
		if activeAdmins <= 1 {
			WriteError(w, http.StatusConflict, "last_admin", "Cannot demote or disable the last active admin account")
			return
		}
	}

	var disabledParam interface{}
	if nextDisabled {
		now := time.Now().UTC()
		disabledParam = now
	}
	if req.DisplayName != nil {
		dn := strings.TrimSpace(*req.DisplayName)
		_, err = dbPool.Exec(ctx, `UPDATE users SET role = $1, disabled_at = $2, display_name = $3, updated_at = NOW() WHERE id = $4`, nextRole, disabledParam, dn, targetUserID)
	} else {
		_, err = dbPool.Exec(ctx, `UPDATE users SET role = $1, disabled_at = $2, updated_at = NOW() WHERE id = $3`, nextRole, disabledParam, targetUserID)
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed updating user")
		return
	}
	if nextDisabled {
		_, _ = dbPool.Exec(ctx, `UPDATE auth_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, targetUserID)
		_, _ = dbPool.Exec(ctx, `UPDATE api_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, targetUserID)
	}
	RecordSecurityAudit(ctx, actor.ID, "admin_user_updated", "user", targetUserID, ClientIPFromRequest(r), map[string]interface{}{"role": nextRole, "disabled": nextDisabled})
	WriteJSON(w, http.StatusOK, map[string]interface{}{"id": targetUserID, "role": nextRole, "disabled": nextDisabled})
}

func HandleAdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	actor := AuthUserFromContext(r.Context())
	var req struct {
		Email        string `json:"email"`
		Role         string `json:"role"`
		ExpiresHours int    `json:"expires_hours"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = "member"
	}
	if role != "admin" && role != "member" {
		WriteError(w, http.StatusBadRequest, "invalid_role", "Role must be admin or member")
		return
	}
	ttl := InviteDefaultTTL
	if req.ExpiresHours > 0 {
		if req.ExpiresHours > 168 {
			req.ExpiresHours = 168
		}
		ttl = time.Duration(req.ExpiresHours) * time.Hour
	}
	rawToken, err := GenerateRandomToken(32)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "invite_error", "Failed generating invite token")
		return
	}
	exp := time.Now().UTC().Add(ttl)
	email := strings.ToLower(strings.TrimSpace(req.Email))
	var inviteID string
	err = dbPool.QueryRow(r.Context(), `
		INSERT INTO invite_tokens (email, role, token_hash, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id::text
	`, email, role, HashSecretToken(rawToken), actor.ID, exp).Scan(&inviteID)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed creating invite")
		return
	}
	RecordSecurityAudit(r.Context(), actor.ID, "invite_created", "invite_token", inviteID, ClientIPFromRequest(r), map[string]interface{}{"email": email, "role": role})
	WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"id":           inviteID,
		"email":        email,
		"role":         role,
		"invite_token": rawToken, // displayed ONCE for admin to share
		"expires_at":   exp,
	})
}

func HandleAdminListInvites(w http.ResponseWriter, r *http.Request) {
	rows, err := dbPool.Query(r.Context(), `
		SELECT id::text, email, role, expires_at, used_at, created_at
		  FROM invite_tokens
		 ORDER BY created_at DESC
		 LIMIT 100
	`)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed listing invites")
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, email, role string
		var exp, created time.Time
		var usedAt *time.Time
		if rows.Scan(&id, &email, &role, &exp, &usedAt, &created) == nil {
			out = append(out, map[string]interface{}{
				"id":         id,
				"email":      email,
				"role":       role,
				"expires_at": exp,
				"used_at":    usedAt,
				"expired":    time.Now().UTC().After(exp),
				"created_at": created,
			})
		}
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"invites": out})
}

func HandleAdminDeleteInvite(w http.ResponseWriter, r *http.Request) {
	actor := AuthUserFromContext(r.Context())
	id := mux.Vars(r)["id"]
	tag, err := dbPool.Exec(r.Context(), `DELETE FROM invite_tokens WHERE id = $1 AND used_at IS NULL`, id)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed revoking invite")
		return
	}
	if tag.RowsAffected() == 0 {
		WriteError(w, http.StatusNotFound, "not_found", "Pending invite not found")
		return
	}
	RecordSecurityAudit(r.Context(), actor.ID, "invite_revoked", "invite_token", id, ClientIPFromRequest(r), nil)
	WriteJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}

func HandleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	ip := ClientIPFromRequest(r)
	now := time.Now().UTC()
	if ok, retry := loginRateLimiter.check("invite:"+ip, now); !ok {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retry))
		WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many invite attempts")
		return
	}
	var req struct {
		InviteToken string `json:"invite_token"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	rawTok := strings.TrimSpace(req.InviteToken)
	if rawTok == "" {
		WriteError(w, http.StatusBadRequest, "missing_invite", "invite_token is required")
		return
	}
	pwHash, err := HashPassword(req.Password)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}

	ctx := r.Context()
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		WriteDatabaseError(w, err, "Failed starting invite transaction")
		return
	}
	defer tx.Rollback(ctx)

	var inviteID, invitedEmail, invitedRole string
	err = tx.QueryRow(ctx, `
		SELECT id::text, email, role
		  FROM invite_tokens
		 WHERE token_hash = $1 AND used_at IS NULL AND expires_at > NOW()
		 FOR UPDATE
	`, HashSecretToken(rawTok)).Scan(&inviteID, &invitedEmail, &invitedRole)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		WriteDatabaseError(w, err, "Could not check the invite link")
		return
	}
	if err != nil {
		loginRateLimiter.recordFailure("invite:"+ip, now)
		WriteError(w, http.StatusUnauthorized, "invalid_invite", "Invite link is invalid or expired")
		return
	}

	email := strings.ToLower(strings.TrimSpace(req.Email))
	if invitedEmail != "" {
		if email != "" && email != invitedEmail {
			WriteError(w, http.StatusBadRequest, "email_mismatch", "This invite is bound to a different email address")
			return
		}
		email = invitedEmail
	}
	if email == "" || !strings.Contains(email, "@") {
		WriteError(w, http.StatusBadRequest, "invalid_email", "A valid email address is required")
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = strings.SplitN(email, "@", 2)[0]
	}

	totpSecret, _ := GenerateTOTPSecret()
	recoveryPlain, recoveryHashes, _ := GenerateRecoveryCodes(10)
	recJSON, _ := json.Marshal(recoveryHashes)

	var userID string
	err = tx.QueryRow(ctx, `
		INSERT INTO users (email, display_name, role, password_hash, totp_enabled, totp_recovery_hashes)
		VALUES ($1, $2, $3, $4, FALSE, $5::jsonb)
		RETURNING id::text
	`, email, displayName, invitedRole, pwHash, string(recJSON)).Scan(&userID)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			WriteError(w, http.StatusConflict, "email_exists", "An account with that email already exists")
			return
		}
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed creating account")
		return
	}
	if totpSecret != "" {
		if encTOTP, eerr := EncryptSecretBytes("users:"+userID+":totp_secret", []byte(totpSecret)); eerr == nil {
			_, _ = tx.Exec(ctx, `UPDATE users SET totp_secret_enc = $1 WHERE id = $2`, encTOTP, userID)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE invite_tokens SET used_by = $1, used_at = NOW() WHERE id = $2`, userID, inviteID); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed finalizing invite")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed committing account")
		return
	}

	csrfToken, sessID, serr := createBrowserSession(ctx, w, r, userID)
	if serr != nil {
		WriteError(w, http.StatusInternalServerError, "session_error", "Account created but session failed")
		return
	}
	RecordSecurityAudit(ctx, userID, "invite_accepted", "user", userID, ip, map[string]interface{}{"invite_id": inviteID, "role": invitedRole})
	WriteJSON(w, http.StatusCreated, map[string]interface{}{
		"authenticated":  true,
		"csrf_token":     csrfToken,
		"session_id":     sessID,
		"totp_secret":    totpSecret,
		"totp_uri":       BuildTOTPURI(email, totpSecret),
		"recovery_codes": recoveryPlain,
		"user": map[string]interface{}{
			"id":           userID,
			"email":        email,
			"display_name": displayName,
			"role":         invitedRole,
			"totp_enabled": false,
		},
	})
}

func HandleAdminAuditLog(w http.ResponseWriter, r *http.Request) {
	limit := parsePositiveIntQuery(r, "limit", 100, 500)
	rows, err := dbPool.Query(r.Context(), `
		SELECT l.id::text, COALESCE(l.actor_user_id::text, ''), COALESCE(u.email, ''),
		       l.action, l.resource_type, l.resource_id, l.ip_address, l.metadata, l.created_at
		  FROM security_audit_log l
		  LEFT JOIN users u ON u.id = l.actor_user_id
		 ORDER BY l.created_at DESC
		 LIMIT $1
	`, limit)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed querying security audit log")
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, actorID, actorEmail, action, resType, resID, ipAddr string
		var metaRaw []byte
		var created time.Time
		if rows.Scan(&id, &actorID, &actorEmail, &action, &resType, &resID, &ipAddr, &metaRaw, &created) == nil {
			var meta map[string]interface{}
			_ = json.Unmarshal(metaRaw, &meta)
			out = append(out, map[string]interface{}{
				"id":            id,
				"actor_user_id": actorID,
				"actor_email":   actorEmail,
				"action":        action,
				"resource_type": resType,
				"resource_id":   resID,
				"ip_address":    ipAddr,
				"metadata":      meta,
				"created_at":    created,
			})
		}
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"events": out})
}

// --- Per-User Preferences (fixes multi-user global active scope target conflict) ---

func HandleGetUserPreferences(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	var activeID sql.NullString
	err := dbPool.QueryRow(r.Context(), `SELECT active_scope_target_id::text FROM user_preferences WHERE user_id = $1`, u.ID).Scan(&activeID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed loading preferences")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"active_scope_target_id": activeID.String,
	})
}

func HandleUpdateUserPreferences(w http.ResponseWriter, r *http.Request) {
	u := AuthUserFromContext(r.Context())
	var req struct {
		ActiveScopeTargetID string `json:"active_scope_target_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "invalid_body", "Invalid JSON payload")
		return
	}
	targetID := strings.TrimSpace(req.ActiveScopeTargetID)
	var targetParam interface{}
	if targetID != "" {
		allowed, _, _, err := CanAccessScopeTarget(r.Context(), u, targetID, false)
		if err != nil {
			log.Printf("[WARN] Preference target access check failed: %v", err)
			WriteError(w, http.StatusForbidden, "forbidden", "Cannot access specified scope target")
			return
		}
		if !allowed {
			WriteError(w, http.StatusForbidden, "forbidden", "Cannot access specified scope target")
			return
		}
		targetParam = targetID
	}
	_, err := dbPool.Exec(r.Context(), `
		INSERT INTO user_preferences (user_id, active_scope_target_id, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (user_id) DO UPDATE SET active_scope_target_id = EXCLUDED.active_scope_target_id, updated_at = NOW()
	`, u.ID, targetParam)
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Failed saving preferences")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"active_scope_target_id": targetID})
}
