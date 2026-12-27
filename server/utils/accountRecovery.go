package utils

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// AccountReset says what to reset on an account. Both end every signed-in session of that user.
// Passkeys and API tokens are never touched.
type AccountReset struct {
	Password  bool
	TwoFactor bool
}

// ResetAccount lets somebody back into an account they are locked out of. It returns the new password
// when one was set: that is the only time it can be read. pgx.ErrNoRows means there is no such user.
func ResetAccount(ctx context.Context, userID string, reset AccountReset) (newPassword string, err error) {
	var newHash *string
	if reset.Password {
		if newPassword, err = generatePassword(); err != nil {
			return "", err
		}
		hash, err := HashPassword(newPassword)
		if err != nil {
			return "", err
		}
		newHash = &hash
	}

	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)

	var email string
	err = tx.QueryRow(ctx, `
		UPDATE users
		   SET password_hash           = COALESCE($2, password_hash),
		       totp_enabled            = totp_enabled AND NOT $3,
		       totp_secret_enc         = CASE WHEN $3 THEN NULL ELSE totp_secret_enc END,
		       totp_pending_secret_enc = CASE WHEN $3 THEN NULL ELSE totp_pending_secret_enc END,
		       totp_recovery_hashes    = CASE WHEN $3 THEN '[]'::jsonb ELSE totp_recovery_hashes END,
		       updated_at              = NOW()
		 WHERE id = $1
		RETURNING email
	`, userID, newHash, reset.TwoFactor).Scan(&email)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	// Somebody who forgot a password has usually just used up their sign-in attempts.
	loginRateLimiter.reset("acct:" + strings.ToLower(email))
	return newPassword, nil
}

// generatePassword returns 100 random bits in groups that are easy to read out and to type.
func generatePassword() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var sb strings.Builder
	for i, b := range buf {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alphabet[int(b)%len(alphabet)])
	}
	return sb.String(), nil
}

// HandleAdminResetPassword answers POST /admin/users/{id}/reset-password.
func HandleAdminResetPassword(w http.ResponseWriter, r *http.Request) {
	userID, password, ok := adminResetAccount(w, r, AccountReset{Password: true}, "admin_password_reset")
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	WriteJSON(w, http.StatusOK, map[string]interface{}{"id": userID, "password": password})
}

// HandleAdminResetTwoFactor answers POST /admin/users/{id}/reset-two-factor.
func HandleAdminResetTwoFactor(w http.ResponseWriter, r *http.Request) {
	userID, _, ok := adminResetAccount(w, r, AccountReset{TwoFactor: true}, "admin_two_factor_reset")
	if !ok {
		return
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{"id": userID, "totp_enabled": false})
}

func adminResetAccount(w http.ResponseWriter, r *http.Request, reset AccountReset, action string) (userID, newPassword string, ok bool) {
	actor := AuthUserFromContext(r.Context())
	id, err := uuid.Parse(mux.Vars(r)["id"])
	if err != nil {
		WriteError(w, http.StatusNotFound, "not_found", "User not found")
		return "", "", false
	}
	userID = id.String()
	if userID == actor.ID {
		WriteError(w, http.StatusBadRequest, "own_account", "Use Account security to change your own password or two-factor settings.")
		return "", "", false
	}
	newPassword, err = ResetAccount(r.Context(), userID, reset)
	if errors.Is(err, pgx.ErrNoRows) {
		WriteError(w, http.StatusNotFound, "not_found", "User not found")
		return "", "", false
	}
	if err != nil {
		WriteError(w, http.StatusInternalServerError, "db_error", "Could not reset this account. Try again.")
		return "", "", false
	}
	RecordSecurityAudit(r.Context(), actor.ID, action, "user", userID, ClientIPFromRequest(r), nil)
	return userID, newPassword, true
}
