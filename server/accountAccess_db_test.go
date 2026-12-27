package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

const oldTestPassword = "an old password nobody remembers"

// addAccount creates a user who has everything a reset may touch: a password, two-factor with a
// recovery code, a signed-in browser, a passkey and an API token.
func addAccount(t *testing.T, ctx context.Context, role string) (user *utils.AuthUser, secret, recoveryCode string) {
	t.Helper()
	id := uuid.New().String()
	user = &utils.AuthUser{ID: id, Email: "account-" + id + "@example.com", Role: role, AuthMethod: "session", CSRFToken: "csrf-" + id}
	hash, err := utils.HashPassword(oldTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	secret, err = utils.GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encSecret, err := utils.EncryptSecretBytes("users:"+id+":totp_secret", []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	plain, hashes, err := utils.GenerateRecoveryCodes(1)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _ := json.Marshal(hashes)
	for _, q := range []struct {
		sql  string
		args []interface{}
	}{
		{`INSERT INTO users (id, email, display_name, role, password_hash, totp_enabled, totp_secret_enc, totp_pending_secret_enc, totp_recovery_hashes)
		  VALUES ($1, $2, 'Account', $3, $4, TRUE, $5, $5, $6::jsonb)`, []interface{}{id, user.Email, role, hash, encSecret, string(recovery)}},
		{`INSERT INTO auth_sessions (user_id, token_hash, csrf_token, expires_at, absolute_expires_at)
		  VALUES ($1, $2, 'c', NOW() + INTERVAL '1 hour', NOW() + INTERVAL '1 hour')`, []interface{}{id, "session-" + id}},
		{`INSERT INTO webauthn_credentials (user_id, credential_id, public_key_cose) VALUES ($1, $2, '\x01')`, []interface{}{id, "passkey-" + id}},
		{`INSERT INTO api_tokens (user_id, name, client_type, token_prefix, token_hash) VALUES ($1, 'ci', 'api', 'a', $2)`, []interface{}{id, "token-" + id}},
	} {
		if _, err := dbPool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
	return user, secret, plain[0]
}

func countRows(t *testing.T, ctx context.Context, sql string, args ...interface{}) int {
	t.Helper()
	var n int
	if err := dbPool.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// signIn posts the login form from its own address, because ten failures from one address block it.
func signIn(r http.Handler, ip, email, password, code string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"email": email, "password": password, "totp_code": code})
	req := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(body))
	req.RemoteAddr = ip + ":4000"
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

// codeNow is what an authenticator app shows for secret right now (RFC 6238, SHA-1, 6 digits).
func codeNow(t *testing.T, secret string) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(time.Now().Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:])&0x7fffffff)%1000000)
}

func TestResetPasswordCommand(t *testing.T) {
	ctx := openToolScanTestDB(t)
	defer utils.SetTestMasterKEK(bytes.Repeat([]byte{7}, 32), true)()
	r := buildRouter()
	user, secret, _ := addAccount(t, ctx, "admin")
	if rec := signIn(r, "192.0.2.75", user.Email, oldTestPassword, codeNow(t, secret)); rec.Code != http.StatusOK {
		t.Fatalf("the account cannot sign in before the reset: HTTP %d %s", rec.Code, rec.Body.String())
	}

	var out, errOut bytes.Buffer
	if code := resetPasswordCommand(ctx, dbPool, strings.ToUpper(user.Email), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	found := regexp.MustCompile(`(?m)^    ([A-Z2-9]{4}(?:-[A-Z2-9]{4}){4})$`).FindAllStringSubmatch(out.String(), -1)
	if len(found) != 1 {
		t.Fatalf("want the new password once, got:\n%s", out.String())
	}

	if rec := signIn(r, "192.0.2.75", user.Email, oldTestPassword, ""); rec.Code == http.StatusOK {
		t.Error("the old password still works")
	}
	if n := countRows(t, ctx, `SELECT COUNT(*) FROM auth_sessions WHERE user_id = $1 AND revoked_at IS NULL`, user.ID); n != 0 {
		t.Errorf("%d browsers are still signed in", n)
	}
	if rec := signIn(r, "192.0.2.75", user.Email, found[0][1], ""); rec.Code != http.StatusOK {
		t.Errorf("the new password does not sign in on its own: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if n := countRows(t, ctx, `SELECT COUNT(*) FROM users WHERE id = $1 AND NOT totp_enabled AND totp_secret_enc IS NULL AND totp_pending_secret_enc IS NULL AND totp_recovery_hashes = '[]'::jsonb`, user.ID); n != 1 {
		t.Error("two-factor or its recovery codes were left behind")
	}
	if n := countRows(t, ctx, `SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = $1`, user.ID); n != 1 {
		t.Error("the passkey is gone")
	}
	if n := countRows(t, ctx, `SELECT COUNT(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL`, user.ID); n != 1 {
		t.Error("the API token was revoked")
	}
	if n := countRows(t, ctx, `SELECT COUNT(*) FROM security_audit_log WHERE action = 'password_reset_from_command_line' AND resource_id = $1`, user.ID); n != 1 {
		t.Errorf("%d audit entries, want 1", n)
	}

	out.Reset()
	errOut.Reset()
	if code := resetPasswordCommand(ctx, dbPool, "nobody-"+user.ID+"@example.com", &out, &errOut); code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "No account uses") {
		t.Errorf("unknown email: exit %d, out %q, err %q", code, out.String(), errOut.String())
	}
}

func TestCommandLineExplainsItself(t *testing.T) {
	for _, args := range [][]string{{"reset-password"}, {"help"}, {"reset-password", "a@example.com", "b"}} {
		var out, errOut bytes.Buffer
		if code := runCommand(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "reset-password <email>") {
			t.Errorf("%v: exit %d, %q", args, code, errOut.String())
		}
	}
}

func TestAdminResetsAnotherAccount(t *testing.T) {
	ctx := openToolScanTestDB(t)
	defer utils.SetTestMasterKEK(bytes.Repeat([]byte{7}, 32), true)()
	r := buildRouter()
	admin, _, _ := addAccount(t, ctx, "admin")
	member, secret, _ := addAccount(t, ctx, "member")

	// Ten wrong passwords lock the account for fifteen minutes. The reset has to lift that as well.
	for i := 0; i < 10; i++ {
		signIn(r, "192.0.2.76", member.Email, "wrong password", "")
	}
	rec := postAs(r, admin, "/admin/users/"+member.ID+"/reset-password", ``)
	var got struct{ Password string }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK || got.Password == "" {
		t.Fatalf("reset password: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("the answer with the password may be cached")
	}
	if n := countRows(t, ctx, `SELECT COUNT(*) FROM auth_sessions WHERE user_id = $1 AND revoked_at IS NULL`, member.ID); n != 0 {
		t.Errorf("%d browsers are still signed in", n)
	}
	if rec := signIn(r, "192.0.2.77", member.Email, got.Password, ""); rec.Code == http.StatusOK {
		t.Error("resetting the password also turned two-factor off")
	}
	if rec := signIn(r, "192.0.2.77", member.Email, got.Password, codeNow(t, secret)); rec.Code != http.StatusOK {
		t.Errorf("new password with a code: HTTP %d %s", rec.Code, rec.Body.String())
	}

	if rec := postAs(r, admin, "/admin/users/"+member.ID+"/reset-two-factor", ``); rec.Code != http.StatusOK {
		t.Fatalf("reset two-factor: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := signIn(r, "192.0.2.77", member.Email, got.Password, ""); rec.Code != http.StatusOK {
		t.Errorf("after the two-factor reset: HTTP %d %s", rec.Code, rec.Body.String())
	}
	for _, action := range []string{"admin_password_reset", "admin_two_factor_reset"} {
		if n := countRows(t, ctx, `SELECT COUNT(*) FROM security_audit_log WHERE action = $1 AND resource_id = $2 AND actor_user_id = $3`, action, member.ID, admin.ID); n != 1 {
			t.Errorf("%s: %d audit entries, want 1", action, n)
		}
	}

	for _, tc := range []struct {
		name, path string
		user       *utils.AuthUser
		status     int
	}{
		{"own password", "/admin/users/" + admin.ID + "/reset-password", admin, 400},
		{"own two-factor", "/admin/users/" + strings.ToUpper(admin.ID) + "/reset-two-factor", admin, 400},
		{"unknown user", "/admin/users/" + uuid.New().String() + "/reset-password", admin, 404},
		{"no id", "/admin/users/x/reset-password", admin, 404},
		{"a member", "/admin/users/" + admin.ID + "/reset-password", member, 403},
	} {
		if rec := postAs(r, tc.user, tc.path, ``); rec.Code != tc.status {
			t.Errorf("%s: HTTP %d %s, want %d", tc.name, rec.Code, rec.Body.String(), tc.status)
		}
	}
}

// A new authenticator must not replace the working one before a code from it is confirmed.
func TestNewAuthenticatorWaitsForItsFirstCode(t *testing.T) {
	ctx := openToolScanTestDB(t)
	defer utils.SetTestMasterKEK(bytes.Repeat([]byte{7}, 32), true)()
	r := buildRouter()
	user, oldSecret, _ := addAccount(t, ctx, "member")
	if _, err := dbPool.Exec(ctx, `UPDATE users SET totp_pending_secret_enc = NULL WHERE id = $1`, user.ID); err != nil {
		t.Fatal(err)
	}
	if rec := postAs(r, user, "/auth/mfa/verify", `{"code":"`+codeNow(t, oldSecret)+`"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("confirming with nothing set up: HTTP %d, want 400", rec.Code)
	}

	rec := postAs(r, user, "/auth/mfa/enroll", ``)
	var enrolled struct{ Secret string }
	if err := json.Unmarshal(rec.Body.Bytes(), &enrolled); err != nil || enrolled.Secret == "" {
		t.Fatalf("enroll: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := signIn(r, "192.0.2.78", user.Email, oldTestPassword, codeNow(t, oldSecret)); rec.Code != http.StatusOK {
		t.Errorf("the current authenticator stopped working before the new one was confirmed: HTTP %d", rec.Code)
	}
	if rec := signIn(r, "192.0.2.78", user.Email, oldTestPassword, codeNow(t, enrolled.Secret)); rec.Code == http.StatusOK {
		t.Error("a new authenticator signs in before it was confirmed")
	}
	if rec := postAs(r, user, "/auth/mfa/verify", `{"code":"`+codeNow(t, enrolled.Secret)+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("verify: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := signIn(r, "192.0.2.78", user.Email, oldTestPassword, codeNow(t, enrolled.Secret)); rec.Code != http.StatusOK {
		t.Errorf("the new authenticator does not sign in: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if rec := signIn(r, "192.0.2.78", user.Email, oldTestPassword, codeNow(t, oldSecret)); rec.Code == http.StatusOK {
		t.Error("the replaced authenticator still signs in")
	}
}

// A token that reaches these routes could give itself more rights than it was made with.
func TestAccountRoutesRefuseTokens(t *testing.T) {
	r := buildRouter()
	want := []string{"/auth/sessions", "/auth/sessions/{id}", "/auth/password", "/auth/mfa/enroll", "/auth/mfa/verify",
		"/auth/mfa/recovery-codes", "/auth/tokens", "/auth/tokens/{id}", "/auth/extension/pair-code",
		"/auth/webauthn/register/begin", "/auth/webauthn/register/finish", "/auth/webauthn/credentials",
		"/auth/webauthn/credentials/{id}", "/admin/users/{id}/reset-password", "/admin/users/{id}/reset-two-factor"}
	for _, path := range want {
		if !exactRoutePolicies[path].SessionOnly {
			t.Errorf("%s accepts tokens", path)
		}
		for client, scopes := range map[string][]string{"api": {"api:read", "api:write"}, "mcp": {"mcp:read", "mcp:hunt", "mcp:secrets"}} {
			for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
				req := httptest.NewRequest(method, materializeRoutePath(path), strings.NewReader(`{}`))
				req = req.WithContext(utils.WithAuthUser(req.Context(), &utils.AuthUser{
					ID: uuid.New().String(), Role: "admin", AuthMethod: "token", TokenClientType: client, TokenScopes: scopes}))
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)
				if rec.Code == http.StatusMethodNotAllowed || rec.Code == http.StatusNotFound {
					continue
				}
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"session_required"`) {
					t.Errorf("%s token on %s %s: HTTP %d %s, want 403 session_required", client, method, path, rec.Code, rec.Body.String())
				}
			}
		}
	}
}

func TestAdminUserUpdateRefusesFieldsItCannotChange(t *testing.T) {
	ctx := openToolScanTestDB(t)
	defer utils.SetTestMasterKEK(bytes.Repeat([]byte{7}, 32), true)()
	admin, _, _ := addAccount(t, ctx, "admin")
	member, _, _ := addAccount(t, ctx, "member")
	req := httptest.NewRequest(http.MethodPatch, "/admin/users/"+member.ID, strings.NewReader(`{"totp_enabled":false}`))
	req = req.WithContext(utils.WithAuthUser(req.Context(), admin))
	req.Header.Set("X-CSRF-Token", admin.CSRFToken)
	rec := httptest.NewRecorder()
	buildRouter().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("HTTP %d %s, want 400", rec.Code, rec.Body.String())
	}
}

// The interface signs people out when it sees a 401, so a wrong current password must not be one.
func TestWrongCurrentPasswordIsNotASignOut(t *testing.T) {
	ctx := openToolScanTestDB(t)
	defer utils.SetTestMasterKEK(bytes.Repeat([]byte{7}, 32), true)()
	user, _, _ := addAccount(t, ctx, "member")
	rec := postAs(buildRouter(), user, "/auth/password", `{"current_password":"not this one","new_password":"a long enough password"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_password"`) {
		t.Errorf("HTTP %d %s, want 400 invalid_password", rec.Code, rec.Body.String())
	}
}
