package utils

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	SessionCookieHostName  = "__Host-ars0n_session"
	SessionCookiePlainName = "ars0n_session"
	CSRFCookieName         = "ars0n_csrf"

	SessionIdleTTL     = 8 * time.Hour
	SessionAbsoluteTTL = 7 * 24 * time.Hour
	InviteDefaultTTL   = 24 * time.Hour
	PairCodeTTL        = 5 * time.Minute
	MinPasswordLength  = 12

	// Argon2id parameters (OWASP 2025+ recommended baseline: 64 MiB, 3 iterations, 2 threads).
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// AuthUser represents the authenticated identity attached to an HTTP request context.
type AuthUser struct {
	ID              string   `json:"id"`
	Email           string   `json:"email"`
	DisplayName     string   `json:"display_name"`
	Role            string   `json:"role"` // "admin" or "member"
	TOTPEnabled     bool     `json:"totp_enabled"`
	AuthMethod      string   `json:"auth_method"`                 // "session" or "token"
	TokenID         string   `json:"token_id,omitempty"`          // populated for Bearer token auth
	TokenClientType string   `json:"token_client_type,omitempty"` // "extension", "mcp", or "api"
	TokenScopes     []string `json:"token_scopes,omitempty"`
	SessionID       string   `json:"session_id,omitempty"`
	CSRFToken       string   `json:"-"`
}

func (u *AuthUser) IsAdmin() bool {
	return u != nil && u.Role == "admin"
}

type authContextKey struct{}

// WithAuthUser returns a copy of ctx carrying user.
func WithAuthUser(ctx context.Context, user *AuthUser) context.Context {
	return context.WithValue(ctx, authContextKey{}, user)
}

// AuthUserFromContext extracts the authenticated user from ctx, or nil if unauthenticated.
func AuthUserFromContext(ctx context.Context) *AuthUser {
	if ctx == nil {
		return nil
	}
	u, _ := ctx.Value(authContextKey{}).(*AuthUser)
	return u
}

// WriteJSON writes a JSON response with explicit Content-Type and status code.
func WriteJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteError writes a standardized JSON error envelope across auth and API routes.
func WriteError(w http.ResponseWriter, status int, code, message string) {
	WriteJSON(w, status, map[string]interface{}{
		"error":   code,
		"message": message,
	})
}

// GenerateRandomToken returns a cryptographically random URL-safe token of nBytes entropy.
func GenerateRandomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashSecretToken returns the lowercase hex SHA-256 digest of rawToken for DB lookup.
func HashSecretToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// HashPassword hashes plain using Argon2id and encodes parameters, salt, and hash in PHC format.
func HashPassword(plain string) (string, error) {
	if len(plain) < MinPasswordLength {
		return "", fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := argon2.IDKey([]byte(plain), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword checks plain against a PHC-encoded Argon2id hash in constant time.
func VerifyPassword(plain, encoded string) bool {
	if plain == "" || encoded == "" {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory, iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false
	}
	if memory == 0 || iterations == 0 || parallelism == 0 || memory > 512*1024 || iterations > 20 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return false
	}
	wantHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(wantHash) == 0 {
		return false
	}
	gotHash := argon2.IDKey([]byte(plain), salt, iterations, memory, parallelism, uint32(len(wantHash)))
	return subtle.ConstantTimeCompare(gotHash, wantHash) == 1
}

// --- RFC 6238 TOTP MFA (HMAC-SHA1, 6 digits, 30-second window) ---

// GenerateTOTPSecret creates a 20-byte (160-bit) base32-encoded TOTP secret without padding.
func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// BuildTOTPURI constructs an otpauth:// provisioning URI for authenticator apps.
func BuildTOTPURI(email, secret string) string {
	issuer := "Ars0n Framework"
	label := url.PathEscape(issuer + ":" + email)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func computeTOTPAtCounter(secretBytes []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secretBytes)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", binCode%1000000)
}

// VerifyTOTPCode validates a 6-digit TOTP code against secret at now (+/- 1 step = +/- 30s skew).
func VerifyTOTPCode(secret, code string, now time.Time) bool {
	cleanCode := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	cleanCode = strings.ReplaceAll(cleanCode, "-", "")
	if len(cleanCode) != 6 {
		return false
	}
	secretBytes, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(secretBytes) == 0 {
		return false
	}
	step := uint64(now.UTC().Unix() / 30)
	for _, delta := range []int64{-1, 0, 1} {
		if delta < 0 && step == 0 {
			continue
		}
		candidate := computeTOTPAtCounter(secretBytes, uint64(int64(step)+delta))
		if subtle.ConstantTimeCompare([]byte(cleanCode), []byte(candidate)) == 1 {
			return true
		}
	}
	return false
}

// GenerateRecoveryCodes generates n single-use recovery codes (XXXX-XXXX) and their SHA-256 hashes.
func GenerateRecoveryCodes(n int) (plain []string, hashes []string, err error) {
	if n <= 0 {
		n = 10
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	plain = make([]string, 0, n)
	hashes = make([]string, 0, n)
	for i := 0; i < n; i++ {
		buf := make([]byte, 8)
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		var sb strings.Builder
		for j, b := range buf {
			if j == 4 {
				sb.WriteByte('-')
			}
			sb.WriteByte(alphabet[int(b)%len(alphabet)])
		}
		code := sb.String()
		plain = append(plain, code)
		hashes = append(hashes, HashSecretToken(normalizeRecoveryCode(code)))
	}
	return plain, hashes, nil
}

func normalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// ConsumeRecoveryCode checks code against hashes in constant time and returns (remaining, matched).
func ConsumeRecoveryCode(hashes []string, code string) ([]string, bool) {
	norm := normalizeRecoveryCode(code)
	if len(norm) < 6 {
		return hashes, false
	}
	want := HashSecretToken(norm)
	matchedIdx := -1
	for i, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(want), []byte(h)) == 1 && matchedIdx < 0 {
			matchedIdx = i
		}
	}
	if matchedIdx < 0 {
		return hashes, false
	}
	remaining := make([]string, 0, len(hashes)-1)
	remaining = append(remaining, hashes[:matchedIdx]...)
	remaining = append(remaining, hashes[matchedIdx+1:]...)
	return remaining, true
}

// --- First-run bootstrap token ---

var (
	bootstrapMu    sync.Mutex
	bootstrapToken string
	bootstrapSetAt time.Time
)

// InitAuthBootstrap checks if any operator exists in users. When empty, it prepares a one-time
// bootstrap setup token (from ARS0N_BOOTSTRAP_TOKEN or 32 random bytes) and logs it once to stdout.
func InitAuthBootstrap(ctx context.Context) error {
	if dbPool == nil {
		return nil
	}
	var count int
	if err := dbPool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return err
	}
	bootstrapMu.Lock()
	defer bootstrapMu.Unlock()
	if count > 0 {
		bootstrapToken = ""
		return nil
	}
	if envTok := strings.TrimSpace(os.Getenv("ARS0N_BOOTSTRAP_TOKEN")); envTok != "" {
		bootstrapToken = envTok
		bootstrapSetAt = time.Now().UTC()
		log.Printf("[AUTH] First-run setup required. Use the configured ARS0N_BOOTSTRAP_TOKEN at /setup to create the initial admin account.")
		return nil
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	bootstrapToken = hex.EncodeToString(raw)
	bootstrapSetAt = time.Now().UTC()
	log.Printf("========================================================================")
	log.Printf("[AUTH] FIRST-RUN SETUP REQUIRED (no operator accounts exist yet)")
	log.Printf("[AUTH] One-time Bootstrap Token: %s", bootstrapToken)
	log.Printf("[AUTH] Open the web UI (/setup) to create the initial admin account.")
	log.Printf("========================================================================")
	return nil
}

// VerifyBootstrapToken checks candidate against the active bootstrap token in constant time.
func VerifyBootstrapToken(candidate string) bool {
	bootstrapMu.Lock()
	defer bootstrapMu.Unlock()
	if bootstrapToken == "" {
		return false
	}
	cand := strings.TrimSpace(candidate)
	if len(cand) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cand), []byte(bootstrapToken)) == 1
}

// SetTestBootstrapToken sets a deterministic bootstrap token for unit tests.
func SetTestBootstrapToken(tok string) func() {
	bootstrapMu.Lock()
	prev := bootstrapToken
	prevAt := bootstrapSetAt
	bootstrapToken = tok
	bootstrapSetAt = time.Now().UTC()
	bootstrapMu.Unlock()
	return func() {
		bootstrapMu.Lock()
		bootstrapToken = prev
		bootstrapSetAt = prevAt
		bootstrapMu.Unlock()
	}
}

func clearBootstrapToken() {
	bootstrapMu.Lock()
	bootstrapToken = ""
	bootstrapMu.Unlock()
}

// --- Sliding-window login rate limiter & lockout ---

type authRateLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	window   time.Duration
	maxHits  int
}

var loginRateLimiter = &authRateLimiter{
	attempts: map[string][]time.Time{},
	window:   15 * time.Minute,
	maxHits:  10,
}

func (l *authRateLimiter) check(key string, now time.Time) (allowed bool, retryAfterSec int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	prev := l.attempts[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, key)
		return true, 0
	}
	l.attempts[key] = kept
	if len(kept) >= l.maxHits {
		wait := int(kept[0].Add(l.window).Sub(now).Seconds()) + 1
		if wait < 1 {
			wait = 1
		}
		return false, wait
	}
	return true, 0
}

func (l *authRateLimiter) recordFailure(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	prev := l.attempts[key]
	kept := prev[:0]
	for _, ts := range prev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	l.attempts[key] = kept
}

func (l *authRateLimiter) reset(key string) {
	l.mu.Lock()
	delete(l.attempts, key)
	l.mu.Unlock()
}

// --- Cookie, IP, Scope & Audit helpers ---

func isRequestHTTPS(r *http.Request) bool {
	if IsPublicMode() {
		return true
	}
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// SetSessionCookie writes the session cookie (using __Host-ars0n_session with Secure on HTTPS or
// ARS0N_PUBLIC_MODE=true, and ars0n_session on plain local HTTP) plus the companion CSRF cookie.
func SetSessionCookie(w http.ResponseWriter, r *http.Request, rawSessionToken, csrfToken string, expiresAt time.Time) {
	secure := isRequestHTTPS(r)
	cookieName := SessionCookiePlainName
	if secure {
		cookieName = SessionCookieHostName
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    rawSessionToken,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    csrfToken,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSessionCookie expires both possible session cookie names and the CSRF cookie.
func ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	secure := isRequestHTTPS(r)
	for _, name := range []string{SessionCookieHostName, SessionCookiePlainName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			Expires:  time.Unix(0, 0),
			HttpOnly: true,
			Secure:   name == SessionCookieHostName || secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ReadSessionCookie returns the raw session token from __Host-ars0n_session or ars0n_session.
func ReadSessionCookie(r *http.Request) string {
	if c, err := r.Cookie(SessionCookieHostName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	if !IsPublicMode() {
		if c, err := r.Cookie(SessionCookiePlainName); err == nil && strings.TrimSpace(c.Value) != "" {
			return strings.TrimSpace(c.Value)
		}
	}
	return ""
}

// ClientIPFromRequest extracts the client IP for rate limiting and security audit logging.
func ClientIPFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
			return strings.TrimSpace(parts[0])
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// RecordSecurityAudit writes an audit trail entry to security_audit_log.
func RecordSecurityAudit(ctx context.Context, actorUserID, action, resourceType, resourceID, ip string, metadata map[string]interface{}) {
	if dbPool == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	metaJSON := []byte("{}")
	if metadata != nil {
		if b, err := json.Marshal(metadata); err == nil {
			metaJSON = b
		}
	}
	var actor interface{}
	if strings.TrimSpace(actorUserID) != "" {
		actor = actorUserID
	}
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO security_audit_log (actor_user_id, action, resource_type, resource_id, ip_address, metadata)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb)
	`, actor, action, resourceType, resourceID, ip, string(metaJSON)); err != nil {
		log.Printf("[WARN] Failed to write security_audit_log (%s): %v", action, err)
	}
}

// HasTokenScope checks whether a Bearer-token-authenticated user carries requiredScope.
// Interactive browser sessions carry full user-role capabilities and return true.
func HasTokenScope(u *AuthUser, requiredScope string) bool {
	if u == nil {
		return false
	}
	if u.AuthMethod != "token" {
		return true
	}
	if requiredScope == "" {
		return true
	}
	for _, s := range u.TokenScopes {
		if s == "*" || s == requiredScope {
			return true
		}
		// Hierarchical MCP/API wildcard grants: mcp:hunt implies mcp:read; api:write implies api:read.
		if s == "mcp:hunt" && requiredScope == "mcp:read" {
			return true
		}
		if s == "mcp:secrets" && (requiredScope == "mcp:hunt" || requiredScope == "mcp:read") {
			return true
		}
		if s == "api:write" && requiredScope == "api:read" {
			return true
		}
	}
	return false
}

// AllowedTokenScopesForClient filters requested scopes to the legal set for clientType and user role.
func AllowedTokenScopesForClient(clientType string, isAdmin bool, requested []string) ([]string, error) {
	validByType := map[string]map[string]bool{
		"extension": {
			"targets:read":         true,
			"scope_rules:read":     true,
			"crawl:write":          true,
			"auth_recording:write": true,
		},
		"mcp": {
			"mcp:read":    true,
			"mcp:hunt":    true,
			"mcp:secrets": true,
		},
		"api": {
			"api:read":  true,
			"api:write": true,
		},
	}
	allowedMap, ok := validByType[clientType]
	if !ok {
		return nil, errors.New("client_type must be one of: extension, mcp, api")
	}
	if len(requested) == 0 {
		switch clientType {
		case "extension":
			return []string{"targets:read", "scope_rules:read", "crawl:write", "auth_recording:write"}, nil
		case "mcp":
			return []string{"mcp:read"}, nil
		case "api":
			return []string{"api:read"}, nil
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		s := strings.TrimSpace(raw)
		if !allowedMap[s] {
			return nil, fmt.Errorf("scope %q is not permitted for client_type %q", s, clientType)
		}
		if s == "mcp:secrets" && !isAdmin {
			return nil, errors.New("scope mcp:secrets requires admin role")
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// TokenPrefixForClient returns the recognizable prefix for a newly minted token.
func TokenPrefixForClient(clientType string) string {
	switch clientType {
	case "extension":
		return "ars0n_ext_"
	case "mcp":
		return "ars0n_mcp_"
	default:
		return "ars0n_api_"
	}
}

func parsePositiveIntQuery(r *http.Request, name string, fallback, maxVal int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return fallback
	}
	if n > maxVal {
		return maxVal
	}
	return n
}
