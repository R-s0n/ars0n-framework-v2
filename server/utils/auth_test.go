package utils

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestArgon2idPasswordHashAndVerify(t *testing.T) {
	if _, err := HashPassword("short123"); err == nil {
		t.Fatal("expected short password (<12 chars) to be rejected")
	}
	hash, err := HashPassword("Correct-Horse-Battery-Staple-2026!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected PHC format: %q", hash)
	}
	if !VerifyPassword("Correct-Horse-Battery-Staple-2026!", hash) {
		t.Fatal("VerifyPassword failed for valid password")
	}
	if VerifyPassword("Wrong-Horse-Battery-Staple-2026!", hash) {
		t.Fatal("VerifyPassword accepted wrong password")
	}
	if VerifyPassword("Correct-Horse-Battery-Staple-2026!", "$argon2id$corrupted") {
		t.Fatal("VerifyPassword accepted malformed hash")
	}
}

func TestTOTPGenerationVerificationAndSkew(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	uri := BuildTOTPURI("rs0n@example.com", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected TOTP URI: %q", uri)
	}

	rawSecret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatalf("decode base32 secret: %v", err)
	}
	now := time.Unix(1797200010, 0).UTC()
	step := uint64(now.Unix() / 30)

	codeNow := computeTOTPAtCounter(rawSecret, step)
	codePrev := computeTOTPAtCounter(rawSecret, step-1)
	codeNext := computeTOTPAtCounter(rawSecret, step+1)
	codeTooOld := computeTOTPAtCounter(rawSecret, step-3)

	if !VerifyTOTPCode(secret, codeNow, now) {
		t.Fatal("expected current TOTP step to verify")
	}
	if !VerifyTOTPCode(secret, codePrev, now) {
		t.Fatal("expected -1 step skew to verify")
	}
	if !VerifyTOTPCode(secret, codeNext, now) {
		t.Fatal("expected +1 step skew to verify")
	}
	if VerifyTOTPCode(secret, codeTooOld, now) {
		t.Fatal("expected -3 step TOTP code to be rejected")
	}
	if VerifyTOTPCode(secret, "12345", now) {
		t.Fatal("expected 5-digit TOTP code to be rejected")
	}
}

func TestRecoveryCodesSingleUseConsumption(t *testing.T) {
	plain, hashes, err := GenerateRecoveryCodes(10)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes failed: %v", err)
	}
	if len(plain) != 10 || len(hashes) != 10 {
		t.Fatalf("expected 10 codes and 10 hashes, got %d / %d", len(plain), len(hashes))
	}
	// Accept lowercase without dash
	candidate := strings.ToLower(strings.ReplaceAll(plain[3], "-", ""))
	remaining, ok := ConsumeRecoveryCode(hashes, candidate)
	if !ok {
		t.Fatal("expected valid recovery code to match")
	}
	if len(remaining) != 9 {
		t.Fatalf("expected 9 remaining codes, got %d", len(remaining))
	}
	// Replay of same code must fail
	if _, ok2 := ConsumeRecoveryCode(remaining, plain[3]); ok2 {
		t.Fatal("expected consumed recovery code to fail on reuse")
	}
}

func TestBootstrapTokenAndRateLimiter(t *testing.T) {
	restore := SetTestBootstrapToken("bootstrap-secret-0123456789abcdef")
	defer restore()

	if !VerifyBootstrapToken("bootstrap-secret-0123456789abcdef") {
		t.Fatal("expected valid bootstrap token to verify")
	}
	if VerifyBootstrapToken("bootstrap-secret-wrong") {
		t.Fatal("expected wrong bootstrap token to fail")
	}
	if VerifyBootstrapToken("") {
		t.Fatal("expected empty bootstrap token to fail")
	}

	key := "unit-test-ip:user@example.local"
	now := time.Now().UTC()
	loginRateLimiter.reset(key)
	for i := 0; i < loginRateLimiter.maxHits; i++ {
		if allowed, _ := loginRateLimiter.check(key, now); !allowed {
			t.Fatalf("unexpected lockout after %d attempts", i)
		}
		loginRateLimiter.recordFailure(key, now)
	}
	if allowed, retryAfter := loginRateLimiter.check(key, now); allowed || retryAfter <= 0 {
		t.Fatalf("expected lockout after %d failures, got allowed=%v retry=%v", loginRateLimiter.maxHits, allowed, retryAfter)
	}
	loginRateLimiter.reset(key)
	if allowed, _ := loginRateLimiter.check(key, now); !allowed {
		t.Fatal("expected loginRateLimiter.reset to clear lockout")
	}
}

func TestTokenScopeEnforcementByClientAndRole(t *testing.T) {
	// Non-admin member MUST be rejected when requesting mcp:secrets.
	if _, err := AllowedTokenScopesForClient("mcp", false, []string{"mcp:read", "mcp:hunt", "mcp:secrets"}); err == nil {
		t.Fatal("non-admin member should be rejected when requesting mcp:secrets")
	}
	// Non-admin member requesting mcp:read + mcp:hunt succeeds.
	memberMCP, err := AllowedTokenScopesForClient("mcp", false, []string{"mcp:read", "mcp:hunt"})
	if err != nil || len(memberMCP) != 2 {
		t.Fatalf("member mcp:read/mcp:hunt failed: scopes=%v err=%v", memberMCP, err)
	}
	// Admin requesting mcp:secrets is permitted.
	adminMCP, err := AllowedTokenScopesForClient("mcp", true, []string{"mcp:read", "mcp:secrets"})
	if err != nil || len(adminMCP) != 2 {
		t.Fatalf("admin should be allowed mcp:secrets: scopes=%v err=%v", adminMCP, err)
	}
	// Extension client cannot claim mcp:hunt or api:write.
	if _, err := AllowedTokenScopesForClient("extension", true, []string{"targets:read", "mcp:hunt"}); err == nil {
		t.Fatal("extension client must reject non-extension scopes")
	}
	// Extension client valid scope succeeds.
	extScopes, err := AllowedTokenScopesForClient("extension", true, []string{"targets:read", "crawl:write"})
	if err != nil || len(extScopes) != 2 {
		t.Fatalf("unexpected extension scopes: %v err=%v", extScopes, err)
	}
}

func TestVerifyCSRFWithWriteBlocksLegacyMutatingGET(t *testing.T) {
	u := &AuthUser{
		ID:         "00000000-0000-0000-0000-000000000001",
		Role:       "member",
		AuthMethod: "session",
		CSRFToken:  "csrf-abc",
	}
	req := httptest.NewRequest(http.MethodGet, "/consolidate-subdomains/123", nil)
	if err := VerifyCSRF(req, u); err != nil {
		t.Fatalf("standard read GET should skip CSRF, got: %v", err)
	}
	if err := VerifyCSRFWithWrite(req, u, true); err == nil {
		t.Fatal("legacy mutating GET with forceWrite=true must require X-CSRF-Token")
	}
	req.Header.Set("X-CSRF-Token", "csrf-abc")
	if err := VerifyCSRFWithWrite(req, u, true); err != nil {
		t.Fatalf("legacy mutating GET with valid X-CSRF-Token should pass, got: %v", err)
	}
}

// buildCOSEES256 encodes a minimal canonical CBOR map for an EC2 P-256 ES256 public key:
// { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x(32B), -3: y(32B) }.
func buildCOSEES256(pub *ecdsa.PublicKey) []byte {
	pad32 := func(b []byte) []byte {
		out := make([]byte, 32)
		copy(out[32-len(b):], b)
		return out
	}
	x := pad32(pub.X.Bytes())
	y := pad32(pub.Y.Bytes())

	var buf []byte
	buf = append(buf, 0xa5)       // map(5)
	buf = append(buf, 0x01, 0x02) // 1: 2
	buf = append(buf, 0x03, 0x26) // 3: -7  (major 1, ai 6 => -1-6 = -7)
	buf = append(buf, 0x20, 0x01) // -1: 1
	buf = append(buf, 0x21, 0x58, 0x20)
	buf = append(buf, x...) // -2: bytes(32)
	buf = append(buf, 0x22, 0x58, 0x20)
	buf = append(buf, y...) // -3: bytes(32)
	return buf
}

func TestWebAuthnAttestationParseAndAssertionVerifyAndCloneDetection(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	coseKey := buildCOSEES256(&priv.PublicKey)

	rpID := "ars0n.example.com"
	rpHash := sha256.Sum256([]byte(rpID))
	credIDRaw := []byte("cred-id-unit-test-123456")

	// Build attestation authenticatorData: rpIdHash(32) || flags(0x41 UP+AT) || signCount(1) || aaguid(16) || credLen(2) || credID || coseKey
	attAuthData := make([]byte, 0, 55+len(credIDRaw)+len(coseKey))
	attAuthData = append(attAuthData, rpHash[:]...)
	attAuthData = append(attAuthData, 0x41) // UP | AT
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], 1)
	attAuthData = append(attAuthData, cnt[:]...)
	attAuthData = append(attAuthData, make([]byte, 16)...) // zero AAGUID
	var clen [2]byte
	binary.BigEndian.PutUint16(clen[:], uint16(len(credIDRaw)))
	attAuthData = append(attAuthData, clen[:]...)
	attAuthData = append(attAuthData, credIDRaw...)
	attAuthData = append(attAuthData, coseKey...)

	gotCredID, gotCOSE, gotAlg, gotCount, err := parseAttestationAuthData(attAuthData, rpID)
	if err != nil {
		t.Fatalf("parseAttestationAuthData failed: %v", err)
	}
	if gotCredID == "" || gotAlg != -7 || gotCount != 1 {
		t.Fatalf("unexpected parsed attestation: credID=%q alg=%d count=%d", gotCredID, gotAlg, gotCount)
	}

	// Build valid WebAuthn login assertion (signCount = 2 > stored 1)
	challenge := "dGVzdC1jaGFsbGVuZ2UtMTIzNDU2Nzg"
	clientData, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challenge,
		"origin":    "https://ars0n.example.com",
	})
	assertAuthData := make([]byte, 0, 37)
	assertAuthData = append(assertAuthData, rpHash[:]...)
	assertAuthData = append(assertAuthData, 0x01) // UP
	binary.BigEndian.PutUint32(cnt[:], 2)
	assertAuthData = append(assertAuthData, cnt[:]...)

	clientHash := sha256.Sum256(clientData)
	signed := append(append([]byte{}, assertAuthData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}

	newCnt, err := VerifyWebAuthnAssertion(gotCOSE, assertAuthData, clientData, sig, rpID, challenge, 1)
	if err != nil {
		t.Fatalf("VerifyWebAuthnAssertion failed for valid assertion: %v", err)
	}
	if newCnt != 2 {
		t.Fatalf("expected newSignCount=2, got %d", newCnt)
	}

	// Tampered signature must fail
	badSig := append([]byte{}, sig...)
	badSig[len(badSig)-1] ^= 0xff
	if _, err := VerifyWebAuthnAssertion(gotCOSE, assertAuthData, clientData, badSig, rpID, challenge, 1); err == nil {
		t.Fatal("expected tampered WebAuthn signature to fail")
	}

	// Non-increasing signCount (2 <= 2) must be rejected as possible cloned authenticator
	if _, err := VerifyWebAuthnAssertion(gotCOSE, assertAuthData, clientData, sig, rpID, challenge, 2); err == nil {
		t.Fatal("expected non-increasing signCount to fail clone check")
	}

	// Evil origin must be rejected
	evilClientData, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challenge,
		"origin":    "https://evil.example.com",
	})
	if _, err := VerifyWebAuthnAssertion(gotCOSE, assertAuthData, evilClientData, sig, rpID, challenge, 1); err == nil {
		t.Fatal("expected mismatched WebAuthn origin to fail")
	}
}
