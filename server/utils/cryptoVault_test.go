package utils

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestParseMasterKeyMaterialAcceptsHexAndBase64(t *testing.T) {
	raw := bytes.Repeat([]byte{0x42}, 32)
	hexKey := hex.EncodeToString(raw)
	b64Key := base64.StdEncoding.EncodeToString(raw)
	urlKey := base64.RawURLEncoding.EncodeToString(raw)

	for _, candidate := range []string{hexKey, b64Key, urlKey, "  " + hexKey + "\n"} {
		got, err := ParseMasterKeyMaterial(candidate)
		if err != nil {
			t.Fatalf("ParseMasterKeyMaterial(%q) failed: %v", candidate, err)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("decoded key mismatch")
		}
	}

	for _, bad := range []string{"", "short", "zzzz", base64.StdEncoding.EncodeToString([]byte("too-short"))} {
		if _, err := ParseMasterKeyMaterial(bad); err == nil {
			t.Errorf("expected error for invalid key %q", bad)
		}
	}
}

func TestEncryptDecryptSecretStringBindsAADAndPreservesLegacyPlaintext(t *testing.T) {
	key := bytes.Repeat([]byte{0xA5}, 32)
	defer SetTestMasterKEK(key, true)()

	enc, err := EncryptSecretString("api_keys", "row-1", "api_key_value", `{"api_key":"sk-live-secret"}`)
	if err != nil {
		t.Fatalf("EncryptSecretString: %v", err)
	}
	if !IsEncryptedSecret(enc) {
		t.Fatalf("expected enc:v1: prefix, got %q", enc)
	}
	if strings.Contains(enc, "sk-live-secret") {
		t.Fatalf("ciphertext leaked plaintext")
	}

	got, err := DecryptSecretString("api_keys", "row-1", "api_key_value", enc)
	if err != nil {
		t.Fatalf("DecryptSecretString: %v", err)
	}
	if got != `{"api_key":"sk-live-secret"}` {
		t.Fatalf("decrypted = %q", got)
	}

	// Transplanting ciphertext to another row or column MUST fail GCM verification.
	if _, err := DecryptSecretString("api_keys", "row-2", "api_key_value", enc); err == nil {
		t.Errorf("expected AAD mismatch error when row ID changed")
	}
	if _, err := DecryptSecretString("ai_api_keys", "row-1", "api_key_value", enc); err == nil {
		t.Errorf("expected AAD mismatch error when table changed")
	}

	// Legacy unencrypted rows pass through cleanly for upgrade compatibility.
	legacy, err := DecryptSecretString("api_keys", "row-old", "api_key_value", `{"api_key":"legacy-plain"}`)
	if err != nil || legacy != `{"api_key":"legacy-plain"}` {
		t.Fatalf("legacy passthrough = (%q, %v)", legacy, err)
	}
}

func TestValidatePublicModeSecurityPosture(t *testing.T) {
	t.Setenv("ARS0N_PUBLIC_MODE", "true")
	t.Setenv("DB_PASSWORD", "strong-random-db-pass-987654")

	// Missing external KEK must fail closed in public mode.
	restore := SetTestMasterKEK(bytes.Repeat([]byte{0x11}, 32), false)
	if err := ValidatePublicModeSecurityPosture("postgres://ars0n:strong-random-db-pass-987654@db:5432/ars0n"); err == nil {
		t.Errorf("expected public mode to refuse non-external KEK")
	}
	restore()

	// External KEK + default postgres password must fail closed.
	restore = SetTestMasterKEK(bytes.Repeat([]byte{0x22}, 32), true)
	defer restore()
	if err := ValidatePublicModeSecurityPosture("postgres://postgres:postgres@db:5432/ars0n"); err == nil {
		t.Errorf("expected public mode to refuse default postgres password in DATABASE_URL")
	}
	if err := ValidatePublicModeSecurityPosture("postgres://postgres:strong-random-db-pass-987654@db:5432/ars0n"); err == nil {
		t.Errorf("expected public mode to refuse postgres superuser username in DATABASE_URL")
	}
	if err := ValidatePublicModeSecurityPosture("postgres://ars0n_app:ars0n_app_dev@db:5432/ars0n"); err == nil {
		t.Errorf("expected public mode to refuse dev fallback password in DATABASE_URL")
	}

	t.Setenv("DB_PASSWORD", "postgres")
	if err := ValidatePublicModeSecurityPosture("postgres://ars0n_app:strong-random-db-pass@db:5432/ars0n"); err == nil {
		t.Errorf("expected public mode to refuse DB_PASSWORD=postgres")
	}

	// External KEK + least-privilege role + strong DB password must pass.
	t.Setenv("DB_PASSWORD", "strong-random-db-pass-987654")
	if err := ValidatePublicModeSecurityPosture("postgres://ars0n_app:strong-random-db-pass-987654@db:5432/ars0n"); err != nil {
		t.Errorf("expected valid public mode config to pass, got: %v", err)
	}
}

func TestRedactCommandSecrets(t *testing.T) {
	raw := `nuclei -u https://app.example.com -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456" --cookie "session=secret123"`
	redacted := RedactCommandSecrets(raw)
	if strings.Contains(redacted, "eyJhbGci") || strings.Contains(redacted, "secret123") {
		t.Fatalf("command secrets were not redacted: %s", redacted)
	}
}
