package utils

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

// A restored key that cannot be read must stop the start. A new key would make saved secrets unreadable.
func TestLocalKeyFileThatCannotBeUsedStopsTheStart(t *testing.T) {
	defer SetTestMasterKEK(bytes.Repeat([]byte{1}, 32), false)()
	dir := t.TempDir()
	t.Setenv("ARS0N_MASTER_KEY", "")
	t.Setenv("ARS0N_MASTER_KEY_FILE", "")
	t.Setenv("ARS0N_PUBLIC_MODE", "false")

	// A folder in place of the file fails to read on every system, also for root.
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	damaged := filepath.Join(dir, "damaged")
	if err := os.WriteFile(damaged, []byte("half a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{unreadable, damaged} {
		t.Setenv("ARS0N_LOCAL_KEY_FILE", path)
		if err := InitMasterKEK(); err == nil || !strings.Contains(err.Error(), "ARS0N_MASTER_KEY") {
			t.Errorf("%s: got %v", filepath.Base(path), err)
		}
	}

	fresh := filepath.Join(dir, "fresh")
	t.Setenv("ARS0N_LOCAL_KEY_FILE", fresh)
	if err := InitMasterKEK(); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("first start wrote no key: %v", err)
	}

	// A folder that is a file: the new key cannot be written, so it must not be used either.
	SetTestMasterKEK(nil, false)
	t.Setenv("ARS0N_LOCAL_KEY_FILE", filepath.Join(fresh, "below", "key"))
	if err := InitMasterKEK(); err == nil || !strings.Contains(err.Error(), "ARS0N_MASTER_KEY") {
		t.Errorf("a key that cannot be kept was accepted: %v", err)
	}
	if enc, err := EncryptSecretString("api_keys", "row-1", "api_key_value", "secret"); err == nil {
		t.Errorf("a secret was encrypted without a key: %q", enc)
	}
}

func TestDatabaseUnavailable(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"nothing wrong", nil, false},
		{"no such row", fmt.Errorf("user: %w", pgx.ErrNoRows), false},
		{"a refused value", &pgconn.PgError{Code: "22P02"}, false},
		{"a value of another type", pgx.ScanArgError{Err: errors.New("x")}, false},
		{"shutting down", &pgconn.PgError{Code: "57P01"}, true},
		{"starting", fmt.Errorf("connect: %w", &pgconn.PgError{Code: "57P03"}), true},
		{"no free connection", &pgconn.PgError{Code: "53300"}, true},
		{"cut off", io.ErrUnexpectedEOF, true},
	} {
		if got := DatabaseUnavailable(c.err); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
