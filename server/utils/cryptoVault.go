package utils

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	// secretEncPrefix marks strings encrypted at rest with the external Master KEK using AES-256-GCM
	// with table/row/column Additional Authenticated Data (AAD).
	secretEncPrefix = "enc:v1:"

	// Default Docker secret file path for the 32-byte Master KEK.
	defaultDockerMasterKeyPath = "/run/secrets/ars0n_master_key"

	// Local non-public fallback file path so a local workstation install gets a persistent KEK
	// across container restarts without requiring manual key generation on first run.
	defaultLocalMasterKeyPath = "/app/temp/.ars0n_master_key"
)

var (
	masterKEKMu       sync.RWMutex
	masterKEK         []byte
	masterKEKSource   string
	masterKEKExternal bool
)

// IsPublicMode reports whether the framework is running in internet-exposed production mode
// (ARS0N_PUBLIC_MODE=true / 1). Public mode enforces strict startup preconditions: external Master
// KEK, non-default database password, and Secure __Host- session cookies.
func IsPublicMode() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARS0N_PUBLIC_MODE")))
	return v == "true" || v == "1" || v == "yes"
}

// ParseMasterKeyMaterial decodes a 32-byte key from hex (64 chars) or base64 (standard, raw, or URL).
func ParseMasterKeyMaterial(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("master key is empty")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("master key must decode to exactly 32 bytes (64 hex chars or 32-byte base64)")
}

// InitMasterKEK loads the 32-byte Master KEK from (1) /run/secrets/ars0n_master_key (or
// ARS0N_MASTER_KEY_FILE), (2) ARS0N_MASTER_KEY env var, or (3) in non-public local mode only,
// a persistent 0600 key file under /app/temp. When it fails there is no key: nothing is encrypted
// or decrypted, and the next attempt to do so tries to load it again.
func InitMasterKEK() error {
	masterKEKMu.Lock()
	defer masterKEKMu.Unlock()

	// 1. Secret file mount (/run/secrets/ars0n_master_key or ARS0N_MASTER_KEY_FILE)
	secretPath := strings.TrimSpace(os.Getenv("ARS0N_MASTER_KEY_FILE"))
	if secretPath == "" {
		secretPath = defaultDockerMasterKeyPath
	}
	if data, err := os.ReadFile(secretPath); err == nil {
		key, perr := ParseMasterKeyMaterial(string(data))
		if perr != nil {
			return fmt.Errorf("invalid master key in %s: %w", secretPath, perr)
		}
		masterKEK = key
		masterKEKSource = secretPath
		masterKEKExternal = true
		return nil
	} else if !os.IsNotExist(err) && os.Getenv("ARS0N_MASTER_KEY_FILE") != "" {
		return fmt.Errorf("failed reading ARS0N_MASTER_KEY_FILE %s: %w", secretPath, err)
	}

	// 2. Environment variable ARS0N_MASTER_KEY
	if envKey := strings.TrimSpace(os.Getenv("ARS0N_MASTER_KEY")); envKey != "" {
		key, perr := ParseMasterKeyMaterial(envKey)
		if perr != nil {
			return fmt.Errorf("invalid ARS0N_MASTER_KEY: %w", perr)
		}
		masterKEK = key
		masterKEKSource = "ARS0N_MASTER_KEY"
		masterKEKExternal = true
		return nil
	}

	// 3. Refuse missing external KEK when exposed to the internet
	if IsPublicMode() {
		return errors.New("ARS0N_PUBLIC_MODE=true requires an external 32-byte Master KEK via /run/secrets/ars0n_master_key or ARS0N_MASTER_KEY")
	}

	// 4. Local-only persistent 0600 key file fallback
	localPath := strings.TrimSpace(os.Getenv("ARS0N_LOCAL_KEY_FILE"))
	if localPath == "" {
		localPath = defaultLocalMasterKeyPath
	}
	data, err := os.ReadFile(localPath)
	if err == nil {
		key, perr := ParseMasterKeyMaterial(string(data))
		if perr != nil {
			err = perr
		} else {
			masterKEK = key
			masterKEKSource = localPath
			masterKEKExternal = false
			log.Printf("[WARN] Using local auto-generated Master KEK from %s. Set ARS0N_MASTER_KEY or /run/secrets/ars0n_master_key before exposing this instance to the internet.", localPath)
			return nil
		}
	}
	// A new key next to one that is there but unusable would make every saved secret unreadable, and
	// if the file cannot be replaced either, what is saved from now on is lost at the next restart.
	if !os.IsNotExist(err) {
		return fmt.Errorf("the encryption key file %s cannot be used: %w. Put the key itself in .env as ARS0N_MASTER_KEY=<key> and start again", localPath, err)
	}
	// The same goes for a key that is missing while the database holds secrets it encrypted.
	saved, err := hasEncryptedSecrets(context.Background())
	if err != nil {
		return fmt.Errorf("there is no encryption key at %s, and the database could not say if it holds secrets that need one: %w", localPath, err)
	}
	if saved {
		return fmt.Errorf("there is no encryption key at %s, but the database holds secrets that were saved with one. Put that key in .env as ARS0N_MASTER_KEY=<key> and start again", localPath)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("failed generating local master key: %w", err)
	}
	hexKey := hex.EncodeToString(key) + "\n"
	err = os.MkdirAll(filepath.Dir(localPath), 0700)
	if err == nil {
		err = os.WriteFile(localPath, []byte(hexKey), 0600)
	}
	// A key that only lives in memory is gone at the next restart, and every secret saved with it too.
	if err != nil {
		return fmt.Errorf("a new encryption key could not be written to %s: %w. Make a key of 64 hex characters yourself, put it in .env as ARS0N_MASTER_KEY=<key> and start again", localPath, err)
	}
	masterKEK = key
	masterKEKSource = localPath
	masterKEKExternal = false
	log.Printf("[WARN] Generated local Master KEK at %s. Set ARS0N_MASTER_KEY or /run/secrets/ars0n_master_key before exposing this instance to the internet.", localPath)
	return nil
}

// ValidatePublicModeSecurityPosture checks mandatory production guardrails on startup.
// In ARS0N_PUBLIC_MODE=true, it refuses to start if an external Master KEK is missing or if the
// database connection uses the default postgres:postgres credentials.
func ValidatePublicModeSecurityPosture(databaseURL string) error {
	if !IsPublicMode() {
		return nil
	}
	masterKEKMu.RLock()
	ext := masterKEKExternal
	hasKey := len(masterKEK) == 32
	masterKEKMu.RUnlock()
	if !hasKey || !ext {
		return errors.New("ARS0N_PUBLIC_MODE=true requires an external 32-byte Master KEK (ARS0N_MASTER_KEY or /run/secrets/ars0n_master_key)")
	}
	dbPassEnv := strings.TrimSpace(os.Getenv("DB_PASSWORD"))
	if strings.EqualFold(dbPassEnv, "postgres") || strings.EqualFold(dbPassEnv, "ars0n_app_dev") || strings.EqualFold(dbPassEnv, "ars0n_mcp_ro_dev") {
		return errors.New("ARS0N_PUBLIC_MODE=true refuses default dev database password; set a strong random database password")
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN")), "ars0n-local-dev-broker-token-change-in-prod") {
		return errors.New("ARS0N_PUBLIC_MODE=true refuses default ARS0N_BROKER_TOKEN; set a strong random broker token")
	}
	if u, err := url.Parse(strings.TrimSpace(databaseURL)); err == nil && u.User != nil {
		if strings.EqualFold(u.User.Username(), "postgres") {
			return errors.New("ARS0N_PUBLIC_MODE=true refuses connecting API as postgres superuser; use the least-privilege ars0n_app role")
		}
		if pass, hasPass := u.User.Password(); !hasPass || pass == "" || strings.EqualFold(pass, "postgres") || strings.EqualFold(pass, "ars0n_app_dev") || strings.EqualFold(pass, "ars0n_mcp_ro_dev") {
			return errors.New("ARS0N_PUBLIC_MODE=true refuses default or empty password in DATABASE_URL")
		}
	}
	return nil
}

// SetTestMasterKEK installs a deterministic 32-byte KEK for unit tests and returns a cleanup func.
func SetTestMasterKEK(key []byte, external bool) func() {
	masterKEKMu.Lock()
	prevKey := masterKEK
	prevSrc := masterKEKSource
	prevExt := masterKEKExternal
	cp := make([]byte, len(key))
	copy(cp, key)
	masterKEK = cp
	masterKEKSource = "test"
	masterKEKExternal = external
	masterKEKMu.Unlock()
	return func() {
		masterKEKMu.Lock()
		masterKEK = prevKey
		masterKEKSource = prevSrc
		masterKEKExternal = prevExt
		masterKEKMu.Unlock()
	}
}

func currentMasterKEK() ([]byte, error) {
	masterKEKMu.RLock()
	k := masterKEK
	masterKEKMu.RUnlock()
	if len(k) == 32 {
		return k, nil
	}
	if err := InitMasterKEK(); err != nil {
		return nil, fmt.Errorf("%w: %w", errNoEncryptionKey, err)
	}
	masterKEKMu.RLock()
	k = masterKEK
	masterKEKMu.RUnlock()
	if len(k) != 32 {
		return nil, errors.New("master KEK is not initialized")
	}
	return k, nil
}

// SealWithAAD encrypts plaintext with AES-256-GCM binding aad to the authentication tag.
// Output format: 12-byte random nonce || ciphertext || 16-byte GCM tag.
func SealWithAAD(key, aad, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256-GCM requires a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

// OpenWithAAD decrypts a blob created by SealWithAAD and verifies the exact AAD.
// Errors intentionally omit any plaintext or key bytes.
func OpenWithAAD(key, aad, blob []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256-GCM requires a 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("encrypted secret payload is truncated or malformed")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("failed to decrypt secret (wrong master key, mismatched AAD, or tampered ciphertext)")
	}
	return pt, nil
}

func secretAAD(table, rowID, column string) []byte {
	return []byte("ars0n:v1:" + table + ":" + rowID + ":" + column)
}

// EncryptSecretString encrypts a non-empty secret string for storage in a TEXT column using
// table/row/column AAD so ciphertexts cannot be transplanted across rows or tables.
func EncryptSecretString(table, rowID, column, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if strings.HasPrefix(plaintext, secretEncPrefix) {
		return plaintext, nil
	}
	key, err := currentMasterKEK()
	if err != nil {
		return "", err
	}
	sealed, err := SealWithAAD(key, secretAAD(table, rowID, column), []byte(plaintext))
	if err != nil {
		return "", err
	}
	return secretEncPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecretString decrypts an enc:v1: TEXT column value using table/row/column AAD.
// Pre-upgrade legacy plaintext values (without the enc:v1: prefix) pass through transparently so
// existing beta installs continue working without data loss until rows are re-saved.
func DecryptSecretString(table, rowID, column, stored string) (string, error) {
	if stored == "" || !strings.HasPrefix(stored, secretEncPrefix) {
		return stored, nil
	}
	key, err := currentMasterKEK()
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, secretEncPrefix))
	if err != nil {
		return "", errors.New("stored encrypted secret has invalid base64 encoding")
	}
	pt, err := OpenWithAAD(key, secretAAD(table, rowID, column), raw)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// IsEncryptedSecret reports whether stored already carries the enc:v1: ciphertext envelope.
func IsEncryptedSecret(stored string) bool {
	return strings.HasPrefix(stored, secretEncPrefix)
}

// EncryptSecretBytes encrypts raw bytes with explicit AAD for BYTEA columns (e.g. TOTP secrets).
func EncryptSecretBytes(aad string, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, nil
	}
	key, err := currentMasterKEK()
	if err != nil {
		return nil, err
	}
	return SealWithAAD(key, []byte("ars0n:v1:"+aad), plaintext)
}

// DecryptSecretBytes decrypts raw BYTEA secrets encrypted by EncryptSecretBytes.
func DecryptSecretBytes(aad string, blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	key, err := currentMasterKEK()
	if err != nil {
		return nil, err
	}
	return OpenWithAAD(key, []byte("ars0n:v1:"+aad), blob)
}
