package utils

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/jackc/pgx/v5"
)

// errNoEncryptionKey is every failure to encrypt that comes from the key itself.
var errNoEncryptionKey = errors.New("the encryption key cannot be used")

// UnreadableSecret names a saved secret that the encryption key in use cannot open. The row is left
// alone, because it can be read again as soon as the right key is back.
type UnreadableSecret struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// secretSources lists every place that stores an encrypted value, one row for each: kind, name, and
// what DecryptSecretString or its counterpart for bytes needs to open it.
var secretSources = []struct {
	kind  string
	query string // name, row id, text value, bytes value
	open  func(ctx context.Context, rowID, text string, blob []byte) error
}{
	{
		kind:  "API key",
		query: `SELECT tool_name || ', ' || api_key_name, id::text, api_key_value, NULL::bytea FROM api_keys ORDER BY 1`,
		open:  opensText("api_keys", "api_key_value"),
	},
	{
		kind:  "AI provider key",
		query: `SELECT provider || ', ' || api_key_name, id::text, key_values, NULL::bytea FROM ai_api_keys ORDER BY 1`,
		open:  opensText("ai_api_keys", "key_values"),
	},
	{
		kind:  "Setting",
		query: `SELECT 'Burp Suite API key', 'global', COALESCE(burp_api_key, ''), NULL::bytea FROM user_settings`,
		open:  opensText("user_settings", "burp_api_key"),
	},
	{
		kind:  "Setting",
		query: `SELECT 'OOB webhook API key', 'global', api_key, NULL::bytea FROM oob_webhook_settings`,
		open:  opensText("oob_webhook_settings", "api_key"),
	},
	{
		kind:  "Setting",
		query: `SELECT 'OOB webhook header', 'global', auth_header, NULL::bytea FROM oob_webhook_settings`,
		open:  opensText("oob_webhook_settings", "auth_header"),
	},
	{
		// Without two-factor switched on, the stored secret is only a start that was never finished.
		kind:  "Authenticator app",
		query: `SELECT email, id::text, '', totp_secret_enc FROM users WHERE totp_enabled AND totp_secret_enc IS NOT NULL ORDER BY 1`,
		open: func(_ context.Context, rowID, _ string, blob []byte) error {
			_, err := DecryptSecretBytes("users:"+rowID+":totp_secret", blob)
			return err
		},
	},
	{
		kind: "Session keeper password",
		query: `SELECT t.scope_target || ', ' || k.name, k.id::text, '', k.login_password_enc
		          FROM session_keepers k JOIN scope_targets t ON t.id = k.scope_target_id
		         WHERE k.login_password_enc IS NOT NULL ORDER BY 1`,
		open: func(ctx context.Context, _, _ string, blob []byte) error {
			_, err := decryptCredential(ctx, blob)
			return err
		},
	},
}

func opensText(table, column string) func(context.Context, string, string, []byte) error {
	return func(_ context.Context, rowID, text string, _ []byte) error {
		_, err := DecryptSecretString(table, rowID, column, text)
		return err
	}
}

// hasEncryptedSecrets reports whether the database holds a value that needs the encryption key.
func hasEncryptedSecrets(ctx context.Context) (bool, error) {
	if dbPool == nil {
		return false, nil
	}
	var found bool
	err := dbPool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM api_keys WHERE starts_with(api_key_value, $1))
		    OR EXISTS (SELECT 1 FROM ai_api_keys WHERE starts_with(key_values, $1))
		    OR EXISTS (SELECT 1 FROM user_settings WHERE starts_with(burp_api_key, $1))
		    OR EXISTS (SELECT 1 FROM oob_webhook_settings WHERE starts_with(api_key, $1) OR starts_with(auth_header, $1))
		    OR EXISTS (SELECT 1 FROM users WHERE totp_enabled AND totp_secret_enc IS NOT NULL)
		    OR EXISTS (SELECT 1 FROM session_keepers WHERE substring(login_password_enc FROM 1 FOR 3) = $2)
	`, secretEncPrefix, []byte(keeperCredV2Prefix)).Scan(&found)
	return found, err
}

// UnreadableSecrets tries to open every saved secret and returns the ones that do not open.
func UnreadableSecrets(ctx context.Context) ([]UnreadableSecret, error) {
	type row struct {
		Name, ID, Text string
		Blob           []byte
	}
	unreadable := []UnreadableSecret{}
	for _, source := range secretSources {
		rows, err := dbPool.Query(ctx, source.query)
		if err != nil {
			return nil, err
		}
		saved, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
		if err != nil {
			return nil, err
		}
		for _, s := range saved {
			if source.open(ctx, s.ID, s.Text, s.Blob) != nil {
				unreadable = append(unreadable, UnreadableSecret{Kind: source.kind, Name: s.Name})
			}
		}
	}
	return unreadable, nil
}

// HandleEncryptionStatus answers GET /encryption-status (admin): whether there is a key, and which
// saved secrets it cannot open.
func HandleEncryptionStatus(w http.ResponseWriter, r *http.Request) {
	problem := ""
	if _, err := currentMasterKEK(); err != nil {
		problem = err.Error()
	}
	unreadable, err := UnreadableSecrets(r.Context())
	if err != nil {
		log.Printf("[SECURITY] Failed to check the saved secrets: %v", err)
		WriteError(w, http.StatusInternalServerError, "db_error", "Could not check the saved secrets. Try again.")
		return
	}
	WriteJSON(w, http.StatusOK, map[string]interface{}{
		"key_loaded": problem == "",
		"problem":    problem,
		"unreadable": unreadable,
	})
}

// WriteSecretNotSaved answers a request whose secret could not be encrypted. Nothing is stored then:
// a secret saved without the right key would be lost later.
func WriteSecretNotSaved(w http.ResponseWriter, err error) {
	log.Printf("[SECURITY] A secret was not saved: %v", err)
	if errors.Is(err, errNoEncryptionKey) {
		WriteError(w, http.StatusServiceUnavailable, "encryption_key_unavailable",
			"Not saved, because the encryption key is missing or cannot be used. An admin sees at the top of the page what to do. The api log says it too.")
		return
	}
	WriteError(w, http.StatusInternalServerError, "crypto_error", "Not saved, because it could not be encrypted. The api log says why.")
}

// LogUnreadableSecrets says in the log at startup what the encryption key in use cannot open.
func LogUnreadableSecrets(ctx context.Context) {
	unreadable, err := UnreadableSecrets(ctx)
	if err != nil {
		log.Printf("[WARN] Could not check whether the saved secrets can be read: %v", err)
		return
	}
	if len(unreadable) == 0 {
		return
	}
	names, _ := json.Marshal(unreadable)
	log.Printf("[SECURITY] %d saved secrets cannot be read with this encryption key. They are still in the database. "+
		"Put the key they were saved with in .env as ARS0N_MASTER_KEY=<key> and start again: %s", len(unreadable), names)
}
