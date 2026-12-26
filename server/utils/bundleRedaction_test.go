package utils

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Exports leave secrets out. Importing such a file into the install it came from used to write
// "[REDACTED]" over every saved token, cookie and password.
func TestImportingYourOwnExportKeepsSavedSecrets(t *testing.T) {
	ctx := triageTestDB(t)
	target, token, keeper := uuid.New().String(), uuid.New().String(), uuid.New().String()
	t.Cleanup(func() {
		if _, err := dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, target); err != nil {
			t.Errorf("clean up: %v", err)
		}
	})
	exec := func(sql string, args ...interface{}) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1, 'URL', 'Passive', $2, false)`,
		target, "https://secrets.invalid/"+target)
	exec(`INSERT INTO session_tokens (id, scope_target_id, name, token_value) VALUES ($1, $2, 'before', 'real-token-value')`, token, target)
	exec(`INSERT INTO session_keepers (id, scope_target_id, name, target_url, login_username, login_password_enc)
	      VALUES ($1, $2, 'k', 'https://secrets.invalid', 'real-user', '\xc0ffee'::bytea)`, keeper, target)
	exec(`INSERT INTO cewl_scans (scan_id, url, status, scope_target_id, command)
	      VALUES ($1, 'https://secrets.invalid', 'success', $2, 'cewl -H "Authorization: Bearer abcdefghijklmnop"')`, uuid.New().String(), target)

	bundle, err := exportBundle(ctx, []string{target})
	if err != nil {
		t.Fatal(err)
	}
	file, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"real-token-value", "real-user", "c0ffee", "abcdefghijklmnop"} {
		if strings.Contains(string(file), secret) {
			t.Errorf("the export contains the secret %q", secret)
		}
	}
	// Something that is not a secret must still come from the file.
	exec(`UPDATE session_tokens SET name = 'after' WHERE id = $1`, token)

	for name, load := range map[string]func() error{
		"uploaded":   func() error { _, _, _, _, _, err := importBundleStreamV2(ctx, bytes.NewReader(file)); return err },
		"from a URL": func() error { _, _, _, _, _, err := processBundleImportJSON(ctx, file); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := load(); err != nil {
				t.Fatal(err)
			}
			var value, tokenName, user, password, command string
			if err := dbPool.QueryRow(ctx, `
				SELECT t.token_value, t.name, k.login_username, encode(k.login_password_enc, 'hex'), c.command
				FROM session_tokens t, session_keepers k, cewl_scans c
				WHERE t.id = $1 AND k.id = $2 AND c.scope_target_id = $3`, token, keeper, target).
				Scan(&value, &tokenName, &user, &password, &command); err != nil {
				t.Fatal(err)
			}
			if value != "real-token-value" || user != "real-user" || password != "c0ffee" || !strings.Contains(command, "abcdefghijklmnop") {
				t.Errorf("saved secrets were lost: token=%q user=%q password=%q command=%q", value, user, password, command)
			}
			if tokenName != "before" {
				t.Errorf("name = %q, the file's value was not taken", tokenName)
			}
		})
	}
}
