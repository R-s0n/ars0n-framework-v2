package utils

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// loadKnownSecrets fills the redactor with every secret value the framework holds, so an export can
// hide them wherever they appear and not only where they are named. What the framework saved itself
// comes first, then what the recorded logins and captured requests of these targets carry, because
// the list has a size limit and a saved token matters more than one of a thousand old cookies.
func (r *exportRedactor) loadKnownSecrets(ctx context.Context, scopeTargetIDs []string) error {
	for _, load := range []func(context.Context) error{r.loadSavedCredentials, r.loadInstallKeys} {
		if err := load(ctx); err != nil {
			return fmt.Errorf("read the saved secrets: %w", err)
		}
	}

	r.found = func(name, value string) {
		last := ""
		if words := secretNameWords(name); len(words) > 0 {
			last = strings.Join(words, "")
		}
		r.addKnown(value, strings.Contains(last, "pass") || strings.Contains(last, "pwd"))
	}
	defer func() { r.found = nil }()
	for _, query := range []string{
		`SELECT to_jsonb(s) - 'id' - 'auth_flow_id' FROM auth_flow_steps s JOIN auth_flows f ON f.id = s.auth_flow_id WHERE f.scope_target_id = ANY($1)`,
		`SELECT to_jsonb(q) - 'id' - 'recording_id' FROM auth_recorded_requests q JOIN auth_recordings a ON a.id = q.recording_id WHERE a.scope_target_id = ANY($1)`,
		`SELECT to_jsonb(s) - 'id' - 'request_flow_id' FROM request_flow_steps s JOIN request_flows f ON f.id = s.request_flow_id WHERE f.scope_target_id = ANY($1)`,
		`SELECT jsonb_build_object('settings', settings) FROM vector_section_settings WHERE scope_target_id = ANY($1)`,
		`SELECT jsonb_build_object('settings', settings) FROM vector_tool_settings WHERE scope_target_id = ANY($1)`,
		`SELECT jsonb_build_object('raw_request', raw_request, 'response_headers', response_headers) FROM replay_request_versions WHERE scope_target_id = ANY($1)`,
		// A response only matters here when it hands out a secret, and those are short.
		`SELECT jsonb_build_object('headers', headers, 'response_headers', response_headers,
		        'post_data', post_data, 'post_params', post_params,
		        'response_body', CASE WHEN length(response_body) < 65536
		                               AND response_body ~* 'token|secret|passw|api_?key|otp' THEN response_body END)
		   FROM manual_crawl_captures WHERE scope_target_id = ANY($1)`,
	} {
		err := eachJSONRow(ctx, query, []interface{}{scopeTargetIDs}, func(row map[string]interface{}) error {
			if !r.known.full() {
				r.value(row)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("read the recorded requests: %w", err)
		}
	}
	if r.known.full() {
		log.Printf("[BUNDLE] export: more captured tokens and cookies than fit in the list, so the rest are only hidden where a field or header names them")
	}
	r.known.ready()
	return nil
}

// addKnown adds one value. A password counts whatever it looks like. Anything else has to look like a
// secret, because cookies also carry languages, host names and dates that stand in thousands of rows.
func (r *exportRedactor) addKnown(value string, password bool) {
	value = strings.TrimSpace(value)
	if len(value) < minKnownSecret || nothingToHide(value) || classifySecretName(value) == secretName {
		return
	}
	if strings.Trim(value, "0123456789") == "" && len(value) < 10 {
		return // A short number stands in too many places that have nothing to do with it.
	}
	if password || looksSecret(value) {
		r.known.add(value, r.mark(value))
	}
}

// addSaved adds a value from a place that only holds credentials: a token, "Bearer <token>",
// "Name: value", or a whole cookie string.
func (r *exportRedactor) addSaved(value string) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "=") && strings.Contains(value, ";") {
		for _, part := range strings.Split(value, ";") {
			if _, v, ok := strings.Cut(part, "="); ok {
				r.addKnown(strings.Trim(strings.TrimSpace(v), `"`), false)
			}
		}
		return
	}
	value = strings.TrimSpace(value[len(reCredentialScheme.FindString(value)):])
	if len(value) >= minKnownSecret && !nothingToHide(value) && !isPlainData(value) {
		r.addKnown(value, true)
	}
}

func (r *exportRedactor) loadSavedCredentials(ctx context.Context) error {
	err := eachJSONRow(ctx, `SELECT jsonb_build_object('v', token_value) FROM session_tokens WHERE COALESCE(token_value, '') <> ''`,
		nil, func(row map[string]interface{}) error {
			v, _ := row["v"].(string)
			r.addSaved(v)
			return nil
		})
	if err != nil {
		return err
	}
	err = eachJSONRow(ctx, `SELECT jsonb_build_object('captured', captured, 'provided', provided, 'set_cookies', set_cookies) FROM session_refresh_runs`,
		nil, func(row map[string]interface{}) error {
			eachString(row, r.addSaved)
			return nil
		})
	if err != nil {
		return err
	}
	return eachJSONRow(ctx, `SELECT jsonb_build_object('u', login_username, 'p', encode(login_password_enc, 'base64')) FROM session_keepers WHERE login_password_enc IS NOT NULL`,
		nil, func(row map[string]interface{}) error {
			sealed, _ := row["p"].(string)
			blob, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(sealed, "\n", ""))
			if err != nil {
				return err
			}
			password, err := decryptCredential(ctx, blob)
			if err != nil {
				// Sealed by another install. Nobody can read it here, and the column itself stays empty.
				log.Printf("[BUNDLE] export: a saved login password cannot be read on this install, so it is not searched for")
				return nil
			}
			r.addKnown(password, true)
			if user, _ := row["u"].(string); user != "" && password != "" {
				r.addKnown(base64.StdEncoding.EncodeToString([]byte(user+":"+password)), true)
			}
			return nil
		})
}

// loadInstallKeys adds the API keys and webhook keys. Their tables are never exported, but a key can
// stand in a command line or a tool's output.
func (r *exportRedactor) loadInstallKeys(ctx context.Context) error {
	for _, source := range []struct{ table, column string }{{"api_keys", "api_key_value"}, {"ai_api_keys", "key_values"}} {
		query := fmt.Sprintf(`SELECT jsonb_build_object('id', id::text, 'v', %s#>>'{}') FROM %s`, "to_jsonb("+source.column+")", source.table)
		err := eachJSONRow(ctx, query, nil, func(row map[string]interface{}) error {
			id, _ := row["id"].(string)
			stored, _ := row["v"].(string)
			plain, err := DecryptSecretString(source.table, id, source.column, stored)
			if err != nil {
				log.Printf("[BUNDLE] export: a key in %s cannot be read on this install, so it is not searched for", source.table)
				return nil
			}
			var parts interface{}
			if json.Unmarshal([]byte(plain), &parts) == nil {
				eachString(parts, r.addSaved)
			}
			r.addSaved(plain)
			return nil
		})
		if err != nil {
			return err
		}
	}

	webhook := loadGlobalOOBWebhook(ctx)
	r.addSaved(webhook.APIKey)
	r.addHeader(webhook.AuthHeader)

	err := eachJSONRow(ctx, `SELECT jsonb_build_object('burp', burp_api_key, 'header', custom_header) FROM user_settings`,
		nil, func(row map[string]interface{}) error {
			stored, _ := row["burp"].(string)
			if key, err := DecryptSecretString("user_settings", "global", "burp_api_key", stored); err == nil {
				r.addSaved(key)
			}
			header, _ := row["header"].(string)
			r.addHeader(header)
			return nil
		})
	if err != nil {
		return err
	}
	return eachJSONRow(ctx, `SELECT jsonb_build_object('v', custom_header_value) FROM scope_target_engagement_config`,
		nil, func(row map[string]interface{}) error {
			v, _ := row["v"].(string)
			r.addSaved(v)
			return nil
		})
}

func (r *exportRedactor) addHeader(header string) {
	if _, value, ok := strings.Cut(header, ":"); ok {
		r.addSaved(value)
	}
}

func eachString(v interface{}, visit func(string)) {
	switch t := v.(type) {
	case string:
		visit(t)
	case []interface{}:
		for _, item := range t {
			eachString(item, visit)
		}
	case map[string]interface{}:
		for _, item := range t {
			eachString(item, visit)
		}
	}
}

// eachJSONRow reads a query that returns one JSON object per row, a row at a time. A table or column
// this database does not have yet holds no secrets.
func eachJSONRow(ctx context.Context, query string, args []interface{}, visit func(map[string]interface{}) error) error {
	rows, err := dbPool.Query(ctx, query, args...)
	if err != nil {
		return ignoreMissingTable(err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var row map[string]interface{}
		if err := dec.Decode(&row); err != nil {
			return err
		}
		if err := visit(row); err != nil {
			return err
		}
	}
	return ignoreMissingTable(rows.Err())
}

func ignoreMissingTable(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "42703") {
		return nil
	}
	return err
}
