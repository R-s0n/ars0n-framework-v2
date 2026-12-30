package utils

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The secrets that are planted in every column. The first is a saved session token and the second a
// saved login password. The other two are saved nowhere, so only the name of their field gives them away.
const (
	plantedToken    = "tk7QmZ4vN1xR"
	plantedPassword = `Wint&er "pw/7<`
	plantedField    = "unsaved-pw-81"
	plantedHeader   = "hdr5Yt2Lw9Ke3"
)

func plantedText() string {
	jsonPassword, _ := json.Marshal(plantedPassword)
	return "GET /cb?u=" + plantedToken + "&q=" + url.QueryEscape(plantedPassword) + " HTTP/1.1\r\n" +
		"X-Api-Key: " + plantedHeader + "\r\nCookie: sid=" + plantedHeader + "\r\n\r\n" +
		`{"password":"` + plantedField + `","note":` + string(jsonPassword) + `} ` + plantedPassword
}

// plantedIn reports which planted secrets a string carries, in any form they were planted in. The
// test's own check, on purpose not the code under test.
func plantedIn(s string) []string {
	if strings.HasPrefix(s, `\x`) {
		if b, err := hex.DecodeString(s[2:]); err == nil {
			s = string(b)
		}
	}
	quoted, _ := json.Marshal(plantedPassword)
	var out []string
	for _, form := range []string{plantedToken, plantedField, plantedHeader, plantedPassword,
		url.QueryEscape(plantedPassword), strings.Trim(string(quoted), `"`)} {
		if strings.Contains(s, form) {
			out = append(out, form)
		}
	}
	return out
}

func eachPlanted(v interface{}, found func(string)) {
	switch t := v.(type) {
	case string:
		for _, secret := range plantedIn(t) {
			found(secret)
		}
	case []interface{}:
		for _, item := range t {
			eachPlanted(item, found)
		}
	case map[string]interface{}:
		for k, item := range t {
			eachPlanted(k, found)
			eachPlanted(item, found)
		}
	}
}

// plantRows puts one row into every exportable table, with every secret in every column that can hold
// text. All ids are the same id, so every foreign key points at a row that exists.
func plantRows(t *testing.T, ctx context.Context, schema *bundleSchema, id string) (columns map[string]bool) {
	t.Helper()
	allowed := map[string]string{} // table.column -> a value its CHECK accepts
	rows, err := dbPool.Query(ctx, `SELECT conrelid::regclass::text, pg_get_constraintdef(oid) FROM pg_constraint WHERE contype = 'c' AND conrelid <> 0`)
	if err != nil {
		t.Fatal(err)
	}
	oneOf := regexp.MustCompile(`\(?\(?(\w+)\)?(?:::text)? = ANY \(\(?ARRAY\['([^']*)'`)
	for rows.Next() {
		var table, def string
		if err := rows.Scan(&table, &def); err != nil {
			t.Fatal(err)
		}
		for _, m := range oneOf.FindAllStringSubmatch(def, -1) {
			allowed[table+"."+m[1]] = m[2]
		}
	}
	rows.Close()
	delete(allowed, "triage_verdicts.state_kind") // Free text here; the check ties it to is_unknown.

	conn, err := dbPool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = 'replica'`); err != nil {
		t.Fatal(err)
	}

	type column struct {
		name, kind string
		limit      int
	}
	types := map[string][]column{}
	rows, err = tx.Query(ctx, `SELECT table_name, column_name, CASE data_type WHEN 'ARRAY' THEN udt_name ELSE data_type END, COALESCE(character_maximum_length, 0) FROM information_schema.columns WHERE table_schema = 'public'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var table string
		var c column
		if err := rows.Scan(&table, &c.name, &c.kind, &c.limit); err != nil {
			t.Fatal(err)
		}
		types[table] = append(types[table], c)
	}
	rows.Close()

	columns = map[string]bool{}
	text := plantedText()
	nested := map[string]interface{}{"text": text, "password": plantedField, "otp": plantedField,
		"list": []string{text}, "headers": map[string]interface{}{"Authorization": []string{"Bearer " + plantedHeader}},
		"pairs": []map[string]string{{"name": "api_key", "value": plantedField}}, "https://x.test/?token=" + plantedField: 1}
	for table := range schema.importableTables {
		if table == "target_url_screenshots" {
			continue // Image bytes, exported as they are.
		}
		row := map[string]interface{}{}
		for _, c := range types[table] {
			col, kind, limit := c.name, c.kind, c.limit
			planted := true
			switch kind {
			case "text", "character varying":
				if limit > 0 && limit < len(text) {
					row[col] = plantedToken[:min(limit, len(plantedToken))]
					planted = limit >= len(plantedToken)
				} else {
					row[col] = text
				}
				if v, ok := allowed[table+"."+col]; ok {
					row[col], planted = v, false
				}
			case "jsonb", "json":
				row[col] = nested
			case "_text", "_varchar":
				row[col] = []string{text}
			case "_int4", "_int8", "_uuid", "_inet":
				row[col], planted = []string{}, false
			case "bytea":
				row[col] = `\x` + hex.EncodeToString([]byte(text))
			case "uuid":
				row[col], planted = id, false
			case "boolean":
				row[col], planted = false, false
			case "integer", "bigint", "smallint", "numeric", "double precision", "real":
				row[col], planted = 1, false
			case "inet", "cidr":
				row[col], planted = "10.0.0.1", false
			default:
				row[col], planted = "2026-01-02T03:04:05Z", false
			}
			if planted {
				columns[table+"."+col] = true
			}
		}
		switch table {
		case "scope_targets":
			row["scope_target"] = "https://every-column.invalid/" + id + "?u=" + plantedToken
		case "nuclei_configs":
			// A template keeps its "password: admin" payloads, so only saved secrets are taken out.
			row["uploaded_templates"] = []string{plantedToken}
		case "auto_scan_sessions":
			// Another package lists all sessions of the same database, and expects text in here.
			row["failed_steps"] = map[string]string{"nuclei": text}
		case "session_tokens":
			row["token_value"] = plantedToken
		case "custom_tool_items":
			// The import numbers its rows itself, from 1 in a new database, and would meet this one.
			row["id"] = 1000000
		case "vector_scan_vectors":
			// The start of the server rewrites every row whose status is not one of its own words, and
			// other packages test that on the same database at the same time.
			row["status"] = "clean"
			delete(columns, "vector_scan_vectors.status")
		case "session_keepers":
			sealed, err := encryptCredential(ctx, plantedPassword)
			if err != nil {
				t.Fatal(err)
			}
			row["login_password_enc"] = `\x` + hex.EncodeToString(sealed)
			delete(columns, "session_keepers.login_password_enc")
		case "triage_bodies":
			row["body_len"] = len(text)
			row["body_sha256"] = `\x` + strings.Repeat("ab", 32)
			delete(columns, "triage_bodies.body_sha256")
		case "manual_crawl_body_blobs":
			row["sha256"] = strings.Repeat("ab", 32)
			delete(columns, "manual_crawl_body_blobs.sha256")
		case "manual_crawl_captures":
			row["response_body_sha256"] = strings.Repeat("ab", 32)
			delete(columns, "manual_crawl_captures.response_body_sha256")
		}
		raw, _ := json.Marshal(row)
		if _, err := tx.Exec(ctx, fmt.Sprintf(`INSERT INTO "%s" SELECT * FROM jsonb_populate_record(NULL::"%s", $1::jsonb)`, table, table), string(raw)); err != nil {
			t.Fatalf("plant a row in %s: %v", table, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return columns
}

func removePlanted(t *testing.T, ctx context.Context, schema *bundleSchema, id string) {
	t.Helper()
	err := pgx.BeginFunc(ctx, dbPool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = 'replica'`); err != nil {
			return err
		}
		for table := range schema.importableTables {
			where := ""
			switch {
			case table == "manual_crawl_body_blobs":
				where = `sha256 = repeat('ab', 32) AND $1 <> ''`
			case bundleContains(schema.columns[table], "scope_target_id"):
				where = `scope_target_id::text = $1`
			case bundleContains(schema.columns[table], "id"):
				where = `id::text = $1`
			default:
				where = `"` + schema.pk[table][0] + `"::text = $1`
			}
			if _, err := tx.Exec(ctx, fmt.Sprintf(`DELETE FROM "%s" WHERE %s`, table, where), id); err != nil {
				return fmt.Errorf("%s: %w", table, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Errorf("clean up: %v", err)
	}
}

func TestExportWithoutSecretsHidesThemInEveryColumn(t *testing.T) {
	ctx := triageTestDB(t)
	schema, err := collectBundleSchema(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New().String()
	t.Cleanup(func() { removePlanted(t, ctx, schema, id) })
	planted := plantRows(t, ctx, schema, id)
	if len(planted) < 500 {
		t.Fatalf("only %d columns were filled, so this test does not cover the schema", len(planted))
	}

	export := func(redact bool) []byte {
		prep, err := prepareBundleExport(ctx, []string{id}, redact)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if _, err := streamBundleExport(ctx, &buf, prep); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	secretsIn := func(file []byte) map[string]bool {
		var bundle bundleFile
		if err := json.Unmarshal(file, &bundle); err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		bundle.TableData["scope_targets"] = bundle.ScopeTargets
		for table, rows := range bundle.TableData {
			for _, raw := range rows {
				for col, v := range decodeRow(raw) {
					eachPlanted(v, func(string) { found[table+"."+col] = true })
				}
			}
		}
		for _, name := range bundle.ExportMetadata.ScopeTargets {
			eachPlanted(name, func(string) { found["export_metadata"] = true })
		}
		return found
	}

	// The full export shows that the secrets really are in every column.
	full := secretsIn(export(false))
	for col := range planted {
		if !full[col] {
			t.Errorf("%s is not in the full export, so it was not tested", col)
		}
	}

	clean := export(true)
	leaks := secretsIn(clean)
	names := make([]string, 0, len(leaks))
	for col := range leaks {
		names = append(names, col)
	}
	sort.Strings(names)
	for _, col := range names {
		t.Errorf("the export without secrets has one in %s", col)
	}
	for _, secret := range []string{plantedToken, plantedField, plantedHeader} {
		if bytes.Contains(clean, []byte(secret)) {
			t.Errorf("the file contains %q", secret)
		}
	}

	t.Run("CSV", func(t *testing.T) {
		rec := httptest.NewRecorder()
		HandleExportData(rec, httptest.NewRequest(http.MethodPost, "/export-data", strings.NewReader(`{"scope_target_ids":["`+id+`"]}`)))
		zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
		if err != nil {
			t.Fatalf("status %d: %v", rec.Code, err)
		}
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(rc)
			rc.Close()
			if got := plantedIn(string(body)); len(got) > 0 {
				t.Errorf("%s has %q", f.Name, got)
			}
		}
	})

	t.Run("the file can be imported", func(t *testing.T) {
		var before, after int
		count := `SELECT count(*) FROM session_tokens WHERE scope_target_id = $1 AND token_value = $2`
		if err := dbPool.QueryRow(ctx, count, id, plantedToken).Scan(&before); err != nil {
			t.Fatal(err)
		}
		// Over the rows it was made from: every saved secret has to stay.
		_, _, records, failed, skipped, err := importBundleStreamV2(ctx, bytes.NewReader(clean))
		if err != nil || failed != 0 || skipped != 0 {
			t.Errorf("over its own rows: records=%d failed=%d skipped=%d err=%v", records, failed, skipped, err)
		}
		if err := dbPool.QueryRow(ctx, count, id, plantedToken).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if before != 1 || after != 1 {
			t.Errorf("the saved token was there %d time(s) before and %d after", before, after)
		}
		delete(planted, "auto_scan_state.current_step") // An import always sets it to idle.
		restored := secretsIn(export(false))
		for col := range planted {
			if !restored[col] {
				t.Errorf("importing the file replaced the secret in %s", col)
			}
		}
		// Into an install that has none of it.
		removePlanted(t, ctx, schema, id)
		_, _, records, failed, skipped, err = importBundleStreamV2(ctx, bytes.NewReader(clean))
		if err != nil || failed != 0 || skipped != 0 || records < 100 {
			t.Errorf("into an empty install: records=%d failed=%d skipped=%d err=%v", records, failed, skipped, err)
		}
	})
}
