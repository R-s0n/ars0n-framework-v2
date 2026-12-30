package utils

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestComputeImportableTablesAndBuildBundleInsertSQL(t *testing.T) {
	schema := &bundleSchema{
		allTables: map[string]bool{
			"scope_targets":           true,
			"httpx_scans":             true,
			"fuzz_runs":               true,
			"fuzz_findings":           true,
			"fuzz_finding_evidence":   true,
			"manual_crawl_body_blobs": true,
			"api_keys":                true,
			"ai_api_keys":             true,
			"user_settings":           true,
			"oob_webhook_settings":    true,
			"ffuf_wordlists":          true,
			"mcp_server_config":       true,
			"auto_scan_config":        true,
			"operator_accounts":       true,
			"operator_sessions":       true,
			"security_audit_log":      true,
			"users":                   true,
			"auth_sessions":           true,
			"webauthn_credentials":    true,
			"invite_tokens":           true,
			"api_tokens":              true,
			"extension_pair_codes":    true,
			"user_preferences":        true,
			"scope_target_members":    true,
			"unrelated_global_table":  true,
		},
		perTarget: map[string]bool{
			"httpx_scans":          true,
			"fuzz_runs":            true,
			"scope_target_members": true,
		},
		pk: map[string][]string{
			"scope_targets":           {"id"},
			"httpx_scans":             {"id"},
			"fuzz_runs":               {"id"},
			"fuzz_findings":           {"id"},
			"fuzz_finding_evidence":   {"id"},
			"manual_crawl_body_blobs": {"sha256"},
			"api_keys":                {"id"},
			"user_settings":           {"id"},
			"ffuf_wordlists":          {"id"},
		},
		columns: map[string][]string{
			"scope_targets":           {"id", "scope_target"},
			"httpx_scans":             {"id", "scope_target_id", "status"},
			"fuzz_runs":               {"id", "scope_target_id"},
			"fuzz_findings":           {"id", "run_id"},
			"fuzz_finding_evidence":   {"id", "finding_id"},
			"manual_crawl_body_blobs": {"sha256", "body"},
			"api_keys":                {"id", "api_key_value"},
			"user_settings":           {"id", "burp_api_key"},
			"ffuf_wordlists":          {"id", "path"},
		},
		childFKs: map[string][]fkEdge{
			"fuzz_findings":         {{childCol: "run_id", parentTable: "fuzz_runs", parentCol: "id"}},
			"fuzz_finding_evidence": {{childCol: "finding_id", parentTable: "fuzz_findings", parentCol: "id"}},
		},
	}
	schema.importableTables = computeImportableTables(schema)

	allowed := []string{
		"scope_targets",
		"httpx_scans",
		"fuzz_runs",
		"fuzz_findings",
		"fuzz_finding_evidence",
		"manual_crawl_body_blobs",
	}
	for _, tbl := range allowed {
		sqlText, known, err := buildBundleInsertSQL(schema, tbl)
		if err != nil {
			t.Fatalf("buildBundleInsertSQL(%q) unexpected error: %v", tbl, err)
		}
		if !known || sqlText == "" {
			t.Errorf("expected table %q to be importable", tbl)
		}
	}

	denied := []string{
		"api_keys",
		"ai_api_keys",
		"user_settings",
		"oob_webhook_settings",
		"ffuf_wordlists",
		"mcp_server_config",
		"auto_scan_config",
		"operator_accounts",
		"operator_sessions",
		"security_audit_log",
		"users",
		"auth_sessions",
		"webauthn_credentials",
		"invite_tokens",
		"api_tokens",
		"extension_pair_codes",
		"user_preferences",
		"scope_target_members",
		"unrelated_global_table",
		"scope_targets; DROP TABLE api_keys;--",
	}
	for _, tbl := range denied {
		_, known, err := buildBundleInsertSQL(schema, tbl)
		if err != nil {
			t.Fatalf("buildBundleInsertSQL(%q) unexpected error: %v", tbl, err)
		}
		if known {
			t.Errorf("expected sensitive/global/injected table %q to be rejected on import", tbl)
		}
	}
}

func TestBuildLegacyV1UpsertSQLRejectsInjection(t *testing.T) {
	validCols := map[string]bool{
		"id":              true,
		"scope_target_id": true,
		"domain":          true,
	}

	// Legitimate row builds a cleanly quoted, deterministic upsert statement.
	q, vals, err := buildLegacyV1UpsertSQL("amass_scans", validCols, map[string]interface{}{
		"id":              "uuid-1",
		"scope_target_id": "uuid-2",
		"domain":          "example.com",
	})
	if err != nil {
		t.Fatalf("unexpected error on valid row: %v", err)
	}
	if !strings.Contains(q, `INSERT INTO "amass_scans" ("domain", "id", "scope_target_id")`) {
		t.Fatalf("unexpected query shape: %s", q)
	}
	if len(vals) != 3 {
		t.Fatalf("expected 3 parameter values, got %d", len(vals))
	}

	// SQLi in table name must fail.
	if _, _, err := buildLegacyV1UpsertSQL("amass_scans; DROP TABLE api_keys;--", validCols, map[string]interface{}{"id": "1"}); err == nil {
		t.Fatal("expected SQLi table name to be rejected")
	}

	// SQLi in column key must fail.
	if _, _, err := buildLegacyV1UpsertSQL("amass_scans", validCols, map[string]interface{}{
		"id":                                    "1",
		"domain) VALUES ('x'); DROP TABLE x;--": "evil",
	}); err == nil {
		t.Fatal("expected SQLi column key to be rejected")
	}

	// Unknown column not in live schema must fail.
	if _, _, err := buildLegacyV1UpsertSQL("amass_scans", validCols, map[string]interface{}{
		"id":          "1",
		"nonexistent": "val",
	}); err == nil {
		t.Fatal("expected unknown column to be rejected")
	}
}

func TestTopologicalSortTablesOrdersParentsBeforeChildrenAndIgnoresSelfFK(t *testing.T) {
	schema := &bundleSchema{
		childFKs: map[string][]fkEdge{
			"fuzz_findings":         {{childCol: "run_id", parentTable: "fuzz_runs", parentCol: "id"}},
			"fuzz_finding_evidence": {{childCol: "finding_id", parentTable: "fuzz_findings", parentCol: "id"}},
			"replay_request_versions": {
				{childCol: "parent_version_id", parentTable: "replay_request_versions", parentCol: "id"},
				{childCol: "capture_id", parentTable: "manual_crawl_captures", parentCol: "id"},
			},
		},
	}
	input := []string{"fuzz_finding_evidence", "replay_request_versions", "fuzz_findings", "fuzz_runs", "manual_crawl_captures"}
	got := topologicalSortTables(schema, input)
	pos := map[string]int{}
	for i, name := range got {
		pos[name] = i
	}
	if pos["fuzz_runs"] >= pos["fuzz_findings"] {
		t.Errorf("expected fuzz_runs before fuzz_findings, got %v", got)
	}
	if pos["fuzz_findings"] >= pos["fuzz_finding_evidence"] {
		t.Errorf("expected fuzz_findings before fuzz_finding_evidence, got %v", got)
	}
	if pos["manual_crawl_captures"] >= pos["replay_request_versions"] {
		t.Errorf("expected manual_crawl_captures before replay_request_versions, got %v", got)
	}
}

func TestSchemaResilientInsertOmitsMissingNotNullDefaultColumns(t *testing.T) {
	schema := &bundleSchema{
		allTables:        map[string]bool{"httpx_scans": true},
		perTarget:        map[string]bool{"httpx_scans": true},
		importableTables: map[string]bool{"httpx_scans": true},
		pk:               map[string][]string{"httpx_scans": {"id"}},
		// Live schema has newer column "new_not_null_col" that was NOT in an older bundle row.
		columns: map[string][]string{"httpx_scans": {"id", "scope_target_id", "status", "new_not_null_col"}},
	}
	oldRow := json.RawMessage(`{"id":"1","scope_target_id":"st-1","status":"success","dropped_legacy_col":"x"}`)
	cols, ok := extractRowPresentColumns(schema, "httpx_scans", oldRow, nil)
	if !ok {
		t.Fatal("extractRowPresentColumns failed")
	}
	sqlText, known, err := buildBundleInsertSQLForColumns(schema, "httpx_scans", cols)
	if err != nil || !known {
		t.Fatalf("buildBundleInsertSQLForColumns failed: known=%v err=%v", known, err)
	}
	if strings.Contains(sqlText, "new_not_null_col") {
		t.Errorf("omitted live column must not be listed in INSERT/UPDATE so Postgres applies DEFAULT: %s", sqlText)
	}
	if strings.Contains(sqlText, "dropped_legacy_col") {
		t.Errorf("dropped legacy column must not be listed in INSERT/UPDATE: %s", sqlText)
	}
	if !strings.Contains(sqlText, `INSERT INTO "httpx_scans" ("id", "scope_target_id", "status")`) {
		t.Errorf("unexpected column-intersected INSERT SQL: %s", sqlText)
	}
}

func TestBundleInsertLeavesOutInstallLocalUserIDs(t *testing.T) {
	schema := &bundleSchema{
		importableTables: map[string]bool{"scope_targets": true, "tool_preferences": true, "workflow_step_marks": true},
		pk:               map[string][]string{"scope_targets": {"id"}, "tool_preferences": {"id"}, "workflow_step_marks": {"scope_target_id", "step_key", "item_hash"}},
		columns: map[string][]string{
			"scope_targets":       {"id", "scope_target", "created_by"},
			"tool_preferences":    {"id", "scope_target_id", "tool_key", "turned_off", "updated_by"},
			"workflow_step_marks": {"scope_target_id", "step_key", "item_hash", "item", "state", "set_by", "updated_at"},
		},
	}
	for table, col := range map[string]string{
		"scope_targets":       "created_by",
		"tool_preferences":    "updated_by",
		"workflow_step_marks": "set_by",
	} {
		sqlText, known, err := buildBundleInsertSQL(schema, table)
		if err != nil || !known {
			t.Fatalf("buildBundleInsertSQL(%q): known=%v err=%v", table, known, err)
		}
		if strings.Contains(sqlText, col) {
			t.Errorf("import writes %s.%s, a user id of the other install: %s", table, col, sqlText)
		}
	}
}

func TestTryEnableReplicaRoleFallsBackCleanlyForNonSuperuser(t *testing.T) {
	var seen []string
	tx := &bundleFakeTx{exec: func(sql string, _ []byte) (pgconn.CommandTag, error) {
		seen = append(seen, sql)
		if strings.Contains(sql, "session_replication_role") {
			return pgconn.CommandTag{}, &pgconn.PgError{Code: "42501", Message: "permission denied to set parameter \"session_replication_role\""}
		}
		return pgconn.CommandTag{}, nil
	}}
	replicaMode, err := tryEnableReplicaRole(context.Background(), tx)
	if err != nil {
		t.Fatalf("non-superuser should fall back without error, got: %v", err)
	}
	if replicaMode {
		t.Fatal("expected replicaMode=false for non-superuser role")
	}
	joined := strings.Join(seen, " | ")
	if !strings.Contains(joined, "SAVEPOINT bundle_replica_sp") || !strings.Contains(joined, "ROLLBACK TO SAVEPOINT bundle_replica_sp") {
		t.Errorf("expected SAVEPOINT + ROLLBACK TO SAVEPOINT sequence, got: %s", joined)
	}
}
