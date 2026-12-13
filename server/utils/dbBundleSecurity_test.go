package utils

import (
	"strings"
	"testing"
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
			"unrelated_global_table":  true,
		},
		perTarget: map[string]bool{
			"httpx_scans": true,
			"fuzz_runs":   true,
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
