package utils

import (
	"os"
	"testing"
)

// Saved settings hold every number, so a better default reaches them only through the migration.
func TestTheMigrationRaisesTheOldBlockLimit(t *testing.T) {
	ctx := wildcardTestDB(t)
	sql, err := os.ReadFile("../migrations/0033_probe_block_limit.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ preset, before, after string }{
		{"standard", "4", "40"},
		{"thorough", "12", "80"},
		{"standard", "7", "7"},
		{"standard", "0", "0"},
		{"safe", "0", "0"},
	} {
		target := targetWithHTTP(t, ctx, testTargetHTTP)
		if _, err := dbPool.Exec(ctx, `INSERT INTO waf_probe_configs (scope_target_id, config)
			VALUES ($1, jsonb_build_object('preset', $2::text, 'global', jsonb_build_object('trip_budget', $3::int, 'request_budget', 900)))`,
			target, tc.preset, tc.before); err != nil {
			t.Fatal(err)
		}
		if _, err := dbPool.Exec(ctx, string(sql)); err != nil {
			t.Fatal(err)
		}
		var blocks, requests string
		if err := dbPool.QueryRow(ctx, `SELECT config->'global'->>'trip_budget', config->'global'->>'request_budget'
			FROM waf_probe_configs WHERE scope_target_id = $1`, target).Scan(&blocks, &requests); err != nil {
			t.Fatal(err)
		}
		if blocks != tc.after || requests != "900" {
			t.Errorf("%s with %s blocks ends up with %s blocks and %s requests", tc.preset, tc.before, blocks, requests)
		}
	}
}
