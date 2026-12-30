package utils

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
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

// A page that is the same with and without the session says nothing about the session, so it is a note and
// not a reason to refuse. A probe that was blocked even with harmless requests is one.
func TestWhenAProbeResultStopsTheValidation(t *testing.T) {
	ctx := wildcardTestDB(t)
	for _, tc := range []struct {
		posture, authWall string
		refuses, notes    bool
	}{
		{"PARTIALLY_DEFENDED", "same_without_credentials", false, true},
		{"PARTIALLY_DEFENDED", "authenticated", false, false},
		{"PARTIALLY_DEFENDED", "login_page", false, false},
		{"INCONCLUSIVE", "public", true, false},
	} {
		target := targetWithHTTP(t, ctx, testTargetHTTP)
		if _, err := dbPool.Exec(ctx, `INSERT INTO waf_probe_scans (scan_id, url, status, scope_target_id, posture, result)
			VALUES ($1, 'https://www.example.com/', 'success', $2, $3::text, jsonb_build_object(
				'verdict', jsonb_build_object('posture', $3::text, 'safe_rps', 5, 'safe_rps_confidence', 'measured'),
				'results', jsonb_build_object('auth_wall', jsonb_build_object('verdict', $4::text))))`,
			uuid.New().String(), target, tc.posture, tc.authWall); err != nil {
			t.Fatal(err)
		}
		pc := LoadProbeContext(target)
		if (pc.Refuse != "") != tc.refuses {
			t.Errorf("%s with %s: refuses with %q", tc.posture, tc.authWall, pc.Refuse)
		}
		if noted := strings.Contains(strings.Join(pc.Assumptions, " "), "the same with and without the saved session"); noted != tc.notes {
			t.Errorf("%s with %s: says so = %v", tc.posture, tc.authWall, noted)
		}
	}
}
