package utils

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

// Which steps of an Auto scan were skipped or failed is part of its history, so it travels with the target.
func TestAnExportKeepsTheSkippedAndFailedSteps(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := wildcardTestTarget(t, ctx, "Wildcard", "*.export-steps.test", "workspace", nil)
	session := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO auto_scan_sessions (id, scope_target_id, config_snapshot, status, skipped_steps, failed_steps)
		VALUES ($1, $2, '{}', 'completed', '["cewl"]', '{"gospider":"The container is not running."}')`, session, target); err != nil {
		t.Fatal(err)
	}
	bundle, err := exportBundle(ctx, []string{target})
	if err != nil {
		t.Fatal(err)
	}
	file, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dbPool.Exec(ctx, `DELETE FROM auto_scan_sessions WHERE id = $1`, session); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := importBundleStreamV2(ctx, bytes.NewReader(file)); err != nil {
		t.Fatal(err)
	}
	var skipped, failed string
	if err := dbPool.QueryRow(ctx, `SELECT skipped_steps::text, failed_steps::text FROM auto_scan_sessions WHERE id = $1`, session).Scan(&skipped, &failed); err != nil {
		t.Fatal(err)
	}
	if skipped != `["cewl"]` || failed != `{"gospider": "The container is not running."}` {
		t.Errorf("after the import: skipped %s, failed %s", skipped, failed)
	}
}
