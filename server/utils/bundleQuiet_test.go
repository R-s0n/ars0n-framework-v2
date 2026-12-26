package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// An imported file must never make the framework send traffic, and must not lose rows while saying it
// lost none. Real exports from 2025 carry auto scans that were still 'running': the framework resumed
// them against the target at its next restart, and when a target had two of them the second one, plus
// the scans pointing at it, was dropped while the import reported 0 failed.

type quietBundle struct {
	target, sessionA, sessionB, scan, keeper, token string
}

// build writes the same content as either format. v1 stored a UUID as a list of 16 numbers.
func (b quietBundle) build(t *testing.T, version string, extra map[string][]map[string]interface{}) []byte {
	t.Helper()
	id := func(s string) interface{} {
		if version == "2.0" {
			return s
		}
		u := uuid.MustParse(s)
		out := make([]int, 16)
		for i, c := range u {
			out[i] = int(c)
		}
		return out
	}
	session := func(sid, started string) map[string]interface{} {
		return map[string]interface{}{"id": id(sid), "scope_target_id": id(b.target), "status": "running",
			"started_at": started, "ended_at": nil, "error_message": nil, "config_snapshot": map[string]interface{}{"amass": true}}
	}
	tables := map[string][]map[string]interface{}{
		"auto_scan_sessions": {session(b.sessionA, "2025-07-23T18:44:12Z"), session(b.sessionB, "2025-07-23T19:46:48Z")},
		"auto_scan_state": {{"id": id(uuid.New().String()), "scope_target_id": id(b.target), "current_step": "gospider",
			"is_paused": true, "is_cancelled": false}},
		"cewl_scans": {{"id": id(uuid.New().String()), "scan_id": id(b.scan), "url": "https://quiet.invalid", "status": "success",
			"scope_target_id": id(b.target), "auto_scan_session_id": id(b.sessionB)}},
		"session_keepers": {{"id": id(b.keeper), "scope_target_id": id(b.target), "name": "k", "target_url": "https://quiet.invalid",
			"enabled": true, "status": "live"}},
		"session_tokens": {{"id": id(b.token), "scope_target_id": id(b.target), "name": "t", "is_active": true, "auto_refresh": true}},
	}
	for k, v := range extra {
		tables[k] = append(tables[k], v...)
	}
	out, err := json.Marshal(map[string]interface{}{
		"export_metadata": map[string]interface{}{"version": version, "total_records": 999},
		"scope_targets": []map[string]interface{}{{"id": id(b.target), "type": "URL", "mode": "Passive",
			"scope_target": "https://quiet.invalid/" + b.target, "active": false, "created_at": "2025-07-23T18:00:00Z"}},
		"table_data": tables,
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newQuietBundle(t *testing.T) quietBundle {
	n := func() string { return uuid.New().String() }
	b := quietBundle{target: n(), sessionA: n(), sessionB: n(), scan: n(), keeper: n(), token: n()}
	t.Cleanup(func() {
		if _, err := dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, b.target); err != nil {
			t.Errorf("clean up: %v", err)
		}
	})
	return b
}

func TestImportNeverStartsTrafficAndKeepsEverySession(t *testing.T) {
	ctx := triageTestDB(t)
	type loader func([]byte) (int, int, int, int, int, error)
	buffered := func(d []byte) (int, int, int, int, int, error) { return processBundleImportJSON(ctx, d) }
	streamed := func(d []byte) (int, int, int, int, int, error) { return importBundleStreamV2(ctx, bytes.NewReader(d)) }

	for name, c := range map[string]struct {
		version string
		load    loader
	}{
		"v1 file":             {"1.0", buffered},
		"v2 file, uploaded":   {"2.0", streamed},
		"v2 file, from a URL": {"2.0", buffered},
	} {
		t.Run(name, func(t *testing.T) {
			b := newQuietBundle(t)
			targets, _, records, failed, skipped, err := c.load(b.build(t, c.version, nil))
			if err != nil {
				t.Fatal(err)
			}
			if targets != 1 || records != 7 || failed != 0 || skipped != 0 {
				t.Errorf("got targets=%d records=%d failed=%d skipped=%d, want 1, 7, 0, 0", targets, records, failed, skipped)
			}

			var sessions, live, scans, keepers, tokens int
			var step, keeperStatus string
			var paused, ended bool
			if err := dbPool.QueryRow(ctx, `
				SELECT (SELECT count(*) FROM auto_scan_sessions WHERE scope_target_id = $1),
				       (SELECT count(*) FROM auto_scan_sessions WHERE scope_target_id = $1 AND status <> 'interrupted'),
				       (SELECT bool_and(ended_at = started_at AND error_message <> '') FROM auto_scan_sessions WHERE scope_target_id = $1),
				       (SELECT count(*) FROM cewl_scans WHERE auto_scan_session_id = $2),
				       (SELECT count(*) FROM session_keepers WHERE scope_target_id = $1 AND enabled),
				       (SELECT status FROM session_keepers WHERE scope_target_id = $1),
				       (SELECT count(*) FROM session_tokens WHERE scope_target_id = $1 AND auto_refresh),
				       (SELECT current_step FROM auto_scan_state WHERE scope_target_id = $1),
				       (SELECT is_paused FROM auto_scan_state WHERE scope_target_id = $1)`, b.target, b.sessionB).
				Scan(&sessions, &live, &ended, &scans, &keepers, &keeperStatus, &tokens, &step, &paused); err != nil {
				t.Fatal(err)
			}
			if sessions != 2 || scans != 1 {
				t.Errorf("kept %d of 2 sessions and %d of 1 scan that belongs to the second", sessions, scans)
			}
			if live != 0 {
				t.Errorf("%d imported session(s) would be resumed at the next restart", live)
			}
			if !ended {
				t.Error("an interrupted session needs an end time and a reason")
			}
			if keepers != 0 || keeperStatus != "stopped" {
				t.Errorf("imported session keeper is on (enabled=%d status=%s)", keepers, keeperStatus)
			}
			if tokens != 0 {
				t.Error("imported session token would refresh itself")
			}
			if step != "idle" || paused {
				t.Errorf("UI would show an imported scan as live: step=%s paused=%v", step, paused)
			}
		})
	}
}

func TestLegacyImportReportsWhatWasNotLoaded(t *testing.T) {
	ctx := triageTestDB(t)
	b := newQuietBundle(t)
	data := b.build(t, "1.0", map[string][]map[string]interface{}{
		// Points at a session that is in neither the file nor the database.
		"cewl_scans": {{"id": uuid.New().String(), "scan_id": uuid.New().String(), "url": "https://quiet.invalid", "status": "success",
			"scope_target_id": b.target, "auto_scan_session_id": uuid.New().String()}},
		// This table only existed in July 2025.
		"katana_company_cloud_findings": {{"id": uuid.New().String()}, {"id": uuid.New().String()}},
	})
	_, _, records, failed, skipped, err := processBundleImportJSON(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if records != 7 || failed != 1 || skipped != 2 {
		t.Errorf("got records=%d failed=%d skipped=%d, want 7, 1, 2", records, failed, skipped)
	}
}

func TestQuietImportedJSONLeavesEverythingElseAlone(t *testing.T) {
	for name, c := range map[string]struct{ table, raw string }{
		"finished session": {"auto_scan_sessions", `{"status":"completed","ended_at":null,"final_live_web_servers":12345678901234567890}`},
		"finished state":   {"auto_scan_state", `{"current_step":"completed","is_paused":false}`},
		"other table":      {"nuclei_scans", `{"status":"running","enabled":true}`},
		"not an object":    {"session_keepers", `"x"`},
		"null row":         {"session_keepers", `null`},
		"broken row":       {"session_tokens", `{`},
	} {
		if got := string(quietImportedJSON(c.table, json.RawMessage(c.raw))); got != c.raw {
			t.Errorf("%s: changed to %s", name, got)
		}
	}
	got := string(quietImportedJSON("auto_scan_sessions",
		json.RawMessage(`{"status":"running","started_at":"a","ended_at":"b","error_message":"why","final_live_web_servers":12345678901234567890}`)))
	for _, want := range []string{`"interrupted"`, `"ended_at":"b"`, `"why"`, `12345678901234567890`} {
		if !strings.Contains(got, want) {
			t.Errorf("want %s in %s", want, got)
		}
	}
}
