package utils

import (
	"bytes"
	"encoding/json"
)

// Importing a .rs0n file must never start traffic.
//
// A bundle can come from another machine, another person, or a year ago, and three things in it act on
// their own once they are in the database:
//   - an auto scan session left on 'running' is resumed by ResumeInterruptedAutoScans at the next
//     restart, which scans the target again from the first step;
//   - an enabled session keeper is picked up within 15 seconds and opens its target in a browser;
//   - a session token with auto_refresh on replays its login flow when it is close to expiry.
//
// So those rows are loaded switched off, and the operator turns on what they want. This also keeps
// every session: two 'running' sessions on one target break auto_scan_sessions_one_live_per_target, and
// the second one used to be dropped together with the scans that reference it.

const importedSessionNote = "This scan was still running when the file was exported. Start a new auto scan to continue."

// quietImportedRow switches off anything in an imported row that would run by itself. It reports
// whether it changed the row.
func quietImportedRow(table string, row map[string]interface{}) bool {
	switch table {
	case "auto_scan_sessions":
		switch row["status"] {
		case "pending", "running", "paused":
		default:
			return false
		}
		row["status"] = "interrupted"
		if row["ended_at"] == nil {
			// The real end is unknown. The start time is at least true, and it keeps the history from
			// showing a scan that lasted until the day of the import.
			row["ended_at"] = row["started_at"]
		}
		if msg, _ := row["error_message"].(string); msg == "" {
			row["error_message"] = importedSessionNote
		}
	case "auto_scan_state":
		// The UI shows a scan as running for as long as this names a step.
		switch row["current_step"] {
		case nil, "", "idle", "completed":
			return false
		}
		row["current_step"] = "idle"
		row["is_paused"] = false
		row["is_cancelled"] = false
	case "session_keepers":
		row["enabled"] = false
		row["status"] = "stopped"
	case "session_tokens":
		row["auto_refresh"] = false
	default:
		return false
	}
	return true
}

// quietImportedJSON is quietImportedRow for the raw rows of a v2 bundle. Numbers are kept exactly as
// written. A row that is not a JSON object is returned as it came, for the importer to count as failed.
func quietImportedJSON(table string, raw json.RawMessage) json.RawMessage {
	switch table {
	case "auto_scan_sessions", "auto_scan_state", "session_keepers", "session_tokens":
	default:
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var row map[string]interface{}
	if err := dec.Decode(&row); err != nil || row == nil || !quietImportedRow(table, row) {
		return raw
	}
	out, err := json.Marshal(row)
	if err != nil {
		return raw
	}
	return out
}
