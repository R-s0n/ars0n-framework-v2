package utils

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// A login and its session that are only known from recorded traffic: no token and no password is saved.
func TestExportHidesARecordedLoginInToolResults(t *testing.T) {
	ctx := triageTestDB(t)
	const cookie, password, short = "alice-5f0c1d9ab7e2", "alicepw", "bobpw"
	target := triageTestTarget(t, ctx)
	run := func(sql string, args ...interface{}) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql[:40], err)
		}
	}
	id := func() string { return uuid.New().String() }
	login := "POST /login HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=alice&pass=" + password
	session, flow, recording, endpoint, triage := id(), id(), id(), id(), id()

	run(`INSERT INTO manual_crawl_sessions (id, scope_target_id, target_url, status) VALUES ($1, $2, 'https://shop.test', 'completed')`, session, target)
	run(`INSERT INTO manual_crawl_captures (session_id, scope_target_id, url, endpoint, method, post_data, post_params, response_headers, headers)
	     VALUES ($1, $2, 'https://shop.test/login', '/login', 'POST', $3, $4, $5, '{}')`, session, target,
		"user=bob&pass="+short, `{"user":["bob"],"pass":["`+short+`"]}`, `{"Set-Cookie":"sid=`+cookie+`; Path=/; HttpOnly"}`)
	run(`INSERT INTO auth_flows (id, scope_target_id, category, name) VALUES ($1, $2, 'login', 'Login')`, flow, target)
	run(`INSERT INTO auth_flow_steps (auth_flow_id, step_order, raw_request) VALUES ($1, 1, $2)`, flow, login)
	run(`INSERT INTO auth_recordings (id, scope_target_id, name, category) VALUES ($1, $2, 'Login', 'login')`, recording, target)
	run(`INSERT INTO auth_recorded_requests (recording_id, seq, url, raw_request, request_body) VALUES ($1, 1, 'https://shop.test/login', $2, $3)`,
		recording, login, "user=alice&pass="+password)
	for _, table := range []string{"katana_url_scans", "gospider_url_scans"} {
		run(`INSERT INTO `+table+` (scan_id, url, status, scope_target_id, target_results) VALUES ($1, 'https://shop.test', 'success', $2, $3)`,
			id(), target, `[{"command":"tool -u https://shop.test -H Cookie: sid=`+cookie+` -d 3","args":["-H","Cookie: sid=`+cookie+`"]}]`)
	}
	run(`INSERT INTO linkfinder_url_scans (scan_id, url, status, scope_target_id, command, stdout) VALUES ($1, 'https://shop.test', 'success', $2, $3, $4)`,
		id(), target, "python linkfinder.py -i https://shop.test -c sid="+cookie+" -o cli", "Usage: -c sid="+cookie)
	run(`INSERT INTO arjun_scans (scan_id, scope_target_id, status, command) VALUES ($1, $2, 'success', $3)`,
		id(), target, "arjun -u https://shop.test --headers Cookie: sid="+cookie+"\nX-A: b")
	run(`INSERT INTO attack_vectors (scope_target_id, vector_key, method, domain, insertion_point, raw_request) VALUES ($1, 'k', 'POST', 'shop.test', 'body', $2)`, target, login)
	run(`INSERT INTO consolidated_url_endpoints (id, scope_target_id, url, normalized_url, domain, path, method) VALUES ($1, $2, 'https://shop.test/login', 'https://shop.test/login', 'shop.test', '/login', 'POST')`, endpoint, target)
	run(`INSERT INTO consolidated_url_parameters (endpoint_id, param_type, param_name, example_values) VALUES ($1, 'body', 'pass', $2), ($1, 'cookie', 'sid', $3)`,
		endpoint, `["`+password+`","`+short+`"]`, `["`+cookie+`"]`)
	run(`INSERT INTO triage_runs (id, scope_target_id, run_id) VALUES ($1, $2, $3)`, triage, target, triage)
	run(`INSERT INTO triage_slots (run_id, slot_key, name, observed_value) VALUES ($1, 's1', 'sid', $2), ($1, 's2', 'pass', $3), ($1, 's3', 'x', $2)`, triage, cookie, password)
	run(`INSERT INTO triage_verdicts (run_id, slot_key, class_id, state, state_kind, is_unknown, reason, annotations) VALUES ($1, 's1', 1, 'x', 'x', false, $2, $3)`,
		triage, "the value "+cookie+" came back next to "+password, `["seen '`+cookie+`' twice"]`)

	run(`INSERT INTO triage_fidelity (run_id, ordinal, class_id, resp_headers) VALUES ($1, 1, 1, $2)`,
		triage, `{"Set-Cookie":["sid=`+cookie+`; Path=/"]}`)

	export := func(handler http.HandlerFunc, more string) []byte {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"scope_target_ids":["`+target+`"]`+more+`}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("export: %d %s", rec.Code, rec.Body)
		}
		return rec.Body.Bytes()
	}
	bundle := func(more string) string {
		text, err := DecompressGzipLimited(bytes.NewReader(export(HandleDatabaseExport, more)), 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	if full := bundle(`,"redact_secrets":false`); strings.Count(full, cookie) < 10 || strings.Count(full, password) < 5 || !strings.Contains(full, short) {
		t.Fatal("the rows above are not in the export, so this test shows nothing")
	}
	files := map[string]string{"the .rs0n file": bundle("")}
	sheet := export(HandleExportData, "")
	zr, err := zip.NewReader(bytes.NewReader(sheet), int64(len(sheet)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		rc, _ := f.Open()
		text, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = string(text)
	}
	for name, text := range files {
		for _, secret := range []string{cookie, password, short} {
			if at := strings.Index(text, secret); at >= 0 {
				t.Errorf("%s has %s: %s", name, secret, text[max(0, at-90):min(len(text), at+40)])
			}
		}
	}
}
