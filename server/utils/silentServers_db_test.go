package utils

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A server that stopped answering kept its old title, certificate and picture, and the run that never
// reached it ended as a plain success.
func TestMetadataSaysWhichServersDidNotAnswer(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	var silent atomic.Bool
	server := func(title string, canBeSilent bool) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if canBeSilent && silent.Load() {
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					conn.Close()
				}
				return
			}
			_, _ = w.Write([]byte("<title>" + title + "</title>"))
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	up, moody := server("Up", false), server("Moody", true)

	target := companyTestTarget(t, ctx) // a wildcard target would refuse 127.0.0.1
	companyMustExec(t, ctx, `INSERT INTO target_urls (scope_target_id, url) VALUES ($1, $2), ($1, $3)`, target, up, moody)

	run := func(extra string, replies ...dockerReply) (status, note string) {
		scan := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO metadata_scans (scan_id, domain, status, scope_target_id, config)
			SELECT $1, 'silent.example', 'pending', $2::uuid, jsonb_build_object('url_ids', jsonb_agg(id::text ORDER BY url = $3 DESC),
			       'steps', '{"screenshots":false,"katana":false,"ffuf":false}'::jsonb || $4::jsonb)
			  FROM target_urls WHERE scope_target_id = $2::uuid`, scan, target, up, extra)
		answerDocker(t, replies...)
		ExecuteAndParseMetaDataScan(scan, "silent.example")
		if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(error, '') FROM metadata_scans WHERE scan_id = $1`, scan).Scan(&status, &note); err != nil {
			t.Fatal(err)
		}
		return status, note
	}
	// What the lists say: the title, and whether it is older data.
	rows := func() map[string]string {
		var list []map[string]any
		getJSON(t, GetTargetURLsForScopeTarget, map[string]string{"id": target}, "", &list)
		out := map[string]string{}
		for _, row := range list {
			text, _ := row["title"].(string)
			if missed, _ := row["metadata_missed_at"].(string); missed != "" {
				text += " (older)"
			}
			out[row["url"].(string)] = text
		}
		return out
	}
	check := func(when, wantNote, wantMoody string, status, note string) {
		t.Helper()
		if status != "success" || note != wantNote {
			t.Errorf("%s: the run ended as %s %q, want %q", when, status, note, wantNote)
		}
		if got := rows(); got[up] != "Up" || got[moody] != wantMoody {
			t.Errorf("%s: servers %v, want Up and %s", when, got, wantMoody)
		}
	}
	const all = `{}`
	missed := "1 of 2 web servers did not answer: " + moody + ". What you see for them is from before."

	status, note := run(all)
	check("both answer", "", "Moody", status, note)
	silent.Store(true)
	status, note = run(all)
	check("one is silent", missed, "Moody (older)", status, note)
	if got := discoveryDiagnosisFrom(status, note, "", true); got != "ok" {
		t.Errorf("an assistant reads the run as %s", got)
	}
	// Neither step that opens the servers ran, so nothing new is known about them.
	status, note = run(`{"ssl":false,"technology":false}`)
	check("no server was opened", "", "Moody (older)", status, note)
	silent.Store(false)
	status, note = run(all)
	check("it is back", "", "Moody", status, note)
}

// A picture from this run counts as an answer, and only servers of this run are touched.
func TestAPictureIsAnAnswerAndOtherServersKeepTheirMark(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := companyTestTarget(t, ctx)
	const quiet, pictured, other = "https://quiet.example", "https://pictured.example", "https://other.example"
	companyMustExec(t, ctx, `INSERT INTO target_urls (scope_target_id, url) VALUES ($1, $2), ($1, $3), ($1, $4)`, target, quiet, pictured, other)
	started := time.Now().Add(-time.Minute)
	companyMustExec(t, ctx, `INSERT INTO target_url_screenshots (target_url_id, content_type, data, byte_size, updated_at)
		SELECT id, 'image/png', 'x', 1, NOW() FROM target_urls WHERE scope_target_id = $1 AND url = $2`, target, pictured)
	note := noteSilentServers(ctx, target, []string{quiet, pictured}, map[string]bool{}, started)
	if note != "1 of 2 web servers did not answer: "+quiet+". What you see for them is from before." {
		t.Errorf("note %q", note)
	}
	var marked []string
	if err := dbPool.QueryRow(ctx, `SELECT array_agg(url) FROM target_urls WHERE scope_target_id = $1 AND metadata_missed_at IS NOT NULL`, target).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	if len(marked) != 1 || marked[0] != quiet {
		t.Errorf("marked %v", marked)
	}
	many := []string{"a", "b", "c", "d", "e", "f", "g"}
	if got := silentServersNote(many, 23); got != "7 of 23 web servers did not answer: a, b, c, d, e and 2 more. What you see for them is from before." {
		t.Errorf("long note %q", got)
	}
}

// Runs from before the mark existed: the migration finds the silent servers of the newest run by themselves,
// and leaves a target alone when the step that would show it did not run.
func TestTheMigrationMarksServersTheNewestRunDidNotReach(t *testing.T) {
	ctx := wildcardTestDB(t)
	sql, err := os.ReadFile("../migrations/0035_metadata_missed.sql")
	if err != nil {
		t.Fatal(err)
	}
	const day = "2026-01-02 10:00:00"
	add := func(target, address, checked, updated string) {
		companyMustExec(t, ctx, `INSERT INTO target_urls (scope_target_id, url, identity, updated_at)
			VALUES ($1, $2, CASE WHEN $3 = '' THEN NULL ELSE jsonb_build_object('checked_at', $3::text) END, $4::timestamp)`, target, address, checked, updated)
	}
	scan := func(target, config string) string {
		id := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO metadata_scans (scan_id, domain, status, scope_target_id, total_urls, created_at, config)
			VALUES ($1, 'x.example', 'success', $2, 3, $3::timestamp, NULLIF($4, '')::jsonb)`, id, target, day, config)
		return id
	}
	reached, off, chosen := companyTestTarget(t, ctx), companyTestTarget(t, ctx), companyTestTarget(t, ctx)
	add(reached, "https://a.example", "2026-01-02T10:00:09.5Z", "2026-01-02 10:05:00")
	add(reached, "https://b.example", "2026-01-01T10:00:00Z", "2026-01-02 10:05:00")
	add(reached, "https://not-asked.example", "2026-01-01T10:00:00Z", "2026-01-01 10:05:00")
	add(reached, "https://odd.example", "yesterday", "2026-01-02 10:05:00")
	add(off, "https://a.example", "2026-01-01T10:00:00Z", "2026-01-02 10:05:00")
	add(chosen, "https://a.example", "2026-01-02T10:00:09Z", "2026-01-02 10:05:00")
	add(chosen, "https://b.example", "2026-01-01T10:00:00Z", "2026-01-02 10:05:00")
	first := scan(reached, "")
	scan(off, "")
	scan(chosen, `{"url_ids":["x"]}`)
	for range 2 { // running it again changes nothing
		if _, err := dbPool.Exec(ctx, string(sql)); err != nil {
			t.Fatal(err)
		}
	}
	var marked, note string
	if err := dbPool.QueryRow(ctx, `SELECT COALESCE(string_agg(url || ' ' || to_char(metadata_missed_at AT TIME ZONE current_setting('TimeZone'), 'YYYY-MM-DD HH24:MI:SS'), ','), '')
		FROM target_urls WHERE metadata_missed_at IS NOT NULL AND scope_target_id = ANY($1::uuid[])`, []string{reached, off, chosen}).Scan(&marked); err != nil {
		t.Fatal(err)
	}
	if marked != "https://b.example "+day {
		t.Errorf("marked %q", marked)
	}
	if err := dbPool.QueryRow(ctx, `SELECT COALESCE(error, '') FROM metadata_scans WHERE scan_id = $1`, first).Scan(&note); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(note, "1 of 3 web servers did not answer.") {
		t.Errorf("the run says %q", note)
	}
}
