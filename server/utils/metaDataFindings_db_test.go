package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// One finding held a site icon. Its bytes include the null character, which Postgres refuses, and with it went
// every other finding of that server while the run ended as a plain success.
func TestMetadataKeepsTheFindingsOfAServerWithOddBytes(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<title>Shop</title>"))
	}))
	t.Cleanup(srv.Close)
	target := companyTestTarget(t, ctx) // a wildcard target would refuse 127.0.0.1
	companyMustExec(t, ctx, `INSERT INTO target_urls (scope_target_id, url, findings_json) VALUES ($1, $2, '[{"template-id":"from-before"}]')`, target, srv.URL)

	// The page of the second finding writes the escape out as text. That is not a null character and must stay.
	answerDocker(t, dockerReply{When: "cat /tmp/meta-tech-", Out: `{"template-id":"favicon-detect","matched-at":"` + srv.URL + `/favicon.ico","response":"icon\u0000\u0000ZZ","extracted-results":["a\u0000b"]}` + "\n" +
		`{"template-id":"waf-detect","matched-at":"` + srv.URL + `","response":"var end = '\\u0000'"}` + "\n"})
	run := func() (status, note string) {
		scan := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO metadata_scans (scan_id, domain, status, scope_target_id, config)
			SELECT $1, 'odd.example', 'pending', $2::uuid, jsonb_build_object('url_ids', jsonb_agg(id::text),
			       'steps', '{"ssl":false,"screenshots":false,"katana":false,"ffuf":false}'::jsonb)
			  FROM target_urls WHERE scope_target_id = $2::uuid`, scan, target)
		ExecuteAndParseMetaDataScan(scan, "odd.example")
		if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(error, '') FROM metadata_scans WHERE scan_id = $1`, scan).Scan(&status, &note); err != nil {
			t.Fatal(err)
		}
		return status, note
	}
	stored := func() string {
		var text string
		if err := dbPool.QueryRow(ctx, `SELECT findings_json::text FROM target_urls WHERE scope_target_id = $1`, target).Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}

	status, note := run()
	var findings []map[string]any
	if err := json.Unmarshal([]byte(stored()), &findings); err != nil {
		t.Fatal(err)
	}
	if status != "success" || note != "" || len(findings) != 2 {
		t.Fatalf("the run ended as %s %q with the findings %v", status, note, findings)
	}
	if findings[0]["response"] != "iconZZ" || findings[0]["extracted-results"].([]any)[0] != "ab" || findings[1]["response"] != `var end = '\u0000'` {
		t.Errorf("findings %v", findings)
	}

	// Whatever else the database refuses: the run says so.
	companyMustExec(t, ctx, `ALTER TABLE target_urls ADD CONSTRAINT refuse_findings CHECK (findings_json IS NULL OR scope_target_id <> '`+target+`') NOT VALID`)
	t.Cleanup(func() { companyMustExec(t, ctx, `ALTER TABLE target_urls DROP CONSTRAINT IF EXISTS refuse_findings`) })
	status, note = run()
	if status != "error" || !strings.Contains(note, "technologies: the findings of 1 web server could not be saved: "+srv.URL) {
		t.Errorf("a run that could not save ended as %s %q", status, note)
	}
}
