package utils

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// exactBodies are bodies that a parser, a text area or a database column would change.
var exactBodies = map[string]string{
	"odd spacing":     " {  \"a\" :\t1 ,\n\"b\":[ ] }",
	"unicode escapes": `{"q":"\u003cb\u003e \ud83d \/ é"}`,
	"big numbers":     `{"id":1234567890123456789,"price":1.0,"e":1E400}`,
	"repeated keys":   `{"role":"user","role":"admin"}`,
	"trailing breaks": "{\"a\":1}\r\n\r\n",
	"mixed breaks":    "a\r\nb\nc\rd",
	"binary":          "\x89PNG\r\n\x1a\n\xff\xfe\x00\x01",
	"zero bytes":      "a\x00b=1",
}

// recorded is a body as the recorder stores it.
func recorded(body string) string {
	if strings.HasPrefix(body, "\x89") {
		return "base64," + "iVBORw0KGgr//gAB"
	}
	return body
}

// Reading a request and sending it again must give the target the bytes the browser sent, in every
// window that can send one.
func TestEverySenderSendsTheRecordedBytes(t *testing.T) {
	ctx := triageTestDB(t)
	target := triageTestTarget(t, ctx)
	// Adding the header of the target must not touch the body.
	setTargetHTTP(t, ctx, target, TargetHTTP{HeaderName: "X-Bug-Bounty", HeaderValue: "tester", UserAgent: "Tester/1"})
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	var session string
	if err := dbPool.QueryRow(ctx, `INSERT INTO manual_crawl_sessions (scope_target_id, target_url, status) VALUES ($1, $2, 'completed') RETURNING id::text`,
		target, srv.URL).Scan(&session); err != nil {
		t.Fatal(err)
	}

	for name, body := range exactBodies {
		t.Run(name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(body))
			digest, originals := hex.EncodeToString(sum[:]), "{}"
			if strings.Contains(body, "\x00") && recorded(body) == body {
				originals = `{"post_data":"` + digest + `"}`
				if _, err := dbPool.Exec(ctx, `INSERT INTO manual_crawl_body_blobs (sha256, content, byte_size) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
					digest, []byte(body), len(body)); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_, _ = dbPool.Exec(ctx, `DELETE FROM manual_crawl_body_blobs WHERE sha256 = $1`, digest)
				})
			}
			var capture string
			if err := dbPool.QueryRow(ctx, `
				INSERT INTO manual_crawl_captures (session_id, scope_target_id, url, endpoint, method, headers, post_data, storage_originals, timestamp)
				VALUES ($1, $2, $3, '/save', 'POST', '{"Content-Type":"application/json"}', $4, $5::jsonb, now()) RETURNING id::text`,
				session, target, srv.URL+"/save", sanitizeForTextColumn(recorded(body)), originals).Scan(&capture); err != nil {
				t.Fatal(err)
			}

			check := func(sender string) {
				t.Helper()
				if got != body {
					t.Errorf("%s sent %q, want %q", sender, got, body)
				}
				got = "nothing"
			}

			raw := replayPost(t, GetReplayRequestCaptureRaw, map[string]string{"id": capture}, nil)["raw_request"].(string)
			replayPost(t, SendReplayRequest, nil, map[string]any{"raw_request": raw, "base_url": srv.URL})
			check("the repeater")
			replayPost(t, SendReplayRequest, nil, map[string]any{"raw_request": raw, "base_url": srv.URL, "follow_redirects": true})
			check("the repeater with redirects")

			original, err := ensureCaptureOriginal(target, capture)
			if err != nil {
				t.Fatal(err)
			}
			version, err := loadReplayVersion(original)
			if err != nil {
				t.Fatal(err)
			}
			executeReplaySend(target, version.RawRequest, version.BaseURL, false)
			check("a saved version")

			detail, err := loadRequestFlowSeedCaptures(target, []string{capture})
			if err != nil {
				t.Fatal(err)
			}
			step := requestFlowSeedStep(detail[capture]).RawRequest
			jar, _ := cookiejar.New(nil)
			if _, err := sendDetectedFlowRequest(ctx, step, srv.URL, jar, dfrEngagement()); err != nil {
				t.Fatal(err)
			}
			check("a flow run")
			if _, _, _, _, _, err := sendFlowStepRequest(step, srv.URL, jar, 10*time.Second); err != nil {
				t.Fatal(err)
			}
			check("a built flow")
			if _, _, _, _, _, err := sendStoredRequest(target, step, srv.URL, jar); err != nil {
				t.Fatal(err)
			}
			check("a single step")
		})
	}

	// Text that only looks like the recorder's mark is text, and raw mode sends what was typed.
	for _, body := range []string{"base64,aGVsbG8=", "base64,not base64!", "base64,"} {
		raw := "POST /save HTTP/1.1\r\nHost: " + host + "\r\n\r\n" + body
		replayPost(t, SendReplayRequest, nil, map[string]any{"raw_request": raw, "base_url": srv.URL})
		if got != body {
			t.Errorf("text body arrived as %q, want %q", got, body)
		}
	}
	raw := "POST /save HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 11\r\n\r\nbase64,//4="
	replayPost(t, SendReplayRequest, nil, map[string]any{"raw_request": raw, "base_url": srv.URL, "raw_mode": true})
	if got != "base64,//4=" {
		t.Errorf("raw mode sent %q", got)
	}
}

// An edited request in a flow was sent with the Content-Length of the recording, so a longer body
// arrived cut.
func TestAFlowRunSendsTheWholeEditedBody(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
	}))
	defer srv.Close()

	node := dfrWithBody(dfrRoot("root", "POST", "https://app.example.com/save"), `{"a":1}`)
	for name, body := range exactBodies {
		if strings.Contains(body, "\x00") {
			continue // these are only ever edited as base64
		}
		edited := strings.Replace(node.RawRequest, `{"a":1}`, body+strings.Repeat(" ", 40), 1)
		plan := dfrPlan([]detectedFlowNode{node}, DetectedFlowRunOptions{Overrides: map[string]string{"root": edited}})
		jar, _ := cookiejar.New(nil)
		raw := strings.Replace(plan.Steps[0].RawRequest, "app.example.com", strings.TrimPrefix(srv.URL, "http://"), 1)
		if _, err := sendDetectedFlowRequest(t.Context(), raw, srv.URL, jar, dfrEngagement()); err != nil {
			t.Fatal(err)
		}
		if got != body+strings.Repeat(" ", 40) {
			t.Errorf("%s: the target got %q", name, got)
		}
	}
}

// "Edit as flow" gave the recorded requests back and dropped what was edited.
func TestABuiltFlowKeepsTheEditedRequests(t *testing.T) {
	ctx := triageTestDB(t)
	target := triageTestTarget(t, ctx)
	var session, root, style string
	if err := dbPool.QueryRow(ctx, `INSERT INTO manual_crawl_sessions (scope_target_id, target_url, status) VALUES ($1, 'https://app.example.com', 'completed') RETURNING id::text`,
		target).Scan(&session); err != nil {
		t.Fatal(err)
	}
	insert := func(id *string, method, path, kind, body string, second int) {
		t.Helper()
		if err := dbPool.QueryRow(ctx, `
			INSERT INTO manual_crawl_captures (session_id, scope_target_id, url, endpoint, method, headers, post_data, resource_type, status_code, tab_id, timestamp)
			VALUES ($1, $2, 'https://app.example.com' || $3::text, $3::text, $4, '{"Content-Type":"application/json"}', $5, $6, 200, 7, '2026-01-01T00:00:00Z'::timestamptz + $7 * interval '1 second') RETURNING id::text`,
			session, target, path, method, body, kind, second).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	var save string
	insert(&root, "GET", "/basket", "main_frame", "", 0)
	insert(&style, "GET", "/site.css", "stylesheet", "", 1)
	insert(&save, "POST", "/basket/items", "xmlhttprequest", `{"sku":"A1"}`, 2)

	vars := map[string]string{"scope_target_id": target}
	flowID := EncodeFlowID(session, intPtr(7), root)
	edited := "POST /basket/items?dry=1 HTTP/1.1\nHost: app.example.com\nContent-Length: 12\n\n{\"sku\":\"A1\",\n\"qty\":100}"
	out := replayPost(t, CreateRequestFlowFromDetectedFlow, vars, map[string]any{
		"flow_id": flowID, "overrides": map[string]string{save: edited, style: "GET /site.css?v=2 HTTP/1.1\r\nHost: app.example.com\r\n\r\n"},
	})
	raw, _ := json.Marshal(out["steps"])
	var steps []RequestFlowStep
	if err := json.Unmarshal(raw, &steps); err != nil || len(steps) != 3 {
		t.Fatalf("want 3 steps, the edited stylesheet too: %v %v", err, out)
	}
	if want := "POST /basket/items?dry=1 HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 23\r\n\r\n{\"sku\":\"A1\",\n\"qty\":100}"; steps[2].RawRequest != want {
		t.Errorf("step 3 is %q, want %q", steps[2].RawRequest, want)
	}

	for code, override := range map[string]map[string]string{
		"empty_override":       {save: " "},
		"override_not_in_flow": {uuid.NewString(): edited},
	} {
		if out := replayPost(t, CreateRequestFlowFromDetectedFlow, vars, map[string]any{"flow_id": flowID, "overrides": override}); out["error"] != code {
			t.Errorf("want %s, got %v", code, out)
		}
	}
}
