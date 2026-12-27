package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
)

// A crawl of a few thousand requests holds over a hundred megabytes of bodies. The results window
// lists them without, and asks for the one row somebody opens.
func TestCaptureListingCanLeaveBodiesOut(t *testing.T) {
	ctx := triageTestDB(t)
	target := refreshProofTarget(t, ctx, "https://app.example.test")
	var session, login string
	if err := dbPool.QueryRow(ctx, `INSERT INTO manual_crawl_sessions (scope_target_id, target_url, status) VALUES ($1, 'https://app.example.test', 'stopped') RETURNING id::text`, target).Scan(&session); err != nil {
		t.Fatal(err)
	}
	add := func(path, postData, body string) (id string) {
		t.Helper()
		if err := dbPool.QueryRow(ctx, `
			INSERT INTO manual_crawl_captures (session_id, scope_target_id, url, endpoint, method, post_data, response_body, headers, response_headers, timestamp)
			VALUES ($1, $2, 'https://app.example.test' || $3, $3, 'POST', $4, $5, '{}', '{}', NOW()) RETURNING id::text`,
			session, target, path, postData, body).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	login = add("/login", "user=a", "welcome")
	add("/empty", "", "")

	list := func(handler http.HandlerFunc, vars map[string]string, query string) map[string]ManualCrawlCapture {
		t.Helper()
		w := httptest.NewRecorder()
		handler(w, mux.SetURLVars(httptest.NewRequest("GET", "/captures?"+query, nil), vars))
		var rows []ManualCrawlCapture
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		out := map[string]ManualCrawlCapture{}
		for _, row := range rows {
			out[row.Endpoint] = row
		}
		return out
	}
	byTarget, bySession := map[string]string{"scope_target_id": target}, map[string]string{"session_id": session}

	for name, rows := range map[string]map[string]ManualCrawlCapture{
		"target":  list(GetManualCrawlCapturesForTarget, byTarget, "bodies=false"),
		"session": list(GetManualCrawlCaptures, bySession, "bodies=false"),
	} {
		c := rows["/login"]
		if len(rows) != 2 || c.PostData != "" || c.ResponseBody != "" || !c.HasPostData || !c.HasResponseBody {
			t.Errorf("%s listing without bodies: %+v", name, c)
		}
		if e := rows["/empty"]; e.HasPostData || e.HasResponseBody {
			t.Errorf("%s listing claims a body for an empty row: %+v", name, e)
		}
	}

	one := list(GetManualCrawlCapturesForTarget, byTarget, "capture="+login)
	if c := one["/login"]; len(one) != 1 || c.PostData != "user=a" || c.ResponseBody != "welcome" {
		t.Errorf("the opened row: %+v", one)
	}
	if all := list(GetManualCrawlCapturesForTarget, byTarget, ""); len(all) != 2 || all["/login"].ResponseBody != "welcome" {
		t.Errorf("the full listing changed: %+v", all)
	}
}
