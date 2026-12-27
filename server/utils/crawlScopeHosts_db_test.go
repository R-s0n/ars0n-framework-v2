package utils

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// An allow rule for a path does not open its host, so asking about the host alone called everything on
// it out of scope and deleted the recordings below the path as well.
func TestPurgeKeepsWhatAnAllowedPathCovers(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test")
	saveRules(t, ctx, target, "app.example.test", "shop.partner.test/store")

	urls := []string{
		"https://app.example.test/",
		"https://shop.partner.test/store/cart",
		"https://shop.partner.test/blog",
		"https://cdn.other.test/a.js",
	}
	var session string
	if err := dbPool.QueryRow(ctx, `INSERT INTO manual_crawl_sessions (scope_target_id, target_url, status)
		VALUES ($1, 'https://app.example.test', 'completed') RETURNING id`, target).Scan(&session); err != nil {
		t.Fatal(err)
	}
	for _, u := range urls {
		if _, err := dbPool.Exec(ctx, `INSERT INTO manual_crawl_captures (session_id, scope_target_id, url, endpoint, method)
			VALUES ($1, $2, $3, '/', 'GET')`, session, target, u); err != nil {
			t.Fatal(err)
		}
		if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, method, domain, path, scheme)
			VALUES ($1, $2, $2, 'GET', '', '/', 'https')`, target, u); err != nil {
			t.Fatal(err)
		}
	}
	purge := func(body string) (got struct {
		ToDelete  int `json:"captures_to_delete"`
		Captures  int `json:"deleted_captures"`
		Endpoints int `json:"deleted_endpoints"`
	}) {
		rec := httptest.NewRecorder()
		PurgeOutOfScopeCaptures(rec, mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)),
			map[string]string{"scope_target_id": target}))
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return got
	}
	left := func(table string) []string {
		rows, err := dbPool.Query(ctx, `SELECT url FROM `+table+` WHERE scope_target_id = $1 ORDER BY url`, target)
		if err != nil {
			t.Fatal(err)
		}
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return found
	}

	if got := purge(``); got.ToDelete != 2 || len(left("manual_crawl_captures")) != 4 {
		t.Errorf("the preview says %+v and must not delete anything", got)
	}
	if got := purge(`{"dry_run":false}`); got.Captures != 2 || got.Endpoints != 2 {
		t.Errorf("deleted %+v, want 2 recordings and 2 endpoints", got)
	}
	for _, table := range []string{"manual_crawl_captures", "consolidated_url_endpoints"} {
		if got := left(table); !slices.Equal(got, urls[:2]) {
			t.Errorf("%s holds %v, want %v", table, got, urls[:2])
		}
	}
}
