package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// seedOneRowPerScanTable inserts one finished run for targetID into every run table, filling only the
// columns the table requires. It returns the tables that were seeded.
func seedOneRowPerScanTable(t *testing.T, ctx context.Context, targetID string) map[string]bool {
	t.Helper()
	rows, err := dbPool.Query(ctx, `
		SELECT c.table_name, c.column_name, c.data_type
		  FROM information_schema.columns c
		 WHERE c.table_schema = 'public'
		   AND (c.column_name IN ('scope_target_id', 'status')
		        OR (c.is_nullable = 'NO' AND c.column_default IS NULL AND c.is_identity = 'NO'))
		   AND EXISTS (SELECT 1 FROM information_schema.columns p
		                WHERE p.table_schema = 'public' AND p.table_name = c.table_name AND p.column_name = 'progress_done')
		 ORDER BY c.table_name, c.ordinal_position`)
	if err != nil {
		t.Fatalf("list run tables: %v", err)
	}
	type col struct{ name, typ string }
	tables := map[string][]col{}
	for rows.Next() {
		var table string
		var c col
		if err := rows.Scan(&table, &c.name, &c.typ); err != nil {
			t.Fatalf("read run table columns: %v", err)
		}
		tables[table] = append(tables[table], c)
	}
	rows.Close()

	seeded := map[string]bool{}
	for table, cols := range tables {
		var names, values []string
		var args []any
		for _, c := range cols {
			names = append(names, c.name)
			switch {
			case c.name == "scope_target_id":
				args = append(args, targetID)
				values = append(values, fmt.Sprintf("$%d", len(args)))
			case c.name == "status":
				values = append(values, "'success'")
			case c.typ == "uuid":
				values = append(values, "gen_random_uuid()")
			case strings.HasPrefix(c.typ, "json"):
				values = append(values, "'{}'")
			case strings.HasPrefix(c.typ, "timestamp"):
				values = append(values, "now()")
			case c.typ == "boolean":
				values = append(values, "false")
			case strings.Contains(c.typ, "char"), c.typ == "text":
				values = append(values, "'example.test'")
			case c.typ == "ARRAY":
				values = append(values, "'{}'")
			default:
				values = append(values, "0")
			}
		}
		q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", table, strings.Join(names, ", "), strings.Join(values, ", "))
		if _, err := dbPool.Exec(ctx, q, args...); err != nil {
			t.Logf("not seeded: %s: %v", table, err)
			continue
		}
		seeded[table] = true
	}
	return seeded
}

// TestStoredRunsReadBack guards the read side of every run table: a run that is stored must come back
// from the list and status routes. A handler that reads SELECT * into a fixed list of fields breaks as
// soon as a migration adds a column, and nothing else notices, because the list route answers 200 [].
func TestStoredRunsReadBack(t *testing.T) {
	ctx := openToolScanTestDB(t)
	targetID := uuid.NewString()
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1, 'Wildcard', 'Passive', $2, false)`,
		targetID, "*."+targetID+".example.test"); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, targetID) })
	seeded := seedOneRowPerScanTable(t, ctx, targetID)
	for _, table := range []string{"subfinder_scans", "sublist3r_scans", "assetfinder_scans", "gau_scans", "ctl_scans", "shuffledns_scans",
		"cewl_scans", "shufflednscustom_scans", "gospider_scans", "subdomainizer_scans", "nuclei_screenshots", "investigate_scans"} {
		if !seeded[table] {
			t.Errorf("%s was not seeded", table)
		}
	}

	get := func(h http.Handler, vars map[string]string) *httptest.ResponseRecorder {
		req := mux.SetURLVars(httptest.NewRequest("GET", "/", nil), vars)
		req = req.WithContext(utils.WithAuthUser(req.Context(), &utils.AuthUser{Role: "admin", AuthMethod: "session"}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	lists, statuses := 0, 0
	_ = buildRouter().Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tmpl, err := route.GetPathTemplate()
		methods, _ := route.GetMethods()
		if err != nil || route.GetHandler() == nil || !strings.Contains(strings.Join(methods, ","), "GET") {
			return nil
		}
		if strings.HasPrefix(tmpl, "/scopetarget/{id}/scans/") || tmpl == "/api/scope-targets/{id}/shufflednscustom-scans" {
			lists++
			rec := get(route.GetHandler(), map[string]string{"id": targetID})
			var out any
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if obj, ok := out.(map[string]any); ok {
				out = obj["scans"]
			}
			if list, _ := out.([]any); rec.Code != http.StatusOK || len(list) == 0 {
				t.Errorf("GET %s lost the stored run: %d %.120s", tmpl, rec.Code, rec.Body.String())
			}
			return nil
		}
		policy, ok := LookupRoutePolicy(tmpl, "GET")
		if !ok || policy.Kind != PolicyChildResource {
			return nil
		}
		// Every child lookup must be valid SQL: the middleware refuses the request when it fails.
		if _, err := utils.ResolveChildScopeTargetID(ctx, policy.Child, uuid.NewString()); err == nil || !strings.Contains(err.Error(), "no rows") {
			t.Errorf("%s: child lookup on %s is broken: %v", tmpl, policy.Child.Table, err)
		}
		if !seeded[policy.Child.Table] || strings.Count(tmpl, "{") != 1 {
			return nil
		}
		var runID string
		if err := dbPool.QueryRow(ctx, fmt.Sprintf(`SELECT %s::text FROM %s WHERE scope_target_id = $1`, policy.Child.IDColumn, policy.Child.Table), targetID).Scan(&runID); err != nil {
			return nil
		}
		statuses++
		if rec := get(route.GetHandler(), map[string]string{policy.ParamName: runID}); rec.Code >= 500 {
			t.Errorf("GET %s cannot read a stored run: %d %.120s", tmpl, rec.Code, rec.Body.String())
		}
		return nil
	})
	if lists < 20 || statuses < 20 {
		t.Fatalf("covered only %d list and %d status routes", lists, statuses)
	}
}
