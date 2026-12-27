package utils

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// The Results window counts and lists the query parameters each crawler stored.
func TestToolEndpointsReturnStoredParameters(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	withParams, bare := uuid.New().String(), uuid.New().String()
	insert := `INSERT INTO discovered_endpoints (id, scope_target_id, scan_id, scan_type, url, domain, path, normalized_path)
		VALUES ($1, $2, $3, 'katana', $4, 'app.example.test', $5, $5)`
	scan := uuid.New().String()
	companyMustExec(t, ctx, insert, withParams, target, scan, "http://app.example.test/items?sort=name&page=2", "/items")
	companyMustExec(t, ctx, insert, bare, target, scan, "http://app.example.test/about", "/about")
	companyMustExec(t, ctx, `INSERT INTO endpoint_parameters (endpoint_id, param_type, param_name, example_value, position)
		VALUES ($1, 'query', 'sort', 'name', 0), ($1, 'query', 'page', NULL, 1)`, withParams)

	req := mux.SetURLVars(httptest.NewRequest("GET", "/tool-endpoints", nil),
		map[string]string{"scope_target_id": target, "tool": "katana"})
	rec := httptest.NewRecorder()
	GetToolEndpoints(rec, req)

	var got []struct {
		ID         string              `json:"id"`
		Parameters []map[string]string `json:"parameters"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	byID := map[string][]map[string]string{}
	for _, e := range got {
		if e.Parameters == nil {
			t.Errorf("%s has no parameters list", e.ID)
		}
		byID[e.ID] = e.Parameters
	}
	if len(got) != 2 || len(byID[bare]) != 0 || len(byID[withParams]) != 2 {
		t.Fatalf("unexpected endpoints: %s", rec.Body.String())
	}
	first := byID[withParams][0]
	if first["name"] != "sort" || first["type"] != "query" || first["example_value"] != "name" {
		t.Errorf("first parameter = %v", first)
	}
}
