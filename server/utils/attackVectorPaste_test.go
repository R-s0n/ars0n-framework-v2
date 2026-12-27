package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func pastedVector(t *testing.T, raw, scheme, point string) attackVector {
	t.Helper()
	vectors, errs := attackVectorsFromRequest(attackVectorRequest{RawRequest: raw, Scheme: scheme,
		InsertionPoint: point})
	if len(errs) > 0 || len(vectors) != 1 {
		t.Fatalf("%q: %d vector(s), %v", raw, len(vectors), errs)
	}
	return vectors[0]
}

func TestAPastedRequestKeepsItsSchemePortAndValues(t *testing.T) {
	const raw = "POST /comment?action=view&page=2 HTTP/1.1\r\nHost: %HOST%\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n\r\nbody=hello&author=bob"
	for _, tc := range []struct{ host, scheme, want string }{
		{"shop.example.com", "", "https://shop.example.com"},
		{"shop.example.com", "http", "http://shop.example.com"},
		{"shop.example.com", "HTTP", "http://shop.example.com"},
		{"shop.example.com:80", "", "http://shop.example.com"},
		{"shop.example.com:443", "http", "http://shop.example.com:443"},
		{"shop.example.com:8080", "http", "http://shop.example.com:8080"},
	} {
		v := pastedVector(t, strings.Replace(raw, "%HOST%", tc.host, 1), tc.scheme, "query")
		if v.EvidenceURL != tc.want+"/comment?action=view&page=2" {
			t.Errorf("Host %s, scheme %q: evidence is %s", tc.host, tc.scheme, v.EvidenceURL)
		}
		row := vectorRow{Method: v.Method, Scheme: v.Scheme, Domain: v.Domain, Port: v.Port, Path: v.Path,
			InsertionPoint: v.InsertionPoint, Parameters: v.Parameters, EvidenceURL: v.EvidenceURL,
			RawRequest: v.RawRequest}
		argv, _ := ComposeDalfox(row.toInput(), nil, "/tmp/r")
		args := strings.Join(argv, " ")
		for _, want := range []string{tc.want + "/comment?action=view&page=2", "-d body=hello&author=bob"} {
			if !strings.Contains(args, want) {
				t.Errorf("the pasted request is not what dalfox sends, %q is missing: %s", want, args)
			}
		}
	}
	if _, errs := attackVectorsFromRequest(attackVectorRequest{RawRequest: raw, Scheme: "ftp"}); len(errs) == 0 {
		t.Error("ftp was accepted as a scheme")
	}
}

func TestExampleValuesGoBackIntoTheURL(t *testing.T) {
	got := urlWithExampleValues("https://shop.example.com/items?action=list",
		map[string]string{"sort": "a b", "action": "other"})
	if got != "https://shop.example.com/items?action=list&sort=a+b" {
		t.Error(got)
	}
}

// vectorStoreTarget makes a scope target of its own, so these tests can run next to any other.
func vectorStoreTarget(t *testing.T, scopeTarget string) (context.Context, string) {
	t.Helper()
	ctx, id := triageTestDB(t), uuid.NewString()
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active)
		VALUES ($1,'URL','Passive',$2,false)`, id, scopeTarget); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, id) })
	return ctx, id
}

func pasteVector(t *testing.T, target string, req attackVectorRequest) map[string]any {
	t.Helper()
	body, _ := json.Marshal(req)
	r := mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)),
		map[string]string{"scope_target_id": target})
	w := httptest.NewRecorder()
	CreateAttackVector(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	return out
}

func TestAPastedRequestTakesItsSchemeFromWhatIsKnown(t *testing.T) {
	ctx, target := vectorStoreTarget(t, "http://shop.lab.test")
	if _, err := dbPool.Exec(ctx, `INSERT INTO consolidated_url_endpoints
		(scope_target_id, url, normalized_url, method, domain, path, scheme, port) VALUES
		($1,'http://api.lab.test/x','a','GET','api.lab.test','/x','http',NULL),
		($1,'http://api.lab.test:8443/x','b','GET','api.lab.test','/x','https',8443)`, target); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{
		"shop.lab.test": "http", "shop.lab.test:8080": "http", "shop.lab.test:443": "https",
		"api.lab.test": "http", "api.lab.test:8443": "https",
		// Hosts nobody has seen: the target's own site is on http, another site stays on https.
		"new.lab.test": "http", "login.idp.test": "https",
	} {
		if got := schemeForHost(ctx, target, host); got != want {
			t.Errorf("%s: %s, want %s", host, got, want)
		}
	}

	pasteVector(t, target, attackVectorRequest{RawRequest: "GET /a?q=1 HTTP/1.1\nHost: shop.lab.test\n\n"})
	var scheme, evidence string
	if err := dbPool.QueryRow(ctx, `SELECT scheme, evidence_url FROM attack_vectors
		WHERE scope_target_id = $1`, target).Scan(&scheme, &evidence); err != nil ||
		scheme != "http" || evidence != "http://shop.lab.test/a?q=1" {
		t.Errorf("%s %s %v", scheme, evidence, err)
	}
}

// Vectors added by hand before their address was stored are scanned with the values they were pasted with.
func TestAStoredRequestStillGivesTheRealValues(t *testing.T) {
	ctx, target := vectorStoreTarget(t, "http://shop.lab.test")
	for path, raw := range map[string]string{
		"/items": "GET /items?id=5&sort=up HTTP/1.1\r\nHost: shop.lab.test:8080\r\n\r\n",
		"/other": "",
	} {
		if _, err := dbPool.Exec(ctx, `INSERT INTO attack_vectors (scope_target_id, vector_key, method, scheme,
			domain, port, path, insertion_point, parameters, raw_request)
			VALUES ($1,$2,'GET','http','shop.lab.test',8080,$2,'query','{id}',NULLIF($3,''))`,
			target, path, raw); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := loadVectorRows(ctx, target)
	if err != nil || len(rows) != 2 {
		t.Fatal(len(rows), err)
	}
	for i, want := range []string{"http://shop.lab.test:8080/items?id=5&sort=up", "http://shop.lab.test:8080/other?id=rs0n"} {
		if got := rows[i].toInput().TargetURL(); got != want {
			t.Errorf("the scan would test %s, want %s", got, want)
		}
		if rows[i].EvidenceURL == "" {
			t.Errorf("findings on %s would have no address", rows[i].Path)
		}
	}
}

func TestPastingARequestAgainReplacesTheStoredOne(t *testing.T) {
	ctx, target := vectorStoreTarget(t, "https://shop.lab.test")
	request := func(value string) attackVectorRequest {
		return attackVectorRequest{InsertionPoint: "query",
			RawRequest: "GET /a?q=" + value + " HTTP/1.1\nHost: shop.lab.test\nCookie: s=" + value + "\n\n"}
	}
	stored := func() (raw, evidence string) {
		_ = dbPool.QueryRow(ctx, `SELECT raw_request, evidence_url FROM attack_vectors
			WHERE scope_target_id = $1`, target).Scan(&raw, &evidence)
		return raw, evidence
	}
	pasteVector(t, target, request("old"))
	out := pasteVector(t, target, request("new"))
	raw, evidence := stored()
	if !strings.Contains(raw, "s=new") || !strings.HasSuffix(evidence, "q=new") {
		t.Errorf("the old request is still stored: %q %q", raw, evidence)
	}
	if said, _ := out["summary"].(string); !strings.Contains(said, "1 updated") {
		t.Errorf("the answer does not say so: %q", said)
	}
	if out = pasteVector(t, target, request("new")); out["already_present"] != float64(1) {
		t.Errorf("the same request a third time changes nothing: %v", out)
	}

	// Consolidation finding the same vector later does not undo what the operator pasted.
	again := pastedVector(t, request("crawled").RawRequest, "", "query")
	again.Sources = []string{"manual_crawl"}
	if _, err := upsertAttackVector(ctx, target, again); err != nil {
		t.Fatal(err)
	}
	if raw, _ := stored(); !strings.Contains(raw, "s=new") {
		t.Errorf("consolidation overwrote the pasted request: %q", raw)
	}
}

func TestCrawledEndpointsKeepTheirValuesAndPathIDs(t *testing.T) {
	ctx, target := vectorStoreTarget(t, "https://shop.lab.test")
	add := func(url, path, params string) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, `WITH e AS (
			INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, method, domain,
				path, scheme)
			VALUES ($1,$2,$2,'GET','shop.lab.test',$3,'https') RETURNING id)
			INSERT INTO consolidated_url_parameters (endpoint_id, param_type, param_name, example_values)
			SELECT e.id, p->>'type', p->>'name', p->'values' FROM e, jsonb_array_elements($4::jsonb) p`,
			target, url, path, params); err != nil {
			t.Fatal(err)
		}
	}
	add("https://shop.lab.test/items", "/items",
		`[{"type":"query","name":"sort","values":["name","price"]},{"type":"query","name":"page","values":[]}]`)
	add("https://shop.lab.test/blog/1", "/blog/1", `[]`)
	add("https://shop.lab.test/about", "/about", `[]`)
	add("https://shop.lab.test/static/12345.js", "/static/12345.js", `[]`)

	for run := 0; run < 2; run++ {
		if _, err := vectorsFromEndpoints(ctx, target); err != nil {
			t.Fatal(err)
		}
		if _, err := vectorsFromEndpointPaths(ctx, target); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := dbPool.Query(ctx, `SELECT insertion_point || ' ' || path || ' ' || evidence_url
		FROM attack_vectors WHERE scope_target_id = $1 ORDER BY 1`, target)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var line string
		_ = rows.Scan(&line)
		got = append(got, line)
	}
	want := "path /blog/{id} https://shop.lab.test/blog/1\n" +
		"query /items https://shop.lab.test/items?sort=name"
	if strings.Join(got, "\n") != want {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), want)
	}
}
