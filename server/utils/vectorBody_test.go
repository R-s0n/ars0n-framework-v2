package utils

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils/triage"
)

func TestABodyCarriesEveryParameterWithASeenValueOrADefault(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	for _, tc := range []struct {
		name, contentType, body string
		parameters              []string
		seen                    map[string]string
		want, note              string
	}{
		{"nothing recorded", "", "", []string{"email", "orderId", "comment", "pageSize"}, nil,
			"email=test%40example.com&orderId=0&comment=rs0n&pageSize=1",
			"comment (rs0n), email (test@example.com), orderId (0) and pageSize (1)"},
		{"one parameter missing from the recorded form", form, "q=blue+shoes&x=%2f", []string{"q", "is_new"}, nil,
			"q=blue+shoes&x=%2f&is_new=true", "is_new (true)"},
		{"a value that was seen", form, "q=1", []string{"q", "email"}, map[string]string{"email": "a@example.org"},
			"q=1&email=a%40example.org", ""},
		{"json keeps its types", "application/json", `{"item": {"id": 7}, "n": 5}`,
			[]string{"item", "n", "user_id", "url"}, nil,
			`{"item": {"id": 7}, "n": 5,"user_id":0,"url":"https://example.com/"}`,
			"url (https://example.com/) and user_id (0)"},
		{"empty json", "application/json", "", []string{"name"}, nil, `{"name":"rs0n"}`, "name (rs0n)"},
		{"a json list is sent as it was", "application/json", `[1]`, []string{"id"}, nil, `[1]`, ""},
		{"multipart is sent as it was", "multipart/form-data; boundary=x", "--x\n\nv\n--x--", []string{"id"}, nil,
			"--x\n\nv\n--x--", ""},
	} {
		v := VectorInput{InsertionPoint: "body", ContentType: tc.contentType, Body: tc.body,
			Parameters: tc.parameters, ObservedValues: tc.seen}
		if got := vectorBodyFor(v); got != tc.want {
			t.Errorf("%s: sent %s, want %s", tc.name, got, tc.want)
		}
		note := v.defaultsNote()
		if (tc.note == "") != (note == "") || !strings.Contains(note, tc.note) {
			t.Errorf("%s: said %q, want it to name %q", tc.name, note, tc.note)
		}
	}
}

func TestTheRedirectProbeKeepsTheRecordedBody(t *testing.T) {
	v := VectorInput{Method: "POST", Scheme: "https", Domain: "app.example.test", Path: "/fetch",
		InsertionPoint: "body", Parameters: []string{"mode", "url"}, ContentType: "application/json",
		Body: `{"mode":"preview","url":"https://example.com/a","opts":{"n":1}}`}
	for contentType, want := range map[string]string{
		"application/json":                  `{"mode":"preview","url":"%0ax","opts":{"n":1}}`,
		"application/x-www-form-urlencoded": "mode=preview&url=%0ax",
	} {
		v.ContentType = contentType
		if !strings.Contains(contentType, "json") {
			v.Body = "mode=preview&url=a"
		}
		req, err := buildSSRFProbe(context.Background(), v, "url", "%0ax", cmdiCredentials{})
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := io.ReadAll(req.Body); string(got) != want {
			t.Errorf("%s: sent %s, want %s", contentType, got, want)
		}
		v.Body = `{"mode":"preview","url":"https://example.com/a","opts":{"n":1}}`
	}
}

// A crawled endpoint knows the values of its body parameters. They have to reach the vector, and
// from there the tools and Investigate.
func TestCrawledBodyParametersKeepTheirValues(t *testing.T) {
	ctx, target := vectorStoreTarget(t, "https://shop.lab.test")
	add := func(path, headers, body, params string) {
		t.Helper()
		if _, err := dbPool.Exec(ctx, `WITH e AS (
			INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, method, domain,
				path, scheme, headers, request_body)
			VALUES ($1,'https://shop.lab.test' || $2,$2,'POST','shop.lab.test',$2,'https',$3,$4) RETURNING id)
			INSERT INTO consolidated_url_parameters (endpoint_id, param_type, param_name, example_values)
			SELECT e.id, 'body', p->>'name', p->'values' FROM e, jsonb_array_elements($5::jsonb) p`,
			target, path, headers, body, params); err != nil {
			t.Fatal(err)
		}
	}
	add("/cart", `{"Content-Type":"application/json","Cookie":"s=1"}`, `{"sku":"A7","qty":2}`,
		`[{"name":"sku","values":["A7"]},{"name":"qty","values":["2"]},{"name":"note","values":["gift"]},
		  {"name":"meta","values":["map[a:1]"]}]`)
	add("/login", `{}`, ``, `[{"name":"user","values":["ann"]},{"name":"email","values":[]}]`)
	add("/empty", `{}`, ``, `[{"name":"token","values":[]}]`)
	if _, err := vectorsFromEndpoints(ctx, target); err != nil {
		t.Fatal(err)
	}

	rows, err := loadRowsFor(ctx, VectorTool{Key: "helper", Category: "cmdi", InsertionPoints: VectorHTTPInsertionPoints}, target)
	if err != nil {
		t.Fatal(err)
	}
	sent, noted := map[string]string{}, map[string]string{}
	for _, row := range rows {
		in := row.toInput()
		sent[row.Path], noted[row.Path] = vectorBodyFor(in), in.defaultsNote()
	}
	for path, want := range map[string]string{
		"/cart":  `{"sku":"A7","qty":2,"note":"gift","meta":"rs0n"}`,
		"/login": "user=ann&email=test%40example.com",
		"/empty": "token=rs0n",
	} {
		if sent[path] != want {
			t.Errorf("%s: sent %s, want %s", path, sent[path], want)
		}
	}
	if strings.Contains(noted["/cart"], "note") || !strings.Contains(noted["/cart"], "meta (rs0n)") ||
		strings.Contains(noted["/login"], "user") || !strings.Contains(noted["/login"], "email") {
		t.Errorf("the notes do not tell a default from a seen value: %v", noted)
	}

	settings := TriageInvestigateSettings{}
	plan, err := buildTriagePlan(ctx, target, settings)
	if err != nil {
		t.Fatal(err)
	}
	origins := map[string]triage.ValueOrigin{}
	for _, unit := range plan.Units {
		for _, slot := range unit.Slots {
			if !strings.HasSuffix(string(slot.Key), ":node") {
				origins[string(unit.Template.Body)+" "+string(slot.Key)] = slot.ValueOrigin
			}
		}
	}
	if origins["user=ann&email=test%40example.com body:user"] != triage.ValueObserved ||
		origins["user=ann&email=test%40example.com body:email"] != triage.ValueSynthesized ||
		origins["token=rs0n body:token"] != triage.ValueSynthesized {
		t.Errorf("Investigate: %v", origins)
	}
}

func TestAFindingSaysWhichBodyValuesWereMadeUp(t *testing.T) {
	ctx := triageTestDB(t)
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	fakeVectorTool(t, fakeToolRun{output: "VULNERABLE"})
	got := runVectorScanCase(t, ctx, vectorScanCase{target: server.URL, vector: vectorRow{Method: "POST",
		Path: "/signup", InsertionPoint: "body", Parameters: []string{"email"}, EvidenceURL: "/signup"}})
	if got.findings != 1 || strings.Count(got.stored, "No value was ever seen for email (test@example.com)") != 2 {
		t.Errorf("want it in the finding and in the verdict: %+v", got)
	}
}
