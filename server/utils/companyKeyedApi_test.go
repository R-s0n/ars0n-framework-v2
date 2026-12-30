package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// No test here contacts a real service. The answers follow the examples in the documentation of Censys,
// SecurityTrails, Shodan and GitHub, with test names in them.

type keyedReply struct {
	status int
	body   string
}

type keyedRequest struct {
	Method, Path, Query, Auth, Body string
}

// fakeKeyedAPI answers with reply and records the requests. base is the address the scan uses.
func fakeKeyedAPI(t *testing.T, base *string, reply func(n int, r keyedRequest) keyedReply) *[]keyedRequest {
	t.Helper()
	seen := &[]keyedRequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		request := keyedRequest{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization") + r.Header.Get("APIKEY"), string(body)}
		*seen = append(*seen, request)
		answer := reply(len(*seen), request)
		w.WriteHeader(answer.status)
		io.WriteString(w, answer.body)
	}))
	prev := *base
	*base = server.URL
	t.Cleanup(func() {
		*base = prev
		server.Close()
	})
	return seen
}

func always(status int, body string) func(int, keyedRequest) keyedReply {
	return func(int, keyedRequest) keyedReply { return keyedReply{status, body} }
}

type keyedScanRun struct {
	Status, Error string
	Domains       []string
	Meta          map[string]int
}

// keyedScan saves a key and settings, runs a scan and returns what it stored.
func keyedScan(t *testing.T, ctx context.Context, tool, table, keyValue string, settings map[string]any, run func(scanID, company string)) keyedScanRun {
	t.Helper()
	target := companyTestTarget(t, ctx)
	kind := strings.TrimSuffix(table, "_scans")
	keyID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO api_keys (id, tool_name, api_key_name, api_key_value) VALUES ($1, $2, $1::uuid::text, $3)`, keyID, tool, keyValue)
	defer dbPool.Exec(context.Background(), `DELETE FROM api_keys WHERE id = $1`, keyID)
	if len(settings) > 0 {
		stored, _ := json.Marshal(settings)
		companyMustExec(t, ctx, `INSERT INTO company_tool_settings (scope_target_id, tool, settings) VALUES ($1, $2, $3)`, target, kind, string(stored))
	}
	scan := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO `+table+` (scan_id, scope_target_id, company_name, status) VALUES ($1, $2, 'Example Inc', 'pending')`, scan, target)
	run(scan, "Example Inc")

	var out keyedScanRun
	var result string
	if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(error, ''), COALESCE(result, '') FROM `+table+` WHERE scan_id = $1`, scan).Scan(&out.Status, &out.Error, &result); err != nil {
		t.Fatal(err)
	}
	if out.Status != "success" {
		if result != "" {
			t.Errorf("a scan that ended as %s stored the result %s", out.Status, result)
		}
		return out
	}
	out.Domains = companyDomainsInJSON(result)
	var stored struct {
		Meta map[string]int `json:"meta"`
	}
	if err := json.Unmarshal([]byte(result), &stored); err != nil {
		t.Fatalf("%v: %s", err, result)
	}
	out.Meta = stored.Meta
	return out
}

func (r keyedScanRun) expect(t *testing.T, what, status, errorStart string, domains int) {
	t.Helper()
	if r.Status != status || !strings.HasPrefix(r.Error, errorStart) || (errorStart == "" && r.Error != "") || len(r.Domains) != domains {
		t.Errorf("%s: %s with %d domains and %q; want %s with %d domains and %q", what, r.Status, len(r.Domains), r.Error, status, domains, errorStart)
	}
}

const censysTestKey = `{"api_key":"test-token","organization_id":"11111111-2222-3333-4444-555555555555"}`

func censysPage(page, hits, total int, more bool) keyedReply {
	var list []string
	for i := range hits {
		list = append(list, fmt.Sprintf(`{"certificate_v1":{"extensions":{},"resource":{"fingerprint_sha256":"00","names":["www.p%dc%d.test"],"parsed":{"subject":{"common_name":["cn.p%dc%d.test"],"organization":["Example Inc"]},"subject_dn":"O=Example Inc"}}}}`, page, i, page, i))
	}
	next := ""
	if more {
		next = fmt.Sprintf("after-%d", page)
	}
	return keyedReply{200, fmt.Sprintf(`{"result":{"hits":[%s],"next_page_token":%q,"previous_page_token":"","query_duration_millis":12,"total_hits":%d}}`, strings.Join(list, ","), next, total)}
}

func TestCensysCompanyScan(t *testing.T) {
	ctx := companyTestDB(t)
	run := func(key string, settings map[string]any) keyedScanRun {
		t.Helper()
		return keyedScan(t, ctx, "Censys", "censys_company_scans", key, settings, ExecuteCensysCompanyScan)
	}

	seen := fakeKeyedAPI(t, &censysAPIBase, func(n int, _ keyedRequest) keyedReply { return censysPage(n, 100, 1240, n < 13) })
	got := run(censysTestKey, nil)
	got.expect(t, "a large company", "success", "Read 500 of 1,240 certificates (5 of 13 pages). To see more, raise the number of pages", 500)
	if got.Meta["read"] != 500 || got.Meta["total"] != 1240 || got.Meta["pages_read"] != 5 || got.Meta["pages_total"] != 13 {
		t.Errorf("meta %v", got.Meta)
	}
	first := (*seen)[0]
	if first.Method != "POST" || first.Path != "/v3/global/search/query" || first.Query != "organization_id=11111111-2222-3333-4444-555555555555" || first.Auth != "Bearer test-token" ||
		first.Body != `{"page_size":100,"query":"cert.parsed.subject.organization: \"Example Inc\""}` {
		t.Errorf("first request %+v", first)
	}
	if !strings.Contains((*seen)[1].Body, `"page_token":"after-1"`) {
		t.Errorf("the second page was asked for with %s", (*seen)[1].Body)
	}

	*seen = nil
	run(censysTestKey, map[string]any{"maxPages": 13, "includeSubjectCommonName": true}).expect(t, "every page", "success", "", 2600)
	if len(*seen) != 13 {
		t.Errorf("%d requests for 13 pages", len(*seen))
	}

	*seen = nil
	old := run(`{"app_id":"id","app_secret":"secret"}`, nil)
	old.expect(t, "an App ID and secret", "error", "Censys no longer accepts an App ID and secret. Create a personal access token", 0)
	run(`{"api_key":"test-token"}`, nil).expect(t, "no organization", "error", "The Censys key has no organization ID", 0)
	if len(*seen) != 0 {
		t.Errorf("a key that cannot work was sent to Censys %d times", len(*seen))
	}

	fakeKeyedAPI(t, &censysAPIBase, func(n int, _ keyedRequest) keyedReply {
		if n == 3 {
			return keyedReply{403, `{"title":"Forbidden","status":403,"detail":"This tier allows two pages"}`}
		}
		return censysPage(n, 100, 1240, true)
	})
	run(censysTestKey, nil).expect(t, "a plan that stops at page 2", "success", "Read 200 of 1,240 certificates (2 of 13 pages). Your Censys plan or role does not allow this search (403).", 200)

	for _, c := range []struct {
		what  string
		reply keyedReply
		want  string
	}{
		{"a wrong token", keyedReply{401, `{"error":{"code":401,"message":"Access credentials are invalid","reason":"Access token is not active","status":"Unauthorized"}}`}, "Censys rejected the access token (401)."},
		{"a free account", keyedReply{403, `{"title":"Forbidden","status":403,"detail":"Insufficient permissions"}`}, "Your Censys plan or role does not allow this search (403)."},
		{"no credits", keyedReply{403, `{"title":"Forbidden","status":403,"detail":"Insufficient credits"}`}, "Censys refused more requests (403)."},
		{"too many requests", keyedReply{429, `{"title":"Too Many Requests","status":429}`}, "Censys refused more requests (429)."},
		{"a query it cannot read", keyedReply{422, `{"title":"Unprocessable Entity","status":422,"detail":"invalid query","errors":[{"message":"unexpected token"}]}`}, "Censys did not accept the search (422)."},
		{"an unknown company", censysPage(1, 0, 0, false), `Censys found nothing for "Example Inc".`},
	} {
		fakeKeyedAPI(t, &censysAPIBase, always(c.reply.status, c.reply.body))
		run(censysTestKey, nil).expect(t, c.what, "error", c.want, 0)
	}
	run(censysTestKey, map[string]any{"failOnZeroDomains": false}).expect(t, "an unknown company that was expected", "success", "", 0)
}

func securityTrailsPage(form string, page, records, total int) keyedReply {
	var list []string
	for i := range records {
		name := fmt.Sprintf("p%dr%d.test", page, i)
		if form == "domain" {
			list = append(list, fmt.Sprintf(`{"mail_providers":["Mail Example"],"host_providers":["Host Example"],"host":null,"domain":%q,"alexa_rank":null}`, name))
		} else {
			list = append(list, fmt.Sprintf(`{"whois":{"registrar":"Registrar Example","expiresDate":1512104400000,"createdDate":597042000000},"mail_provider":["Mail Example"],"hostname":%q,"host_provider":["Host Example"],"computed":{"company_name":"Example Inc"},"alexa_rank":352}`, name))
		}
	}
	meta := ""
	if form != "domain" {
		meta = fmt.Sprintf(`,"meta":{"total_pages":%d,"query":"","page":%d,"max_page":100}`, pagesFor(total, 100), page)
	}
	return keyedReply{200, fmt.Sprintf(`{"records":[%s],"record_count":%d%s}`, strings.Join(list, ","), total, meta)}
}

func TestSecurityTrailsCompanyScan(t *testing.T) {
	ctx := companyTestDB(t)
	run := func(settings map[string]any) keyedScanRun {
		t.Helper()
		return keyedScan(t, ctx, "SecurityTrails", "securitytrails_company_scans", `{"api_key":"test-key"}`, settings, ExecuteSecurityTrailsCompanyScan)
	}

	for _, form := range []string{"domain", "hostname"} {
		seen := fakeKeyedAPI(t, &securityTrailsAPIBase, func(n int, _ keyedRequest) keyedReply {
			return securityTrailsPage(form, n, min(100, 240-100*(n-1)), 240)
		})
		got := run(nil)
		got.expect(t, "240 domains in the form with "+form, "success", "", 240)
		if got.Meta["pages_total"] != 3 || len(*seen) != 3 {
			t.Errorf("%s: %v after %d requests", form, got.Meta, len(*seen))
		}
		if first := (*seen)[0]; first != (keyedRequest{"POST", "/v1/domains/list", "", "test-key", `{"filter":{"whois_organization":"Example Inc"}}`}) {
			t.Errorf("first request %+v", first)
		}
		if (*seen)[2].Query != "page=3" {
			t.Errorf("the last page was asked for with %q", (*seen)[2].Query)
		}
	}

	fakeKeyedAPI(t, &securityTrailsAPIBase, func(n int, _ keyedRequest) keyedReply { return securityTrailsPage("domain", n, 100, 1240) })
	run(nil).expect(t, "a large company", "success", "Read 500 of 1,240 domains (5 of 13 pages).", 500)
	run(map[string]any{"maxPages": 2, "fetchAllPages": false, "requestMethod": "GET"}).expect(t, "two pages and options that are gone", "success", "Read 200 of 1,240 domains (2 of 13 pages).", 200)

	for _, c := range []struct {
		what  string
		reply keyedReply
		want  string
	}{
		{"a wrong key", keyedReply{401, `{"message":"Invalid API key"}`}, "SecurityTrails rejected the API key (401)."},
		{"a plan without the search", keyedReply{403, `{"message":"This feature is not available for your subscription package."}`}, "Your SecurityTrails plan does not allow this search (403)."},
		{"a rate limit", keyedReply{429, `{"message":"API rate limit exceeded"}`}, "SecurityTrails refused more requests (429)."},
		{"a name it refuses", keyedReply{400, `{"message":"values contain invalid characters"}`}, "SecurityTrails did not accept the search (400)."},
		{"a web page", keyedReply{200, `<html>`}, "SecurityTrails sent an answer that is not a list of results."},
		{"an unknown company", keyedReply{200, `{"records":[],"record_count":0}`}, `SecurityTrails found nothing for "Example Inc".`},
	} {
		fakeKeyedAPI(t, &securityTrailsAPIBase, always(c.reply.status, c.reply.body))
		run(nil).expect(t, c.what, "error", c.want, 0)
	}
}

func TestSecurityTrailsKeepsNoDateWithoutOne(t *testing.T) {
	var answer securityTrailsResponse
	if err := json.Unmarshal([]byte(securityTrailsPage("domain", 1, 1, 1).body), &answer); err != nil {
		t.Fatal(err)
	}
	stored, _ := json.Marshal(securityTrailsStored(securityTrailsCompanyPlan{}, answer.records()))
	want := `[{"alexa_rank":0,"host_provider":["Host Example"],"hostname":"p1r0.test","mail_provider":"Mail Example","whois":{"created_date":null,"expires_date":null,"registrar":""}}]`
	if string(stored) != want {
		t.Errorf("stored %s\nwant   %s", stored, want)
	}
}

func shodanPage(prefix string, matches, total int) keyedReply {
	var list []string
	for i := range matches {
		list = append(list, fmt.Sprintf(`{"ip":3221225985,"hostnames":["www.%s%d.test"]}`, prefix, i))
	}
	return keyedReply{200, fmt.Sprintf(`{"matches":[%s],"total":%d}`, strings.Join(list, ","), total)}
}

func TestShodanCompanyScan(t *testing.T) {
	ctx := companyTestDB(t)
	run := func(settings map[string]any) keyedScanRun {
		t.Helper()
		if settings == nil {
			settings = map[string]any{}
		}
		settings["perQueryDelaySeconds"] = 0
		return keyedScan(t, ctx, "Shodan", "shodan_company_scans", `{"api_key":"test-key"}`, settings, ExecuteShodanCompanyScan)
	}

	// The organization search has 1,240 results, the three others have one each.
	seen := fakeKeyedAPI(t, &shodanAPIBase, func(n int, r keyedRequest) keyedReply {
		if strings.Contains(r.Query, "query=org%3A") {
			return shodanPage(fmt.Sprintf("p%dr", n), 100, 1240)
		}
		return shodanPage("one", 1, 1)
	})
	got := run(nil)
	got.expect(t, "a large company", "success", "Read 503 of 1,243 results (8 of 16 pages). To see more, raise the number of pages", 501)
	if len(*seen) != 8 || !strings.HasSuffix((*seen)[7].Query, "&page=5") {
		t.Errorf("%d requests, the last one %+v", len(*seen), (*seen)[len(*seen)-1])
	}

	// After three searches the allowance is used up. What was paid for is kept.
	limited := func(n int, _ keyedRequest) keyedReply {
		if n > 3 {
			return keyedReply{401, `{"error":"Insufficient query credits, please upgrade your API plan or wait for the monthly limit to reset"}`}
		}
		return shodanPage(fmt.Sprintf("s%d", n), 1, 1)
	}
	fakeKeyedAPI(t, &shodanAPIBase, limited)
	run(nil).expect(t, "a limit in the middle", "success", "1 of 4 searches are missing. Shodan refused more requests (401).", 3)
	fakeKeyedAPI(t, &shodanAPIBase, limited)
	run(map[string]any{"treatRateLimitAsError": true}).expect(t, "a limit that has to be an error", "error", "Shodan refused more requests (401).", 0)

	fakeKeyedAPI(t, &shodanAPIBase, func(n int, _ keyedRequest) keyedReply {
		if n == 2 {
			return keyedReply{502, `<html>Bad Gateway</html>`}
		}
		return shodanPage(fmt.Sprintf("s%d", n), 1, 1)
	})
	run(nil).expect(t, "one failed search", "success", "1 of 4 searches are missing. Shodan has a problem of its own (502).", 3)

	for _, c := range []struct {
		what     string
		reply    keyedReply
		want     string
		requests int
	}{
		{"a wrong key", keyedReply{401, `{"error":"Invalid API key"}`}, "Shodan rejected the API key (401).", 1},
		{"the web page of a refusal", keyedReply{401, `<html>401 Authorization Required</html>`}, "Shodan rejected the API key (401).", 1},
		{"a free plan", keyedReply{401, `{"error":"Requires membership or higher to access"}`}, "Your Shodan plan does not allow this search (401).", 1},
		{"a refused search", keyedReply{403, `<html>403 Forbidden</html>`}, "Your Shodan plan does not allow this search (403).", 1},
		{"a rate limit", keyedReply{429, `{"error":"Rate limit reached"}`}, "Shodan refused more requests (429).", 1},
		{"a broken service", keyedReply{500, `{"error":"key test-key failed"}`}, `Shodan has a problem of its own (500). Try again later. Shodan says: "key *** failed".`, 4},
		{"an unknown company", keyedReply{200, `{"matches":[],"total":0}`}, `Shodan found nothing for "Example Inc".`, 4},
		{"results without a name", keyedReply{200, `{"matches":[{"hostnames":[]}],"total":1}`}, `Shodan has 4 results for "Example Inc", but no domain in them was kept.`, 4},
	} {
		seen := fakeKeyedAPI(t, &shodanAPIBase, always(c.reply.status, c.reply.body))
		run(nil).expect(t, c.what, "error", c.want, 0)
		if len(*seen) != c.requests {
			t.Errorf("%s: %d requests, want %d", c.what, len(*seen), c.requests)
		}
	}
}

// The address of a Shodan search holds the key, and the error of the HTTP client holds the address.
func TestKeyedErrorsNeverHoldTheKey(t *testing.T) {
	prev := shodanAPIBase
	shodanAPIBase = "http://127.0.0.1:1"
	defer func() { shodanAPIBase = prev }()
	plan := shodanCompanyPlanFor("Example Inc", map[string]any{"perQueryDelaySeconds": 0.0})
	_, _, err := searchShodanForCompany(t.Context(), "Example Inc", "test-key", plan)
	if err == nil || !strings.HasPrefix(err.Error(), "Shodan could not be reached. Check the internet connection") || strings.Contains(err.Error(), "test-key") {
		t.Errorf("without a connection: %v", err)
	}
}

func TestGitHubTokenCheck(t *testing.T) {
	limits := func(remaining int) string {
		return fmt.Sprintf(`{"resources":{"core":{"limit":5000,"remaining":4999},"code_search":{"limit":10,"used":0,"remaining":%d,"reset":1691591091}}}`, remaining)
	}
	for _, c := range []struct {
		reply keyedReply
		want  string
	}{
		{keyedReply{200, limits(10)}, ""},
		{keyedReply{200, `{"resources":{}}`}, ""},
		{keyedReply{200, limits(0)}, "GitHub allows only a few code searches each minute, and they are used up."},
		{keyedReply{401, `{"message":"Bad credentials","status":"401"}`}, "GitHub rejected the token (401)."},
		{keyedReply{403, `{"message":"You have exceeded a secondary rate limit"}`}, "GitHub refused more requests (403)."},
		{keyedReply{403, `{"message":"Resource not accessible by personal access token"}`}, "This GitHub token may not search code (403)."},
	} {
		seen := fakeKeyedAPI(t, &gitHubAPIBase, always(c.reply.status, c.reply.body))
		err := checkGitHubToken(t.Context(), "test-token")
		if (c.want == "") != (err == nil) || (err != nil && !strings.HasPrefix(err.Error(), c.want)) {
			t.Errorf("%d %s: %v, want %q", c.reply.status, c.reply.body, err, c.want)
		}
		if got := (*seen)[0]; got.Path != "/rate_limit" || got.Auth != "Bearer test-token" {
			t.Errorf("request %+v", got)
		}
	}
}

func TestGitHubFilesFoundAsksWhatTheScriptAsked(t *testing.T) {
	for _, c := range []struct {
		settings map[string]any
		root     string
		want     string
	}{
		{nil, "", `per_page=1&q=%22exampleinc.%22`},
		{map[string]any{"searchSeedMode": "rootDomainFromScope"}, "www.example.co.uk", `per_page=1&q=%22example.co.uk%22`},
		{map[string]any{"searchSeedMode": "rootDomainFromScope", "extendedNameMatch": true}, "example.test", `per_page=1&q=%22example%22`},
	} {
		seen := fakeKeyedAPI(t, &gitHubAPIBase, always(200, `{"total_count":12,"incomplete_results":false,"items":[]}`))
		n, err := gitHubFilesFound(t.Context(), "test-token", githubReconPlanFor("Example Inc", c.root, c.settings))
		if n != 12 || err != nil || (*seen)[0].Path != "/search/code" || (*seen)[0].Query != c.want {
			t.Errorf("%v: %d, %v after %+v; want the query %s", c.settings, n, err, *seen, c.want)
		}
	}
}

func TestGitHubReconScan(t *testing.T) {
	ctx := companyTestDB(t)
	run := func(output string, settings map[string]any, search keyedReply) keyedScanRun {
		t.Helper()
		fakeKeyedAPI(t, &gitHubAPIBase, func(_ int, r keyedRequest) keyedReply {
			if r.Path == "/rate_limit" {
				return keyedReply{200, `{"resources":{"code_search":{"limit":10,"remaining":10}}}`}
			}
			return search
		})
		useFakeDocker(t, output, 0)
		return keyedScan(t, ctx, "GitHub", "github_recon_scans", `{"api_key":"test-token"}`, settings, ExecuteGitHubReconScan)
	}
	const nothing = "Up 2 minutes\n" // The stand-in also answers whether the container runs.
	files := func(n int) keyedReply { return keyedReply{200, fmt.Sprintf(`{"total_count":%d,"items":[]}`, n)} }

	run("https://api.example.test/v1\nhttps://example.test/\n", nil, keyedReply{500, ""}).expect(t, "a script with results", "success", "", 2)
	run(nothing, nil, files(0)).expect(t, "a company without public code", "error", `GitHub found nothing for "Example Inc".`, 0)
	run(nothing, nil, files(7)).expect(t, "files without a domain", "error", `GitHub has 7 files for "Example Inc", but no domain in them was kept.`, 0)
	run(nothing, map[string]any{"failOnZeroDomains": false}, files(0)).expect(t, "an empty result that was expected", "success", "", 0)
	run(nothing, map[string]any{"failOnZeroDomains": false}, keyedReply{403, `{"message":"API rate limit exceeded for user ID 1."}`}).expect(t, "a script that GitHub refused", "error", "GitHub refused more requests (403).", 0)
}

// An empty scan replaces the results of the one before it, so it only counts as a success when somebody
// asked for that.
func TestKeyedScanOutcome(t *testing.T) {
	refused := errors.New("refused")
	for _, c := range []struct {
		found        int
		reading      keyedReading
		stopped      error
		emptyIsError bool
		status, text string
	}{
		{3, keyedReading{Read: 3, Total: 3}, nil, true, "success", ""},
		{3, keyedReading{Read: 3, Total: 3}, refused, true, "success", "refused"},
		{3, keyedReading{Read: 319, Total: 321, Pages: 7, TotalPages: 7}, nil, true, "success", ""},
		{3, keyedReading{Read: 300, Total: 321, Pages: 3, TotalPages: 4}, nil, true, "success", "Read 300 of 321 files (3 of 4 pages). To see more, raise the number of pages in the settings of this tool. Every page counts against your allowance."},
		{0, keyedReading{}, refused, false, "error", "refused"},
		{0, keyedReading{}, nil, true, "error", `GitHub found nothing for "Example Inc". Choose another search term in the settings of this tool.`},
		{0, keyedReading{Read: 1200, Total: 1200}, nil, true, "error", `GitHub has 1,200 files for "Example Inc", but no domain in them was kept. Check the settings of this tool.`},
		{0, keyedReading{}, nil, false, "success", ""},
	} {
		status, result, text := keyedScanOutcome(gitHubService, "Example Inc", []string{}, c.found, c.reading, c.stopped, c.emptyIsError)
		if status != c.status || text != c.text || (result != "") != (status == "success") {
			t.Errorf("%+v: %s, %q, %q", c, status, result, text)
		}
	}
}
