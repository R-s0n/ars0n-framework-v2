package utils

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

// scopeFamily makes a Company, a Wildcard below it and a URL target below that.
func scopeFamily(t *testing.T, ctx context.Context) (company, wildcard, page string) {
	t.Helper()
	make := func(kind, name, parent string) string {
		id := urlFlowTarget(t, ctx, name)
		if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET type = $2, parent_id = NULLIF($3, '')::uuid WHERE id = $1`, id, kind, parent); err != nil {
			t.Fatal(err)
		}
		return id
	}
	company = make("Company", "Example", "")
	wildcard = make("Wildcard", "*.example.test", company)
	return company, wildcard, make("URL", "https://app.example.test/shop", wildcard)
}

func TestRulesReachTheTargetsBelow(t *testing.T) {
	ctx := triageTestDB(t)
	company, wildcard, page := scopeFamily(t, ctx)
	testExec(t, ctx, `UPDATE scope_targets SET whole_domain = TRUE WHERE id = $1`, page)
	saveRules(t, ctx, company, "!cdn.example.test", "!/logout")
	saveRules(t, ctx, wildcard, "!app.example.test/admin")

	for address, want := range map[string][3]bool{ // Company, Wildcard, URL
		"https://app.example.test/":            {true, true, true},
		"https://api.example.test/":            {true, true, true},
		"https://cdn.example.test/a.js":        {false, false, false},
		"https://app.example.test/x/../logout": {false, false, false},
		"https://app.example.test/%61dmin/1":   {true, false, false},
		"https://app.example.test/adminer":     {true, true, true},
		"https://elsewhere.test/":              {true, false, false},
	} {
		for i, id := range []string{company, wildcard, page} {
			if got := LoadScanScope(id).AllowsURL(address); got != want[i] {
				t.Errorf("%s on target %d: in scope %v, want %v", address, i, got, want[i])
			}
		}
	}
	if why := LoadScanScope(page).WhyNot("https://cdn.example.test/"); !strings.Contains(why, "Company target Example") {
		t.Errorf("the reason does not say where the rule is: %s", why)
	}

	// The editor shows them too, apart from the target's own.
	rec := httptest.NewRecorder()
	GetScopeRules(rec, mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/", nil), map[string]string{"scope_target_id": page}))
	var got struct {
		Rules     []scopeRuleDTO `json:"rules"`
		Inherited []scopeRuleDTO `json:"inherited_rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Rules) != 0 || len(got.Inherited) != 3 {
		t.Errorf("own %v, inherited %v (%v)", got.Rules, got.Inherited, err)
	}

	// A rule of the target below cannot open what one above shuts.
	saveRules(t, ctx, page, "cdn.example.test", "app.example.test")
	if scope := LoadScanScope(page); scope.AllowsURL("https://cdn.example.test/") || !scope.AllowsURL("https://app.example.test/") {
		t.Error("an allow rule on the URL target opened a host that its Company denies")
	}
}

func TestAHostSwitchedOffByHandStaysOff(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test")
	testExec(t, ctx, `UPDATE scope_targets SET whole_domain = TRUE WHERE id = $1`, target)
	testExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'cdn.example.test', false)`, target)
	if scope := LoadScanScope(target); scope.AllowsURL("https://cdn.example.test/") || !scope.AllowsURL("https://api.example.test/") {
		t.Error("a host that was switched off in the host list is still in scope")
	}
}

func TestARuleThatShutsOutTheTargetNeedsAConfirmation(t *testing.T) {
	ctx := triageTestDB(t)
	_, wildcard, page := scopeFamily(t, ctx)
	post := func(handler http.HandlerFunc, vars map[string]string, body map[string]any) (int, string) {
		raw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		handler(rec, mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(raw))), vars))
		return rec.Code, rec.Body.String()
	}
	echo := regexp.MustCompile(`confirm_wide exactly as "([^"]+)"`)

	for _, c := range []struct {
		target, typed string
		asks          bool
	}{
		{page, "!app.example.test", true},
		{page, "!https://app.example.test/shop", true},
		{page, "!/", false}, // refused as a rule
		{page, "api.example.test", true},
		{wildcard, "!example.test", true},
		{wildcard, "!app.example.test", true}, // the URL target below it
		{page, "!https://app.example.test/shop/logout", false},
		{page, "!cdn.example.test", false},
		{wildcard, "!/logout", false},
		{wildcard, "!=example.test", false},
	} {
		body := map[string]any{"scope_target_id": c.target, "typed": c.typed}
		code, answer := post(CreateScopeRule, nil, body)
		if (code == http.StatusPreconditionRequired) != c.asks {
			t.Errorf("%s: %d %s, want a question: %v", c.typed, code, answer, c.asks)
		}
		if !c.asks || code != http.StatusPreconditionRequired {
			continue
		}
		_, preview := post(PreviewScopeRule, nil, body)
		if !strings.Contains(preview, "targets_out_of_scope") {
			t.Errorf("%s: the preview does not warn: %s", c.typed, preview)
		}
		body["confirm_wide"] = "something else"
		if code, _ := post(CreateScopeRule, nil, body); code != http.StatusPreconditionRequired {
			t.Errorf("%s: any confirmation is taken", c.typed)
		}
		body["confirm_wide"] = echo.FindStringSubmatch(answer)[1]
		code, answer = post(CreateScopeRule, nil, body)
		var rule scopeRuleDTO
		if json.Unmarshal([]byte(answer), &rule); code != http.StatusCreated || rule.ID == "" {
			t.Errorf("%s: confirmed, and still %d %s", c.typed, code, answer)
			continue
		}
		// Switching it off and on again asks as well.
		vars := map[string]string{"rule_id": rule.ID}
		if code, _ := post(SetScopeRuleEnabled, vars, map[string]any{"enabled": false}); code != http.StatusOK {
			t.Errorf("%s: could not be switched off: %d", c.typed, code)
		}
		if code, _ := post(SetScopeRuleEnabled, vars, map[string]any{"enabled": true}); code != http.StatusPreconditionRequired {
			t.Errorf("%s: was switched on without a question: %d", c.typed, code)
		}
	}
}

func TestActiveFlowDetectionStoresThePath(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test")
	var session string
	if err := dbPool.QueryRow(ctx, `INSERT INTO manual_crawl_sessions (scope_target_id, target_url, status) VALUES ($1, 'https://app.example.test', 'completed') RETURNING id::text`, target).Scan(&session); err != nil {
		t.Fatal(err)
	}
	for url, want := range map[string]string{"https://app.example.test/api/items?page=2": "/api/items", "https://app.example.test": "/"} {
		testExec(t, ctx, `DELETE FROM manual_crawl_captures WHERE scope_target_id = $1`, target)
		writeFlowDetectionCapture(target, session, "app.example.test", url, "GET", "", "", nil, ScanResponse{Status: 200}, nil, "", time.Now(), true)
		var endpoint string
		if err := dbPool.QueryRow(ctx, `SELECT endpoint FROM manual_crawl_captures WHERE scope_target_id = $1`, target).Scan(&endpoint); err != nil || endpoint != want {
			t.Errorf("%s is stored as endpoint %q (%v), so it counts twice next to a recorded %s", url, endpoint, err, want)
		}
	}
}
