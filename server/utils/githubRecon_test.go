package utils

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func fakeGitHub(t *testing.T, status int) *[]string {
	t.Helper()
	seen := &[]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.URL.Path+" "+r.Header.Get("Authorization"))
		w.WriteHeader(status)
	}))
	prev := gitHubAPIBase
	gitHubAPIBase = server.URL
	t.Cleanup(func() {
		gitHubAPIBase = prev
		server.Close()
	})
	return seen
}

func TestGitHubRejectsTokenOnlyOn401(t *testing.T) {
	for status, want := range map[int]bool{200: false, 401: true, 403: false, 429: false, 500: false} {
		seen := fakeGitHub(t, status)
		got, err := gitHubRejectsToken(t.Context(), "test-token")
		if err != nil || got != want {
			t.Errorf("HTTP %d: rejected = %v, %v; want %v", status, got, err, want)
		}
		assertStrings(t, *seen, []string{"/user Bearer test-token"}, "requests")
	}
	gitHubAPIBase = "http://127.0.0.1:1"
	if rejected, err := gitHubRejectsToken(t.Context(), "test-token"); rejected || err == nil {
		t.Errorf("no answer: rejected = %v, %v", rejected, err)
	}
}

func TestGitHubReconSaysWhyItFailed(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	run := func() string {
		t.Helper()
		scan := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO github_recon_scans (scan_id, scope_target_id, company_name, status) VALUES ($1, $2, 'Example', 'pending')`, scan, target)
		ExecuteGitHubReconScan(scan, "Example")
		return strings.Join(companyColumn(t, ctx, `SELECT status || ': ' || COALESCE(error, '') FROM github_recon_scans WHERE scan_id = $1`, scan), "")
	}

	if got := run(); got != "error: No GitHub API key found. Add one in Settings, API keys." {
		t.Errorf("without a key: %q", got)
	}

	fakeGitHub(t, http.StatusUnauthorized)
	keyID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO api_keys (id, tool_name, api_key_name, api_key_value) VALUES ($1, 'GitHub', $2, '{"api_key":"test-token"}')`, keyID, "test "+keyID[:8])
	t.Cleanup(func() { dbPool.Exec(ctx, `DELETE FROM api_keys WHERE id = $1`, keyID) })
	if got := run(); !strings.HasPrefix(got, "error: GitHub rejected the token.") {
		t.Errorf("with a rejected token: %q", got)
	}
}

func TestCompanyScansUseTheSelectedKey(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	seen := fakeGitHub(t, http.StatusUnauthorized)
	addKey := func(value string) string {
		t.Helper()
		id := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO api_keys (id, tool_name, api_key_name, api_key_value, created_at) VALUES ($1, 'GitHub', $1::uuid::text, $2, clock_timestamp())`,
			id, `{"api_key":"`+value+`"}`)
		t.Cleanup(func() { dbPool.Exec(ctx, `DELETE FROM api_keys WHERE id = $1`, id) })
		return id
	}
	tokenOfNextScan := func() string {
		t.Helper()
		*seen = nil
		scan := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO github_recon_scans (scan_id, scope_target_id, company_name, status) VALUES ($1, $2, 'Example', 'pending')`, scan, target)
		ExecuteGitHubReconScan(scan, "Example")
		return strings.TrimPrefix(strings.Join(*seen, ", "), "/user Bearer ")
	}
	choose := func(id string) int {
		t.Helper()
		req := mux.SetURLVars(httptest.NewRequest(http.MethodPut, "/api/api-keys/"+id+"/select", nil), map[string]string{"id": id})
		rec := httptest.NewRecorder()
		SelectAPIKey(rec, req)
		return rec.Code
	}

	first, second := addKey("first"), addKey("second")
	if got := tokenOfNextScan(); got != "second" {
		t.Errorf("without a choice the scan used %q, want the newest key", got)
	}
	for _, c := range []struct{ id, want string }{{first, "first"}, {second, "second"}, {first, "first"}} {
		if code := choose(c.id); code != http.StatusOK {
			t.Fatalf("choosing the %s key answered %d", c.want, code)
		}
		if got := tokenOfNextScan(); got != c.want {
			t.Errorf("after choosing the %s key the scan used %q", c.want, got)
		}
	}
	companyMustExec(t, ctx, `DELETE FROM api_keys WHERE id = $1`, first)
	if got := tokenOfNextScan(); got != "second" {
		t.Errorf("after the chosen key was deleted the scan used %q, want the one that is left", got)
	}
	if code := choose(first); code != http.StatusNotFound {
		t.Errorf("choosing a deleted key answered %d, want 404", code)
	}
}

func TestLoadToolAPIKeyNeedsEveryValue(t *testing.T) {
	ctx := companyTestDB(t)
	id := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO api_keys (id, tool_name, api_key_name, api_key_value, is_selected) VALUES ($1, 'Censys', $1::uuid::text, '{"app_id":"app","app_secret":""}', TRUE)`, id)
	t.Cleanup(func() { dbPool.Exec(ctx, `DELETE FROM api_keys WHERE id = $1`, id) })
	if _, err := loadToolAPIKey(ctx, "Censys"); err == nil || !strings.Contains(err.Error(), "Censys API key is empty") {
		t.Errorf("without a secret: %v", err)
	}
	companyMustExec(t, ctx, `UPDATE api_keys SET api_key_value = '{"app_id":"app","app_secret":"secret"}' WHERE id = $1`, id)
	if key, err := loadToolAPIKey(ctx, "Censys"); err != nil || key.AppID != "app" || key.AppSecret != "secret" {
		t.Errorf("with both values: %+v, %v", key, err)
	}
}
