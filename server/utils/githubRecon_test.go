package utils

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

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

	fakeKeyedAPI(t, &gitHubAPIBase, always(http.StatusUnauthorized, `{"message":"Bad credentials"}`))
	keyID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO api_keys (id, tool_name, api_key_name, api_key_value) VALUES ($1, 'GitHub', $2, '{"api_key":"test-token"}')`, keyID, "test "+keyID[:8])
	t.Cleanup(func() { dbPool.Exec(ctx, `DELETE FROM api_keys WHERE id = $1`, keyID) })
	if got := run(); !strings.HasPrefix(got, "error: GitHub rejected the token (401).") {
		t.Errorf("with a rejected token: %q", got)
	}
}

func TestCompanyScansUseTheSelectedKey(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	seen := fakeKeyedAPI(t, &gitHubAPIBase, always(http.StatusUnauthorized, `{"message":"Bad credentials"}`))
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
		if len(*seen) != 1 {
			t.Fatalf("GitHub was asked %d times", len(*seen))
		}
		return strings.TrimPrefix((*seen)[0].Auth, "Bearer ")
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
	companyMustExec(t, ctx, `INSERT INTO api_keys (id, tool_name, api_key_name, api_key_value, is_selected) VALUES ($1, 'Censys', $1::uuid::text, '{}', TRUE)`, id)
	t.Cleanup(func() { dbPool.Exec(ctx, `DELETE FROM api_keys WHERE id = $1`, id) })
	for value, want := range map[string]string{
		`{"api_key":" ","organization_id":"org"}`:       "Censys API key is empty",
		`{"api_key":"token","organization_id":""}`:      "no organization ID",
		`{"app_id":"app","app_secret":"secret"}`:        "no longer accepts an App ID and secret",
		`{"api_key":" token ","organization_id":"org"}`: "",
	} {
		companyMustExec(t, ctx, `UPDATE api_keys SET api_key_value = $2 WHERE id = $1`, id, value)
		key, err := loadToolAPIKey(ctx, "Censys")
		if want == "" {
			if err != nil || key.APIKey != "token" || key.OrganizationID != "org" {
				t.Errorf("with both values: %+v, %v", key, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", value, err, want)
		}
		if ToolKeyUsable(ctx, "Censys") != (want == "") {
			t.Errorf("%s: usable = %v", value, want != "")
		}
	}
}
