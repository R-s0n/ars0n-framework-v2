package utils

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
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

	if got := run(); got != "error: No GitHub API key configured" {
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
