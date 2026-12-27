package utils

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The interface signs people out when it sees a 401, so a bad HackerOne key must never answer with one.
func TestHackerOneRefusalIsNotASignOut(t *testing.T) {
	previous := hackeroneHTTPClient
	defer func() { hackeroneHTTPClient = previous }()

	for upstream, want := range map[int]int{401: 502, 403: 502, 404: 404, 429: 429, 200: 200} {
		hackeroneHTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: upstream, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"data":[]}`))}, nil
		})}
		for _, tc := range []struct {
			handler http.HandlerFunc
			req     *http.Request
		}{
			{TestHackerOneAPIKey, httptest.NewRequest(http.MethodPost, "/api/hackerone/test-key", strings.NewReader(`{"api_key":"user:token"}`))},
			{GetHackerOneProgram, httptest.NewRequest(http.MethodGet, "/api/hackerone/program?handle=example", nil)},
			{ListHackerOnePrograms, httptest.NewRequest(http.MethodGet, "/api/hackerone/programs", nil)},
		} {
			tc.req.Header.Set("X-HackerOne-API-Key", "user:token")
			rec := httptest.NewRecorder()
			tc.handler(rec, tc.req)
			if rec.Code != want {
				t.Errorf("%s with HackerOne answering %d: HTTP %d, want %d", tc.req.URL.Path, upstream, rec.Code, want)
			}
		}
	}

	// What people read names the real problem, and Slowburn needs HackerOne's own status and wait.
	for _, tc := range []struct {
		upstream   int
		body, want string
	}{
		{401, `{}`, "did not accept this API key"},
		{429, `{}`, "too many requests"},
		{500, `{}`, "has a problem right now"},
		{200, `<html>Sign in</html>`, "did not come from the HackerOne API"},
		{200, `{}`, "did not come from the HackerOne API"},
		{200, `{"data":[]}`, `"success":true`},
	} {
		hackeroneHTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: tc.upstream, Header: http.Header{"Retry-After": {"90"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		rec := httptest.NewRecorder()
		TestHackerOneAPIKey(rec, httptest.NewRequest(http.MethodPost, "/api/hackerone/test-key", strings.NewReader(`{"api_key":"user:token"}`)))
		if !strings.Contains(rec.Body.String(), tc.want) || (tc.upstream != 200 && (rec.Header().Get("Retry-After") != "90" ||
			!strings.Contains(rec.Body.String(), fmt.Sprintf(`"hackerone_status":%d`, tc.upstream)))) {
			t.Errorf("HackerOne answering %d %s: %d %s", tc.upstream, tc.body, rec.Code, rec.Body.String())
		}
	}

	for _, handler := range []http.HandlerFunc{GetHackerOneProgram, ListHackerOnePrograms} {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, "/api/hackerone/programs?handle=example", nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("without a key: HTTP %d, want 400", rec.Code)
		}
	}
}
