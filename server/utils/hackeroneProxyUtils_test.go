package utils

import (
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
			return &http.Response{StatusCode: upstream, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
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

	for _, handler := range []http.HandlerFunc{GetHackerOneProgram, ListHackerOnePrograms} {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, "/api/hackerone/programs?handle=example", nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("without a key: HTTP %d, want 400", rec.Code)
		}
	}
}
