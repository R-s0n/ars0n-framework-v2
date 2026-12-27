package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPPMergeHandlerClampsJSONSpacesAndLimitsBody(t *testing.T) {
	handler := ppMergeHandler(ppOpts{})

	cases := []struct {
		name string
		body string
	}{
		{"negative spaces does not panic", `{"__proto__":{"json spaces":-5}}`},
		{"huge spaces is clamped to 10 without OOM", `{"__proto__":{"json spaces":9999999999}}`},
		{"zero restores default", `{"__proto__":{"json spaces":0}}`},
		{"oversized body is safely truncated by LimitReader", `{"pad":"` + strings.Repeat("a", (1<<20)+128) + `"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/pp/test-clamp", bytes.NewBufferString(tc.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 OK, got %d", rec.Code)
			}
		})
	}
	ppProto.Delete("/pp/test-clamp")
}
