package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

func TestScanStartMiddlewareRecordsOrigin(t *testing.T) {
	orig := recordScanStartFn
	defer func() { recordScanStartFn = orig }()

	type recorded struct {
		kind  string
		runID string
		info  StartInfo
	}
	var got []recorded
	recordScanStartFn = func(ctx context.Context, kind, runID string, info StartInfo) {
		got = append(got, recorded{kind: kind, runID: runID, info: info})
	}

	r := mux.NewRouter()
	r.Use(ScanStartMiddleware)
	r.HandleFunc("/katana-url/run", func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"scan_id": "11111111-1111-1111-1111-111111111111"})
	}).Methods("POST")
	r.HandleFunc("/httpx/run", func(w http.ResponseWriter, req *http.Request) {
		// Verify body is still readable by the downstream handler.
		var body map[string]interface{}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if body["fail"] == true {
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]string{"scan_id": "22222222-2222-2222-2222-222222222222"})
	}).Methods("POST")
	r.HandleFunc("/not-a-start", func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"scan_id": "33333333-3333-3333-3333-333333333333"})
	}).Methods("POST")

	// 1. MCP token request -> via = "mcp", token owner recorded.
	req1 := httptest.NewRequest("POST", "/katana-url/run", bytes.NewBufferString(`{"url":"https://example.com"}`))
	req1 = req1.WithContext(WithAuthUser(req1.Context(), &AuthUser{
		ID:              "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
		AuthMethod:      "token",
		TokenClientType: "mcp",
	}))
	rec1 := httptest.NewRecorder()
	r.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("MCP req status = %d, want 202", rec1.Code)
	}

	// 2. Session request with valid placement -> via = "browser", placement kept.
	req2 := httptest.NewRequest("POST", "/httpx/run", bytes.NewBufferString(`{"fqdn":"example.com","placement":"wildcard/consolidate-round-2"}`))
	req2 = req2.WithContext(WithAuthUser(req2.Context(), &AuthUser{
		ID:         "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		AuthMethod: "session",
	}))
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("session req status = %d, want 202", rec2.Code)
	}

	// 3. Invalid placement for httpx -> dropped to "".
	req3 := httptest.NewRequest("POST", "/httpx/run", bytes.NewBufferString(`{"fqdn":"example.com","placement":"url/xss"}`))
	req3 = req3.WithContext(WithAuthUser(req3.Context(), &AuthUser{
		ID:         "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		AuthMethod: "session",
	}))
	rec3 := httptest.NewRecorder()
	r.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusAccepted {
		t.Fatalf("invalid placement req status = %d, want 202", rec3.Code)
	}

	// 4. 4xx response -> records nothing.
	req4 := httptest.NewRequest("POST", "/httpx/run", bytes.NewBufferString(`{"fail":true}`))
	rec4 := httptest.NewRecorder()
	r.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusBadRequest {
		t.Fatalf("4xx req status = %d, want 400", rec4.Code)
	}

	// 5. Non-start route -> records nothing.
	req5 := httptest.NewRequest("POST", "/not-a-start", nil)
	rec5 := httptest.NewRecorder()
	r.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Fatalf("non-start req status = %d, want 200", rec5.Code)
	}

	if len(got) != 3 {
		t.Fatalf("recorded %d starts, want 3: %+v", len(got), got)
	}
	if got[0].kind != "katana_url" || got[0].info.Via != "mcp" || got[0].info.UserID != "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" {
		t.Errorf("got[0] = %+v, want katana_url via=mcp", got[0])
	}
	if got[1].kind != "httpx" || got[1].info.Via != "browser" || got[1].info.Placement != "wildcard/consolidate-round-2" {
		t.Errorf("got[1] = %+v, want httpx via=browser placement=wildcard/consolidate-round-2", got[1])
	}
	if got[2].kind != "httpx" || got[2].info.Placement != "" {
		t.Errorf("got[2] = %+v, want invalid placement dropped", got[2])
	}
}

func TestAutoScanWaiterEndsOnPartialAndAborted(t *testing.T) {
	terminal := []string{"success", "completed", "failed", "error", "cancelled", "partial", "aborted", "timeout"}
	for _, s := range terminal {
		if !isAutoScanStepFinished(s) {
			t.Errorf("isAutoScanStepFinished(%q) = false, want true", s)
		}
	}
	live := []string{"pending", "running", "processing", "queued", "starting", "cancelling", "paused", "unknown_word", ""}
	for _, s := range live {
		if isAutoScanStepFinished(s) {
			t.Errorf("isAutoScanStepFinished(%q) = true, want false", s)
		}
	}

	src, err := os.ReadFile("autoScanOrchestratorSteps.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if count := strings.Count(text, "isAutoScanStepFinished("); count < 3 {
		t.Errorf("expected isAutoScanStepFinished to be defined and called by both waitForScanRow and cewl (found %d occurrences)", count)
	}
}

// A start body larger than the placement peek must reach the handler whole: /cewl-wordlist/run carries
// its wordlist in the body.
func TestScanStartMiddlewareKeepsLargeBody(t *testing.T) {
	orig := recordScanStartFn
	defer func() { recordScanStartFn = orig }()
	recordScanStartFn = func(context.Context, string, string, StartInfo) {}

	payload := `{"wordlist":"` + strings.Repeat("a", 3<<20) + `"}`
	got := 0
	r := mux.NewRouter()
	r.Use(ScanStartMiddleware)
	r.HandleFunc("/httpx/run", func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		got = len(b)
		w.WriteHeader(http.StatusAccepted)
	}).Methods("POST")
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/httpx/run", strings.NewReader(payload)))
	if got != len(payload) {
		t.Fatalf("handler read %d of %d bytes", got, len(payload))
	}
}
