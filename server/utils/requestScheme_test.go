package utils

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// A replay always went over https, so on an http target it failed every time, and the failure then
// replaced the stored response with an empty one.
func TestAReplayUsesTheTargetsSchemeAndKeepsTheResponseWhenNothingAnswers(t *testing.T) {
	ctx := triageTestDB(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fresh answer"))
	}))
	defer server.Close()

	target, pattern := uuid.NewString(), uuid.NewString()
	raw := "GET /item?id=1 HTTP/1.1\r\nHost: " + strings.TrimPrefix(server.URL, "http://") + "\r\n\r\n"
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1,'URL','Passive',$2,FALSE)`,
			[]any{target, server.URL}},
		{`INSERT INTO authz_identity_patterns (id, scope_target_id, name, category, raw_request, response_status,
			response_body) VALUES ($1,$2,'p',$3,$4,200,'ORIGINAL')`,
			[]any{pattern, target, validAuthzCategoryForTest(t), raw}},
	} {
		if _, err := dbPool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { _, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, target) }()
	stored := func() (body string) {
		if err := dbPool.QueryRow(ctx, `SELECT response_body FROM authz_identity_patterns WHERE id = $1`,
			pattern).Scan(&body); err != nil {
			t.Fatal(err)
		}
		return body
	}

	if why, err := replayAuthzIdentityPattern(pattern); err != nil || why != "" || stored() != "fresh answer" {
		t.Errorf("replay: %q %v, stored %q", why, err, stored())
	}

	send := func() string {
		body, _ := json.Marshal(map[string]any{"raw_request": raw, "scope_target_id": target})
		w := httptest.NewRecorder()
		SendReplayRequest(w, httptest.NewRequest("POST", "/replay-request/send", bytes.NewReader(body)))
		return w.Body.String()
	}
	if got := send(); !strings.Contains(got, "fresh answer") {
		t.Errorf("a send that names only the target: %s", got)
	}

	server.Close()
	if why, err := replayAuthzIdentityPattern(pattern); err != nil || why == "" || stored() != "fresh answer" {
		t.Errorf("a replay nothing answered: %q %v, stored %q", why, err, stored())
	}
}

func validAuthzCategoryForTest(t *testing.T) string {
	t.Helper()
	for category := range validAuthzIdentityCategories {
		return category
	}
	t.Fatal("no category")
	return ""
}

// A step without a marker was shown as runnable with 0 requests, and ffuf then exited with status 1.
func TestAFuzzStepWithoutAMarkedPositionSaysSo(t *testing.T) {
	step := FuzzStep{RawRequest: "GET /FUZZ HTTP/1.1\nHost: shop.example.com\n\n", Scheme: "https"}
	out := RenderFuzzStep(t.Context(), step, nil, "/tmp/r", "/tmp/o")
	if !slices.ContainsFunc(out.Errors, func(e string) bool { return strings.Contains(e, "{{p01}}") }) {
		t.Errorf("nothing blocks the step: %v", out.Errors)
	}
}

func TestSavingAFuzzStepNamesThePositionsItCannotUse(t *testing.T) {
	ctx := triageTestDB(t)
	target := uuid.NewString()
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active)
		VALUES ($1,'URL','Passive','https://shop.example.com',FALSE)`, target); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, target) }()

	save := func(raw string, tokens ...string) map[string]any {
		positions := []map[string]string{}
		for _, token := range tokens {
			positions = append(positions, map[string]string{"token": token, "wordlist": "builtin-small"})
		}
		body, _ := json.Marshal(map[string]any{"raw_request": raw, "tool": "ffuf", "positions": positions})
		r := mux.SetURLVars(httptest.NewRequest("POST", "/", bytes.NewReader(body)),
			map[string]string{"scope_target_id": target})
		w := httptest.NewRecorder()
		CreateFuzzStep(w, r)
		var saved map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil || saved["id"] == nil {
			t.Fatalf("save: %d %s", w.Code, w.Body)
		}
		return saved
	}

	saved := save("GET /{{p01}} HTTP/1.1\nHost: shop.example.com\n\n", "p01")
	position := saved["positions"].([]any)[0].(map[string]any)
	if position["wordlist"] != "builtin-small" || saved["unused_positions"] != nil {
		t.Errorf("p01 without its braces lost its wordlist: %v", saved)
	}
	saved = save("GET /FUZZ HTTP/1.1\nHost: shop.example.com\n\n", "FUZZ")
	if warning, _ := saved["position_warning"].(string); !strings.Contains(warning, "FUZZ") {
		t.Errorf("a position that is not in the request vanished without a word: %v", saved)
	}
}
