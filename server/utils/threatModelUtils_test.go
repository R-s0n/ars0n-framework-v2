package utils

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

// A threat in any other category was saved, counted on the card and shown in no tab of the window.
func TestAThreatNeedsACategoryThatTheWindowShows(t *testing.T) {
	handlers := map[string]http.HandlerFunc{"create": CreateThreatModel, "update": UpdateThreatModel}
	for name, handler := range handlers {
		body := `{"category":"Information Disclosure","url":"https://example.com/"}`
		r := mux.SetURLVars(httptest.NewRequest("POST", "/", strings.NewReader(body)), map[string]string{"id": "x", "scopeTargetId": "x"})
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "information_disclosure") {
			t.Errorf("%s answered %d %q, want 400 with the names that work", name, w.Code, w.Body.String())
		}
	}
	for category := range threatCodePrefixes {
		if problem := threatCategoryProblem(category); problem != "" {
			t.Errorf("%s was refused: %s", category, problem)
		}
	}
}
