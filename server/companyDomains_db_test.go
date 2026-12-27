package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

func TestManualCompanyDomainsAreCheckedAndTrimmed(t *testing.T) {
	ctx := openToolScanTestDB(t)
	target := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1, 'Company', 'Passive', $2, FALSE)`,
		target, "Example "+target[:8]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, target) })

	consolidated := func() int {
		t.Helper()
		var n int
		if err := dbPool.QueryRow(ctx, `SELECT count(*) FROM consolidated_company_domains WHERE scope_target_id = $1`, target).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	for name, h := range map[string]struct {
		create http.HandlerFunc
		remove http.HandlerFunc
	}{
		"google_dorking": {createGoogleDorkingDomain, deleteGoogleDorkingDomain},
		"reverse_whois":  {createReverseWhoisDomain, deleteReverseWhoisDomain},
	} {
		add := func(domain string) (int, map[string]any) {
			body := fmt.Sprintf(`{"scope_target_id":%q,"domain":%q}`, target, domain)
			w := httptest.NewRecorder()
			h.create(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
			var answer map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
				t.Fatalf("%s: %q did not answer with JSON: %s", name, domain, w.Body)
			}
			return w.Code, answer
		}
		for _, bad := range []string{"not a domain", "co.uk", "192.168.1.1"} {
			if code, answer := add(bad); code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(answer["message"]), "example.") {
				t.Errorf("%s: adding %q answered %d %v", name, bad, code, answer)
			}
		}
		code, answer := add("https://www.Example.test/path")
		if code != http.StatusCreated || answer["domain"] != "www.example.test" {
			t.Fatalf("%s: a pasted URL answered %d %v", name, code, answer)
		}
		if code, _ := add("*.www.example.test"); code != http.StatusConflict {
			t.Errorf("%s: the same domain again answered %d", name, code)
		}

		if _, err := utils.ConsolidateCompanyDomains(target); err != nil || consolidated() != 1 {
			t.Fatalf("%s: consolidate: %v, %d domains", name, err, consolidated())
		}
		w := httptest.NewRecorder()
		h.remove(w, mux.SetURLVars(httptest.NewRequest(http.MethodDelete, "/", nil), map[string]string{"domain_id": fmt.Sprint(answer["id"])}))
		if w.Code != http.StatusOK || consolidated() != 0 {
			t.Errorf("%s: delete answered %d and left %d consolidated domains", name, w.Code, consolidated())
		}
	}
}
