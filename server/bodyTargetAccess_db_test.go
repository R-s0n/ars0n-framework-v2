package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

// bodyAccessFixture is a restricted target the outsider may not use, next to one of the outsider's
// own, with one record of each kind a body can name.
type bodyAccessFixture struct {
	toolScanFixture
	ownID, ownDomain            string
	privateWildcard             string
	privateURL, privateURLID    string
	session, recording          string
	threat, finding, ownFound   string
	capture, autoScan, portScan string
}

func seedBodyAccess(t *testing.T, ctx context.Context) bodyAccessFixture {
	t.Helper()
	f := bodyAccessFixture{
		toolScanFixture: seedToolScanFixture(t, ctx),
		ownID:           uuid.New().String(), privateWildcard: uuid.New().String(), privateURLID: uuid.New().String(),
		session: uuid.New().String(), recording: uuid.New().String(), threat: uuid.New().String(),
		finding: uuid.New().String(), ownFound: uuid.New().String(),
		capture: uuid.New().String(), autoScan: uuid.New().String(), portScan: uuid.New().String(),
	}
	f.ownDomain = "own-" + f.ownID + ".test"
	f.privateURL = "https://private-" + f.privateURLID + ".test"
	exec := func(sql string, args ...interface{}) {
		if _, err := dbPool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	target := `INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by, visibility) VALUES ($1, $2, 'Passive', $3, FALSE, $4, 'restricted')`
	exec(target, f.ownID, "Wildcard", "*."+f.ownDomain, f.outsider.ID)
	exec(target, f.privateWildcard, "Wildcard", "*.private-"+f.privateWildcard+".test", f.creator.ID)
	exec(target, f.privateURLID, "URL", f.privateURL, f.creator.ID)
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id IN ($1, $2, $3)`, f.ownID, f.privateWildcard, f.privateURLID)
	})
	exec(`INSERT INTO manual_crawl_sessions (id, scope_target_id, target_url, status) VALUES ($1, $2, 'https://private.test', 'active')`, f.session, f.restrictedID)
	exec(`INSERT INTO manual_crawl_captures (id, session_id, scope_target_id, url, endpoint, method) VALUES ($1, $2, $3, 'https://private.test', '/', 'GET')`, f.capture, f.session, f.restrictedID)
	exec(`INSERT INTO auto_scan_sessions (id, scope_target_id, config_snapshot) VALUES ($1, $2, '{}')`, f.autoScan, f.restrictedID)
	exec(`INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`, f.portScan, f.restrictedID)
	exec(`INSERT INTO auth_recordings (id, scope_target_id, name, category) VALUES ($1, $2, 'login', 'login')`, f.recording, f.restrictedID)
	exec(`INSERT INTO threat_model (id, scope_target_id, category, url) VALUES ($1, $2, 'Spoofing', 'https://private.test')`, f.threat, f.restrictedID)
	exec(`INSERT INTO fuzz_findings (id, scope_target_id, tool, finding_key) VALUES ($1, $2, 'ffuf', gen_random_uuid()::text)`, f.finding, f.restrictedID)
	exec(`INSERT INTO fuzz_findings (id, scope_target_id, tool, finding_key) VALUES ($1, $2, 'ffuf', gen_random_uuid()::text)`, f.ownFound, f.ownID)
	return f
}

// newBodyAccessRouter registers the real paths behind the real middleware with a handler that only
// echoes the body, so nothing here starts a scan.
func newBodyAccessRouter(paths ...string) *mux.Router {
	r := mux.NewRouter()
	r.Use(authAndRBACMiddleware)
	for _, p := range paths {
		r.HandleFunc(p, func(w http.ResponseWriter, req *http.Request) {
			w.WriteHeader(http.StatusTeapot)
			_, _ = io.Copy(w, req.Body)
		}).Methods(http.MethodPost)
	}
	return r
}

func postAs(r http.Handler, user *utils.AuthUser, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(body)))
	req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	req.Header.Set("X-CSRF-Token", user.CSRFToken)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestBodyTargetsAreAllChecked(t *testing.T) {
	ctx := openToolScanTestDB(t)
	f := seedBodyAccess(t, ctx)
	company := "restricted-" + f.restrictedID
	private := "private-" + f.privateWildcard + ".test"
	r := newBodyAccessRouter("/investigate/run", "/subfinder/run", "/amass-intel/run", "/katana-url/run", "/waf-probe/run",
		"/manual-crawl/capture", "/auth-recording/stop", "/threat-notes", "/fuzz/findings/triage", "/replay-request/send",
		"/api/reverse-whois-domains")

	for _, tc := range []struct {
		name, path, body string
		status           int
		code             string
	}{
		{"id", "/investigate/run", `{"scope_target_id":"` + f.restrictedID + `"}`, 403, "target_access_denied"},
		{"id in another case", "/investigate/run", `{"Scope_Target_ID":"` + f.restrictedID + `"}`, 403, "target_access_denied"},
		{"id with a long s", "/investigate/run", `{"\u017fcope_target_id":"` + f.restrictedID + `"}`, 403, "target_access_denied"},
		{"id in capitals", "/investigate/run", `{"scope_target_id":"` + strings.ToUpper(f.restrictedID) + `"}`, 403, "target_access_denied"},
		{"own id first, theirs second", "/investigate/run", `{"scope_target_id":"` + f.ownID + `","SCOPE_TARGET_ID":"` + f.restrictedID + `"}`, 403, "target_access_denied"},
		{"theirs, then null", "/investigate/run", `{"scope_target_id":"` + f.restrictedID + `","scope_target_id":null}`, 403, "target_access_denied"},
		{"object followed by more", "/investigate/run", `{"scope_target_id":"` + f.restrictedID + `"} trailing`, 403, "target_access_denied"},
		{"domain", "/subfinder/run", `{"fqdn":"` + private + `"}`, 403, "target_access_denied"},
		{"domain in another case", "/subfinder/run", `{"FQDN":"` + strings.ToUpper(private) + `"}`, 403, "target_access_denied"},
		{"own id with their domain", "/subfinder/run", `{"scope_target_id":"` + f.ownID + `","fqdn":"` + private + `"}`, 403, "target_access_denied"},
		{"company", "/amass-intel/run", `{"Company_Name":"` + company + `"}`, 403, "target_access_denied"},
		{"own id with their company", "/amass-intel/run", `{"scope_target_id":"` + f.ownID + `","company_name":"` + company + `"}`, 403, "target_access_denied"},
		{"url", "/katana-url/run", `{"URL":"` + f.privateURL + `"}`, 403, "target_access_denied"},
		{"capture session", "/manual-crawl/capture", `{"sessionID":"` + f.session + `"}`, 403, "target_access_denied"},
		{"own id with their capture session", "/manual-crawl/capture", `{"scope_target_id":"` + f.ownID + `","sessionId":"` + f.session + `"}`, 403, "target_access_denied"},
		{"login recording", "/auth-recording/stop", `{"Recording_Id":"` + f.recording + `"}`, 403, "target_access_denied"},
		{"threat", "/threat-notes", `{"threat_id":"` + f.threat + `"}`, 403, "target_access_denied"},
		{"findings", "/fuzz/findings/triage", `{"finding_ids":["` + f.ownFound + `","` + f.finding + `"]}`, 403, "target_access_denied"},
		{"own id with a capture of theirs", "/investigate/run", `{"scope_target_id":"` + f.ownID + `","capture_id":"` + f.capture + `"}`, 403, "target_access_denied"},
		{"own domain with their Auto scan", "/subfinder/run", `{"fqdn":"` + f.ownDomain + `","auto_scan_session_id":"` + f.autoScan + `"}`, 403, "target_access_denied"},
		{"own id with their port scan", "/investigate/run", `{"scope_target_id":"` + f.ownID + `","ip_port_scan_id":"` + f.portScan + `"}`, 403, "target_access_denied"},
		{"port scan that has no target", "/investigate/run", `{"scope_target_id":"` + f.ownID + `","ip_port_scan_id":"` + f.orphanIPPort + `"}`, 403, "target_access_denied"},
		{"target on a route that needs none", "/replay-request/send", `{"scope_target_id":"` + f.restrictedID + `"}`, 403, "target_access_denied"},

		{"nothing named", "/investigate/run", `{"target":"` + f.restrictedID + `"}`, 400, "target_required"},
		{"empty body", "/investigate/run", ``, 400, "target_required"},
		{"not JSON", "/investigate/run", `scope_target_id=1`, 400, "invalid_body"},
		{"a list", "/investigate/run", `["` + f.restrictedID + `"]`, 400, "invalid_body"},
		{"id that is no id", "/investigate/run", `{"scope_target_id":"1"}`, 400, "invalid_id"},
		{"unknown id", "/investigate/run", `{"scope_target_id":"` + uuid.New().String() + `"}`, 404, "not_found"},
		{"unknown capture session", "/manual-crawl/capture", `{"sessionId":"` + uuid.New().String() + `"}`, 404, "not_found"},
		{"unknown domain", "/subfinder/run", `{"fqdn":"nobody-` + f.ownID + `.test"}`, 404, "target_not_found"},
		{"no finding that exists", "/fuzz/findings/triage", `{"finding_ids":["` + uuid.New().String() + `"]}`, 404, "not_found"},

		{"own id", "/investigate/run", `{"scope_target_id":"` + f.ownID + `"}`, 418, ""},
		{"own domain", "/subfinder/run", `{"fqdn":"` + f.ownDomain + `"}`, 418, ""},
		{"own finding and one that is gone", "/fuzz/findings/triage", `{"finding_ids":["` + f.ownFound + `","` + uuid.New().String() + `","x"]}`, 418, ""},
		{"a domain that is data is not a target", "/api/reverse-whois-domains", `{"scope_target_id":"` + f.ownID + `","domain":"` + private + `"}`, 418, ""},
		{"Repeater", "/replay-request/send", `{"raw_request":"GET / HTTP/1.1\r\n\r\n","base_url":"https://own.test"}`, 418, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := postAs(r, f.outsider, tc.path, tc.body)
			var got map[string]interface{}
			_ = json.Unmarshal(rec.Body.Bytes(), &got)
			if rec.Code != tc.status || (tc.code != "" && got["error"] != tc.code) {
				t.Errorf("HTTP %d %s, want %d %s", rec.Code, rec.Body.String(), tc.status, tc.code)
			}
			if tc.status == http.StatusTeapot && rec.Body.String() != tc.body {
				t.Errorf("the handler read %q, want the body as sent", rec.Body.String())
			}
		})
	}
}

// Two people can hold a target with the same name, and the id says which one is meant.
func TestSharedTargetNames(t *testing.T) {
	ctx := openToolScanTestDB(t)
	f := seedBodyAccess(t, ctx)
	r := newBodyAccessRouter("/subfinder/run", "/amass-intel/run")
	mine := map[string]string{}
	for kind, name := range map[string]string{"Wildcard": "*.private-" + f.privateWildcard + ".test", "Company": "restricted-" + f.restrictedID} {
		mine[kind] = uuid.New().String()
		if _, err := dbPool.Exec(ctx, `INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by, visibility) VALUES ($1, $2, 'Passive', $3, FALSE, $4, 'restricted')`,
			mine[kind], kind, name, f.outsider.ID); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id IN ($1, $2)`, mine["Wildcard"], mine["Company"])
	})
	domain, company := "private-"+f.privateWildcard+".test", "restricted-"+f.restrictedID

	for _, tc := range []struct {
		name, path, body string
		user             *utils.AuthUser
		status           int
	}{
		{"domain alone", "/subfinder/run", fmt.Sprintf(`{"fqdn":%q}`, domain), f.outsider, 409},
		{"domain with own id", "/subfinder/run", fmt.Sprintf(`{"fqdn":%q,"scope_target_id":%q}`, domain, mine["Wildcard"]), f.outsider, 418},
		{"domain with their id", "/subfinder/run", fmt.Sprintf(`{"fqdn":%q,"scope_target_id":%q}`, domain, f.privateWildcard), f.outsider, 403},
		{"company with own id", "/amass-intel/run", fmt.Sprintf(`{"company_name":%q,"scope_target_id":%q}`, company, mine["Company"]), f.outsider, 418},
		{"company alone", "/amass-intel/run", fmt.Sprintf(`{"company_name":%q}`, company), f.outsider, 409},
		{"company with their id", "/amass-intel/run", fmt.Sprintf(`{"company_name":%q,"scope_target_id":%q}`, company, f.restrictedID), f.outsider, 403},
		{"admin may use both", "/amass-intel/run", fmt.Sprintf(`{"company_name":%q}`, company), f.admin, 418},
	} {
		if rec := postAs(r, tc.user, tc.path, tc.body); rec.Code != tc.status {
			t.Errorf("%s: HTTP %d %s, want %d", tc.name, rec.Code, rec.Body.String(), tc.status)
		}
	}
}

// Every route whose target is in the body has to refuse a body that names none, or say in its policy
// that it needs none.
func TestBodyTargetRoutesRefuseABodyWithoutATarget(t *testing.T) {
	ctx := openToolScanTestDB(t)
	f := seedToolScanFixture(t, ctx)
	r := buildRouter()
	checked, optional := 0, []string{}
	for path, policy := range exactRoutePolicies {
		if policy.Kind != PolicyTargetBody {
			continue
		}
		if policy.TargetOptional {
			optional = append(optional, path)
			continue
		}
		checked++
		rec := postAs(r, f.outsider, path, `{"note":"no target here"}`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"target_required"`) {
			t.Errorf("POST %s without a target: HTTP %d %s, want 400 target_required", path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
	if checked < 45 || len(optional) > 6 {
		t.Errorf("%d routes need a target and %d do not (%v); check the new ones on purpose", checked, len(optional), optional)
	}
}

// The popup's Remove button deletes a rule with the extension's own token.
func TestExtensionMayRemoveAScopeRule(t *testing.T) {
	ctx := openToolScanTestDB(t)
	f := seedBodyAccess(t, ctx)
	r := mux.NewRouter()
	r.Use(authAndRBACMiddleware)
	r.HandleFunc("/scope-rules/{rule_id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }).Methods(http.MethodDelete)
	for _, tc := range []struct {
		name, target string
		scopes       []string
		status       int
	}{
		{"own target", f.ownID, []string{"scope_rules:read"}, 418},
		{"someone else's target", f.restrictedID, []string{"scope_rules:read"}, 403},
		{"token without the scope", f.ownID, []string{"crawl:write"}, 403},
	} {
		ruleID := uuid.New().String()
		if _, err := dbPool.Exec(ctx, `INSERT INTO scope_rules (id, scope_target_id, effect, kind, value, blast, canonical) VALUES ($1, $2, 'allow', 'host', $3, 'narrow', $3)`, ruleID, tc.target, ruleID+".test"); err != nil {
			t.Fatal(err)
		}
		user := &utils.AuthUser{ID: f.outsider.ID, Role: "member", AuthMethod: "token", TokenClientType: "extension", TokenScopes: tc.scopes}
		req := httptest.NewRequest(http.MethodDelete, "/scope-rules/"+ruleID, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req.WithContext(utils.WithAuthUser(req.Context(), user)))
		if rec.Code != tc.status {
			t.Errorf("%s: HTTP %d %s, want %d", tc.name, rec.Code, rec.Body.String(), tc.status)
		}
	}
}
