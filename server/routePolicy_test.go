package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/gorilla/mux"
)

var muxVarPattern = regexp.MustCompile(`\{[^}]+\}`)

func materializeRoutePath(tmpl string) string {
	idx := 0
	return muxVarPattern.ReplaceAllStringFunc(tmpl, func(m string) string {
		idx++
		name := strings.TrimSuffix(strings.TrimPrefix(m, "{"), "}")
		switch {
		case strings.Contains(name, "tool"):
			return "subfinder"
		case strings.Contains(name, "field"):
			return "custom_header"
		case strings.Contains(name, "step"):
			return "00000000-0000-0000-0000-000000000001"
		case strings.Contains(name, "type"):
			return "all"
		default:
			return "00000000-0000-0000-0000-000000000001"
		}
	})
}

func TestEveryRegisteredRouteHasExplicitPolicyAndFailsClosed(t *testing.T) {
	r := buildRouter()

	var (
		totalBindings     int
		publicBindings    int
		protectedBindings int
		unclassified      []string
	)

	err := r.Walk(func(route *mux.Route, router *mux.Router, ancestors []*mux.Route) error {
		tmpl, err := route.GetPathTemplate()
		if err != nil {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil || len(methods) == 0 {
			methods = []string{http.MethodGet}
		}
		for _, method := range methods {
			if method == http.MethodOptions {
				continue
			}
			totalBindings++
			policy, ok := LookupRoutePolicy(tmpl, method)
			if !ok || policy.Kind == PolicyUnclassified {
				unclassified = append(unclassified, method+" "+tmpl)
				continue
			}
			if policy.Kind == PolicyPublic {
				publicBindings++
				continue
			}
			protectedBindings++

			// Every non-public route MUST fail closed with 401 when unauthenticated.
			path := materializeRoutePath(tmpl)
			req := httptest.NewRequest(method, path, bytes.NewReader([]byte(`{}`)))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("unauthenticated %s %s (path %s) returned HTTP %d, want 401 (body=%s)",
					method, tmpl, path, rec.Code, strings.TrimSpace(rec.Body.String()))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("r.Walk failed: %v", err)
	}

	if len(unclassified) > 0 {
		t.Fatalf("%d registered route bindings are unclassified in routePolicy.go:\n%s",
			len(unclassified), strings.Join(unclassified, "\n"))
	}
	if totalBindings < 500 {
		t.Fatalf("expected >=500 route bindings walked, got %d", totalBindings)
	}
	t.Logf("Verified %d route bindings (%d public, %d protected fail-closed 401, 0 unclassified)",
		totalBindings, publicBindings, protectedBindings)
}

func TestAdminRoutesRejectMembers(t *testing.T) {
	r := buildRouter()
	member := &utils.AuthUser{
		ID:         "00000000-0000-0000-0000-000000000099",
		Email:      "member@example.local",
		Role:       "member",
		AuthMethod: "session",
		CSRFToken:  "valid-csrf-token",
	}

	var checked int
	err := r.Walk(func(route *mux.Route, router *mux.Router, ancestors []*mux.Route) error {
		tmpl, err := route.GetPathTemplate()
		if err != nil {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			return nil
		}
		for _, method := range methods {
			if method == http.MethodOptions {
				continue
			}
			policy, ok := LookupRoutePolicy(tmpl, method)
			if !ok || policy.Kind != PolicyAdmin {
				continue
			}
			checked++
			path := materializeRoutePath(tmpl)
			req := httptest.NewRequest(method, path, bytes.NewReader([]byte(`{}`)))
			req = req.WithContext(utils.WithAuthUser(req.Context(), member))
			req.Header.Set("X-CSRF-Token", member.CSRFToken)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("member on admin route %s %s returned HTTP %d, want 403 (body=%s)",
					method, tmpl, rec.Code, strings.TrimSpace(rec.Body.String()))
				continue
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "admin_required" {
				t.Errorf("member on admin route %s %s returned error=%q, want admin_required",
					method, tmpl, body["error"])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("r.Walk failed: %v", err)
	}
	if checked < 20 {
		t.Fatalf("expected >=20 admin route bindings checked, got %d", checked)
	}
	t.Logf("Verified %d admin route bindings reject member role with 403 admin_required", checked)
}

func TestExtensionTokenRestrictedToExtensionRoutesOnly(t *testing.T) {
	r := buildRouter()
	extUser := &utils.AuthUser{
		ID:              "00000000-0000-0000-0000-000000000077",
		Email:           "hunter@example.local",
		Role:            "admin", // even an admin's extension token must be scope-restricted
		AuthMethod:      "token",
		TokenClientType: "extension",
		TokenScopes:     []string{"targets:read", "crawl:write", "auth_recording:write", "scope_rules:read"},
	}

	var blockedCount int
	err := r.Walk(func(route *mux.Route, router *mux.Router, ancestors []*mux.Route) error {
		tmpl, err := route.GetPathTemplate()
		if err != nil {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			return nil
		}
		for _, method := range methods {
			if method == http.MethodOptions {
				continue
			}
			policy, ok := LookupRoutePolicy(tmpl, method)
			if !ok || policy.Kind == PolicyPublic || policy.ExtScope != "" {
				continue
			}
			blockedCount++
			path := materializeRoutePath(tmpl)
			req := httptest.NewRequest(method, path, bytes.NewReader([]byte(`{}`)))
			req = req.WithContext(utils.WithAuthUser(req.Context(), extUser))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("extension token on non-extension route %s %s returned HTTP %d, want 403",
					method, tmpl, rec.Code)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("r.Walk failed: %v", err)
	}
	if blockedCount < 450 {
		t.Fatalf("expected >=450 non-extension routes blocked for extension token, got %d", blockedCount)
	}

	// Verify an allowed extension route passes middleware cleanly on a stubbed router.
	stub := mux.NewRouter()
	stub.Use(authAndRBACMiddleware)
	stub.HandleFunc("/scopetarget/read", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).Methods(http.MethodGet)
	req := httptest.NewRequest(http.MethodGet, "/scopetarget/read", nil)
	req = req.WithContext(utils.WithAuthUser(req.Context(), extUser))
	rec := httptest.NewRecorder()
	stub.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("extension token on /scopetarget/read got HTTP %d, want 200", rec.Code)
	}
	t.Logf("Verified extension token blocked on %d non-extension bindings and permitted on /scopetarget/read", blockedCount)
}

func TestMCPReadTokenCannotMutateOrAccessAdmin(t *testing.T) {
	r := buildRouter()
	mcpRead := &utils.AuthUser{
		ID:              "00000000-0000-0000-0000-000000000088",
		Email:           "admin@example.local",
		Role:            "admin",
		AuthMethod:      "token",
		TokenClientType: "mcp",
		TokenScopes:     []string{"mcp:read"},
	}

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/amass/run"},
		{http.MethodPost, "/scopetarget/add"},
		{http.MethodGet, "/consolidate-subdomains/00000000-0000-0000-0000-000000000001"},
		{http.MethodGet, "/admin/users"},
		{http.MethodGet, "/api/api-keys"},
		{http.MethodPost, "/user/settings"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewReader([]byte(`{}`)))
		req = req.WithContext(utils.WithAuthUser(req.Context(), mcpRead))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("mcp:read token on %s %s got HTTP %d, want 403 (body=%s)",
				tc.method, tc.path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
}

func TestUnclassifiedRouteFailsClosed(t *testing.T) {
	r := mux.NewRouter()
	r.Use(authAndRBACMiddleware)
	r.HandleFunc("/unclassified/sentinel", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).Methods(http.MethodGet)

	admin := &utils.AuthUser{
		ID:         "00000000-0000-0000-0000-000000000001",
		Role:       "admin",
		AuthMethod: "session",
		CSRFToken:  "tok",
	}
	req := httptest.NewRequest(http.MethodGet, "/unclassified/sentinel", nil)
	req = req.WithContext(utils.WithAuthUser(req.Context(), admin))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unclassified route returned HTTP %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "unclassified_route") {
		t.Fatalf("expected unclassified_route error, got: %s", rec.Body.String())
	}
}

func TestCSRFBlocksMissingOrWrongTokenOnCookieSessions(t *testing.T) {
	r := mux.NewRouter()
	r.Use(authAndRBACMiddleware)
	r.HandleFunc("/scopetarget/add", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}).Methods(http.MethodPost)

	user := &utils.AuthUser{
		ID:         "00000000-0000-0000-0000-000000000001",
		Role:       "member",
		AuthMethod: "session",
		CSRFToken:  "expected-csrf-secret",
	}

	// Missing X-CSRF-Token
	req := httptest.NewRequest(http.MethodPost, "/scopetarget/add", bytes.NewReader([]byte(`{}`)))
	req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "csrf_failed") {
		t.Fatalf("missing CSRF token got %d (%s), want 403 csrf_failed", rec.Code, rec.Body.String())
	}

	// Wrong X-CSRF-Token
	req = httptest.NewRequest(http.MethodPost, "/scopetarget/add", bytes.NewReader([]byte(`{}`)))
	req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	req.Header.Set("X-CSRF-Token", "wrong-token")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF token got %d, want 403", rec.Code)
	}

	// Cross-site Sec-Fetch-Site even with matching token
	req = httptest.NewRequest(http.MethodPost, "/scopetarget/add", bytes.NewReader([]byte(`{}`)))
	req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	req.Header.Set("X-CSRF-Token", user.CSRFToken)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site got %d, want 403", rec.Code)
	}

	// Valid same-origin CSRF token passes
	req = httptest.NewRequest(http.MethodPost, "/scopetarget/add", bytes.NewReader([]byte(`{}`)))
	req = req.WithContext(utils.WithAuthUser(req.Context(), user))
	req.Header.Set("X-CSRF-Token", user.CSRFToken)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid CSRF request got %d (%s), want 200", rec.Code, rec.Body.String())
	}
}

func TestStrictCORSDoesNotEmitWildcard(t *testing.T) {
	r := buildRouter()

	// 1. Disallowed evil origin on GET must NOT receive Access-Control-Allow-Origin.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "ars0n.example.com"
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("evil origin received Access-Control-Allow-Origin=%q, want empty", got)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: nosniff=%q frame=%q",
			rec.Header().Get("X-Content-Type-Options"), rec.Header().Get("X-Frame-Options"))
	}

	// 2. Disallowed evil origin on OPTIONS preflight returns 403 without ACAO.
	req = httptest.NewRequest(http.MethodOptions, "/scopetarget/read", nil)
	req.Host = "ars0n.example.com"
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("evil OPTIONS got %d ACAO=%q, want 403 empty", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. Same-origin gets reflected origin + Allow-Credentials: true.
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "ars0n.example.com"
	req.Header.Set("Origin", "https://ars0n.example.com")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://ars0n.example.com" {
		t.Fatalf("same-origin ACAO=%q, want https://ars0n.example.com", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("same-origin ACAC=%q, want true", rec.Header().Get("Access-Control-Allow-Credentials"))
	}

	// 4. Chrome extension origin gets reflected origin WITHOUT Allow-Credentials.
	req = httptest.NewRequest(http.MethodOptions, "/scopetarget/read", nil)
	req.Host = "ars0n.example.com"
	req.Header.Set("Origin", "chrome-extension://abcdefghijklmnop")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("extension OPTIONS got %d, want 204", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "chrome-extension://abcdefghijklmnop" {
		t.Fatalf("extension ACAO=%q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("extension must NOT get Allow-Credentials, got %q", rec.Header().Get("Access-Control-Allow-Credentials"))
	}

	// 5. ARS0N_EXTENSION_IDS allowlist rejects unlisted extension IDs.
	t.Setenv("ARS0N_EXTENSION_IDS", "allowedextensionid")
	req = httptest.NewRequest(http.MethodOptions, "/scopetarget/read", nil)
	req.Host = "ars0n.example.com"
	req.Header.Set("Origin", "chrome-extension://otherextensionid")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unlisted extension ID got %d, want 403", rec.Code)
	}
}

func TestPublicModeBlocksLocalBurpUnlessOptedIn(t *testing.T) {
	t.Setenv("ARS0N_PUBLIC_MODE", "true")
	t.Setenv("ARS0N_ENABLE_LOCAL_BURP", "")

	req := httptest.NewRequest(http.MethodPost, "/burpsuite/populate", bytes.NewReader([]byte(`{"urls":["https://example.com"]}`)))
	rec := httptest.NewRecorder()
	populateBurpsuite(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "local_burp_disabled") {
		t.Fatalf("public mode Burp bridge got %d (%s), want 403 local_burp_disabled", rec.Code, rec.Body.String())
	}
}

// Both tools send through the one Burp proxy that an admin saved.
func TestOnlyAnAdminSendsThroughBurp(t *testing.T) {
	r := buildRouter()
	member := &utils.AuthUser{ID: "00000000-0000-0000-0000-000000000099", Role: "member", AuthMethod: "session", CSRFToken: "csrf"}
	for _, path := range []string{"/burpsuite/populate", "/api-populator/process"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"method":"GET","url":"https://example.com/"}`))
		req.Header.Set("X-CSRF-Token", "csrf")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req.WithContext(utils.WithAuthUser(req.Context(), member)))
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "admin") {
			t.Errorf("%s: a member got %d (%s), want 403", path, rec.Code, rec.Body.String())
		}
	}
}

func TestPolicyToolScanFailsClosedOnUnknownTool(t *testing.T) {
	r := buildRouter()
	member := &utils.AuthUser{
		ID:         "00000000-0000-0000-0000-000000000099",
		Email:      "member@example.local",
		Role:       "member",
		AuthMethod: "session",
		CSRFToken:  "valid-csrf-token",
	}
	const fakeUUID = "11111111-2222-3333-4444-555555555555"

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/tool-output/run/nope/" + fakeUUID},
		{http.MethodGet, "/scans/nope/" + fakeUUID + "/state"},
		{http.MethodPost, "/scans/nope/" + fakeUUID + "/cancel"},
		{http.MethodDelete, "/scans/nope/" + fakeUUID},
		{http.MethodPost, "/scans/any/" + fakeUUID + "/cancel"},
		{http.MethodDelete, "/scans/any/" + fakeUUID},
	}

	if p, ok := LookupRoutePolicy("/activity", http.MethodGet); !ok || p.Kind != PolicyAuth || p.Write {
		t.Fatalf("LookupRoutePolicy(/activity, GET) = (%+v, %v), want PolicyAuth read", p, ok)
	}
	if p, ok := LookupRoutePolicy("/scans/{tool}/{scan_id}/state", http.MethodGet); !ok || p.Kind != PolicyToolScan || p.Write {
		t.Fatalf("LookupRoutePolicy(/scans/{tool}/{scan_id}/state, GET) = (%+v, %v), want PolicyToolScan read", p, ok)
	}

	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req = req.WithContext(utils.WithAuthUser(req.Context(), member))
		if tc.method != http.MethodGet {
			req.Header.Set("X-CSRF-Token", member.CSRFToken)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s returned HTTP %d, want 400 (body=%s)", tc.method, tc.path, rec.Code, strings.TrimSpace(rec.Body.String()))
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Errorf("%s %s returned non-JSON body: %v", tc.method, tc.path, err)
			continue
		}
		if payload["error"] != "unknown_tool" {
			t.Errorf("%s %s error = %v, want unknown_tool", tc.method, tc.path, payload["error"])
		}
		msg, _ := payload["message"].(string)
		if !strings.HasPrefix(msg, "Unknown scan tool ") {
			t.Errorf("%s %s message = %q, want middleware message starting with 'Unknown scan tool '", tc.method, tc.path, msg)
		}
	}
}
