package utils

import (
	"strings"
	"testing"
)

// credentialedComposers are the XSS and SQL tools. They read only their own settings once, so a
// target with a live session was scanned logged out and the result said nothing about it.
var credentialedComposers = map[string]func(VectorInput, map[string]any, string) ([]string, []string){
	"dalfox": ComposeDalfox, "domdig": ComposeDomdig, "xssfuzz": ComposeXSSFuzz,
	"sqlmap": ComposeSqlmap, "ghauri": ComposeGhauri, "sqlidetector": ComposeSQLiDetector,
}

func shopSearch(point string, names ...string) VectorInput {
	return VectorInput{Method: "GET", Scheme: "https", Domain: "shop.example.com", Path: "/search",
		InsertionPoint: point, Parameters: names, ScopeTargetID: "t",
		EvidenceURL: "https://shop.example.com/search?q=shoes"}
}

func holdShopSession(t *testing.T) {
	t.Helper()
	withHeldCredentials(t, &ScopedAuthMaterial{Host: "shop.example.com", Cookies: "session=LIVE",
		Headers: map[string]string{"Authorization": "Bearer HELD"}, Source: "session_token"})
}

func TestEveryXSSAndSQLToolSendsTheStoredSession(t *testing.T) {
	holdShopSession(t)
	want := map[string]string{
		"dalfox":       "--cookies session=LIVE -H Authorization: Bearer HELD",
		"domdig":       `-c session=LIVE -E {"Authorization":"Bearer HELD"}`,
		"xssfuzz":      "-H Authorization: Bearer HELD,Cookie: session=LIVE",
		"sqlmap":       "--cookie session=LIVE -H Authorization: Bearer HELD",
		"ghauri":       "--cookie session=LIVE --headers Authorization: Bearer HELD",
		"sqlidetector": `-H Authorization: Bearer HELD\nCookie: session=LIVE`,
	}
	for key, compose := range credentialedComposers {
		args, warnings := compose(shopSearch("query", "q"), map[string]any{}, "/tmp/r")
		if joined := strings.Join(args, " "); !strings.Contains(joined, want[key]) {
			t.Errorf("%s: %q does not contain %q", key, joined, want[key])
		}
		if said := strings.Join(warnings, " "); !strings.Contains(said, "Logged in with") {
			t.Errorf("%s does not say it was logged in: %q", key, said)
		}
	}
}

func TestEveryXSSAndSQLToolSaysWhenItHadNoCredentials(t *testing.T) {
	withHeldCredentials(t, nil)
	for key, compose := range credentialedComposers {
		_, warnings := compose(shopSearch("query", "q"), map[string]any{}, "/tmp/r")
		if said := strings.Join(warnings, " "); !strings.Contains(said, "ran without a login") {
			t.Errorf("%s: %q", key, said)
		}
	}
}

// The operator's own value for a name wins, and is sent once.
func TestTheOperatorsOwnCredentialsWin(t *testing.T) {
	holdShopSession(t)
	settings := map[string]map[string]any{
		"dalfox":       {"cookies": []any{"session=MINE"}, "headers": []any{"Authorization: Bearer MINE"}},
		"domdig":       {"cookies": "session=MINE", "extraHeaders": []any{"Authorization=Bearer MINE"}},
		"xssfuzz":      {"headers": "Authorization: Bearer MINE,Cookie: session=MINE"},
		"sqlmap":       {"cookie": "session=MINE", "header": []any{"Authorization: Bearer MINE"}},
		"ghauri":       {"cookie": "session=MINE", "header": []any{"Authorization: Bearer MINE"}},
		"sqlidetector": {"header": "Authorization: Bearer MINE\nCookie: session=MINE"},
	}
	for key, compose := range credentialedComposers {
		args, _ := compose(shopSearch("query", "q"), settings[key], "/tmp/r")
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "LIVE") || strings.Contains(joined, "HELD") ||
			strings.Count(joined, "session=MINE") != 1 || strings.Count(joined, "Bearer MINE") != 1 {
			t.Errorf("%s: %q", key, joined)
		}
	}
}

// The input under test keeps its own value and its marker. A second copy of it, from the store or
// from the settings, decides which one the application reads.
func TestCredentialsNeverReplaceTheInputUnderTest(t *testing.T) {
	withHeldCredentials(t, &ScopedAuthMaterial{Host: "shop.example.com", Cookies: "session=LIVE; tracking=OLD",
		Headers: map[string]string{"X-Account": "OLD"}, Source: "session_token"})

	for key, want := range map[string]string{
		"dalfox": "--cookies tracking=rs0n",
		"sqlmap": "--cookie session=LIVE; tracking=rs0n*",
		"ghauri": "--cookie session=LIVE; tracking=rs0n*",
	} {
		args, _ := credentialedComposers[key](shopSearch("cookie", "tracking"), map[string]any{}, "/tmp/r")
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, want) || !strings.Contains(joined, "session=LIVE") ||
			strings.Contains(joined, "tracking=OLD") {
			t.Errorf("%s: %q", key, joined)
		}
	}

	settings := map[string]any{"header": []any{"X-Account: MINE", "X-Trace: 1"}}
	args, _ := ComposeGhauri(shopSearch("header", "X-Account"), settings, "/tmp/r")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-H X-Account: rs0n* ") || !strings.Contains(joined, "--headers X-Trace: 1") ||
		strings.Contains(joined, "MINE") || strings.Count(joined, "-H ") != 1 {
		t.Errorf("ghauri reads only its last -H, so the marked header has to be the only one: %q", joined)
	}
}

// A POST that reads its action from the body answers a request without one from somewhere else.
func TestARecordedBodyIsSentWithEveryInsertionPoint(t *testing.T) {
	withHeldCredentials(t, nil)
	for _, point := range []string{"query", "cookie", "header"} {
		v := shopSearch(point, "q")
		v.Method, v.Body = "POST", "action=view&id=5"
		for key, flag := range map[string]string{"dalfox": "-d", "sqlmap": "--data", "ghauri": "--data",
			"commix": "--data", "sstimap": "-d", "tinja": "-d"} {
			tool, _ := VectorToolByKey(key)
			args, _ := tool.Compose(v, map[string]any{}, "/tmp/r")
			if !strings.Contains(strings.Join(args, " "), flag+" action=view&id=5") {
				t.Errorf("%s, %s vector: the recorded body is missing from %q", key, point, args)
			}
		}
	}
	v := shopSearch("query", "q")
	v.Body = "stale=1"
	if args, _ := ComposeSqlmap(v, map[string]any{}, "/tmp/r"); strings.Contains(strings.Join(args, " "), "stale") {
		t.Errorf("a GET request has no body to send: %q", args)
	}
}

func TestAToolIsNotGivenAMethodItCannotSend(t *testing.T) {
	for _, tc := range []struct {
		tool, method, body string
		want               bool
	}{
		{"ghauri", "GET", "", true}, {"ghauri", "POST", "a=1", true}, {"ghauri", "POST", "", false},
		{"ghauri", "PUT", "a=1", false}, {"tinja", "PATCH", "a=1", false},
		{"xssfuzz", "POST", "a=1", false}, {"sqlidetector", "POST", "a=1", false},
		{"domdig", "POST", "a=1", false}, {"domdig", "GET", "", true},
	} {
		tool, _ := VectorToolByKey(tc.tool)
		v := shopSearch("query", "q")
		v.Method, v.Body = tc.method, tc.body
		if ok, why := tool.VectorEligible(v); ok != tc.want || (!ok && why == "") {
			t.Errorf("%s %s with body %q: eligible %v (%s)", tc.tool, tc.method, tc.body, ok, why)
		}
	}
}
