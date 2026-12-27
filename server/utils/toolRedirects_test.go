package utils

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestEveryAttackToolStaysOnItsHost(t *testing.T) {
	known := map[string]bool{}
	for _, tool := range VectorTools() {
		known[tool.Key] = true
		how, ok := toolRedirects[tool.Key]
		if !ok || !how.python && !how.ask && how.on == "" && len(how.off) == 0 && how.never == "" {
			t.Errorf("%s: say in toolRedirects what keeps its redirects on the host", tool.Key)
		}
		if how.on != "" && tool.Options[how.on].Flag == "" {
			t.Errorf("%s has no setting %q with a flag", tool.Key, how.on)
		}
		// A setting to follow redirects that is new, or that the table does not know.
		for key, option := range tool.Options {
			follows := strings.Contains(strings.ToLower(option.Label), "follow redirects") && !strings.Contains(option.Label, "not")
			if follows && !how.python && !slices.Contains(how.off, key) {
				t.Errorf("%s: the setting %q follows redirects to any host", tool.Key, key)
			}
		}
	}
	for key := range toolRedirects {
		if !known[key] {
			t.Errorf("%s is not a tool", key)
		}
	}
	stored := map[string]any{"ignoreRedirects": false, "level": 2}
	if got := toolRedirects["sqlmap"].settings(stored); got["ignoreRedirects"] != true || got["level"] != 2 || stored["ignoreRedirects"] != false {
		t.Errorf("sqlmap settings %v, stored %v", got, stored)
	}
	if got := toolRedirects["dalfox"].settings(map[string]any{"followRedirects": true}); len(got) != 0 {
		t.Errorf("dalfox still follows redirects: %v", got)
	}
}

func TestNucleiNeverFollowsARedirectToAnotherHost(t *testing.T) {
	got := nucleiWithoutRedirectFlags([]string{"-fr", "-H", "-fr", "-fhr", "-mr", "5", "-fr"})
	if want := []string{"-H", "-fr", "-mr", "5"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v: the value of a header stays", got, want)
	}
}

func TestGitToolsFollowsNoRedirect(t *testing.T) {
	if got := curlWithTargetHeaders(VectorInput{}, "bash"); !strings.Contains(got, "--max-redirs 0") || !strings.Contains(got, "export -f curl") {
		t.Errorf("curl in the script of GitTools can leave the host: %q", got)
	}
}

// TInjA, Mantra and the browser tools follow every redirect, so they only get an address that stays in scope.
func TestARedirectElsewhereIsFoundBeforeTheToolStarts(t *testing.T) {
	const app = "http://app.example.test"
	namedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if to := map[string]string{"/a": "/b", "/b": "http://sso.test/x?y=1", "/c": "/d", "/e": "/logout"}[r.URL.Path]; to != "" {
			http.Redirect(w, r, to, http.StatusFound)
		}
	})
	scope := scopeWithRules(ScopeRule{Effect: EffectDeny, Kind: KindAny, Path: "/logout"})
	for from, want := range map[string]string{"/a": "http://sso.test/x?y=1", "/c": "", "/e": app + "/logout", "/plain": ""} {
		if got := redirectsElsewhere(context.Background(), scope, app+from, crawlAuth{}); got != want {
			t.Errorf("%s leads to %q, want %q", from, got, want)
		}
	}
}
