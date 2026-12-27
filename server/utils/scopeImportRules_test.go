package utils

import (
	"slices"
	"strings"
	"testing"
)

func TestOutOfScopeRowsBecomeRules(t *testing.T) {
	targets := []importTarget{
		{Type: "Wildcard", ScopeTarget: "*.Example.com"},
		{Type: "URL", ScopeTarget: "https://app.example.com"},
		{Type: "Wildcard", ScopeTarget: "*.eu.example.net"},
		{Type: "URL", ScopeTarget: "https://shop.example.net/App"},
	}
	const (
		com, app = "*.example.com ", "https://app.example.com "
		eu, shop = "*.eu.example.net ", "https://shop.example.net/App "
		both     = "is listed as in scope as well"
	)
	for _, tt := range []struct {
		row     string
		rules   []string
		problem string
	}{
		{"status.example.com", []string{com + "!status.example.com", app + "!status.example.com"}, ""},
		{"https://Status.example.com/", []string{com + "!status.example.com", app + "!status.example.com"}, ""},
		{"*.corp.example.com", []string{com + "!corp.example.com", app + "!corp.example.com"}, ""},
		{"https://app.example.com/Admin/*", []string{com + "!app.example.com/Admin", app + "!app.example.com/Admin"}, ""},
		{"app.example.com:8443", []string{com + "!app.example.com:8443", app + "!app.example.com:8443"}, ""},
		// What is in scope below an excluded host stays in scope.
		{"example.com", []string{com + "!=example.com", app + "!=example.com"}, ""},
		{"*.app.example.com", []string{com + "!*.app.example.com", app + "!*.app.example.com"}, ""},
		// Everything but the URL target is out of scope.
		{"*.example.net", []string{shop + "=shop.example.net/App"}, eu + both},
		{"shop.example.net", []string{shop + "=shop.example.net/App"}, ""},
		{"https://shop.example.net/app", nil, shop + both},
		{"app.example.com", []string{com + "!app.example.com"}, app + both},
		// A star in the middle.
		{"*-dev.example.com", []string{com + `!re:[a-z0-9.-]*-dev\.example\.com`, app + `!re:[a-z0-9.-]*-dev\.example\.com`}, ""},
		{"partner.example.*", []string{
			com + `!re:partner\.example\.[a-z0-9.-]*`, app + `!re:partner\.example\.[a-z0-9.-]*`,
			eu + `!re:partner\.example\.[a-z0-9.-]*`, shop + `!re:partner\.example\.[a-z0-9.-]*`}, ""},
		{"192.0.2.7", []string{com + "!=192.0.2.7", app + "!=192.0.2.7", eu + "!=192.0.2.7", shop + "!=192.0.2.7"}, ""},
		{"192.0.2.0/24", nil, "an address range cannot be a rule"},
		{"https://app.example.com/blog*", nil, `a path cannot contain "*"`},
		{"other.example.org", nil, ""},
		{"Third-party services", nil, notAHost},
		{"a.example.com, b.example.com and more", []string{
			com + "!a.example.com", app + "!a.example.com", com + "!b.example.com", app + "!b.example.com"}, notAHost},
		{" ", nil, "It is empty."},
	} {
		got := rulesFromImport(targets, []string{tt.row})[0]
		var rules []string
		for _, r := range got.Rules {
			rules = append(rules, r.StoredAs+" "+r.Typed)
		}
		if !slices.Equal(rules, tt.rules) {
			t.Errorf("%s\n got  %q\n want %q", tt.row, rules, tt.rules)
		}
		if !strings.Contains(got.Problem, tt.problem) || (tt.problem == "") != (got.Problem == "") {
			t.Errorf("%s: problem %q, want %q", tt.row, got.Problem, tt.problem)
		}
	}
}

// An import must never leave a target that no tool may touch.
func TestRulesOfAnImportKeepItsTargetsInScope(t *testing.T) {
	targets := []importTarget{
		{Type: "Wildcard", ScopeTarget: "*.example.com"},
		{Type: "URL", ScopeTarget: "https://app.example.com:8443"},
		{Type: "URL", ScopeTarget: "https://example.com/shop"},
		{Type: "Wildcard", ScopeTarget: "*.eu.example.com"},
	}
	rows := []string{"*.example.com", "example.com", "app.example.com", "https://example.com/shop/admin", "*.*.example.com",
		"*app.example.com", "*.eu.example.com", "eu.example.com", "https://app.example.com/logout", "*.example.*"}
	rules := map[string][]ScopeRule{}
	for _, entry := range rulesFromImport(targets, rows) {
		for _, r := range entry.Rules {
			parsed, err := ParseScopeRule(r.Typed)
			if err != nil {
				t.Fatalf("%s: rule %q: %v", entry.Entry, r.Typed, err)
			}
			rules[r.ScopeTarget] = append(rules[r.ScopeTarget], parsed)
		}
	}
	for _, target := range targets {
		host := strings.TrimPrefix(target.ScopeTarget, "*.")
		if at, ok := NormalizeAuthority(host, ""); ok {
			host = at.Host
		}
		scope := scopeOfTarget(target.Type, host, rules[target.ScopeTarget])
		if !slices.ContainsFunc(ownAddresses(target.Type, target.ScopeTarget), scope.AllowsURL) {
			t.Errorf("%s is shut out by its own import: %v", target.ScopeTarget, rules[target.ScopeTarget])
		}
	}
	for address, target := range map[string]int{
		"https://www.example.com/": 1, "https://app.example.com:8443/logout": 1, "https://example.com/shop/admin/x": 2, "https://example.com/blog": 2,
	} {
		at := targets[target]
		subject, _ := NormalizeAuthority(at.ScopeTarget, "")
		if scopeOfTarget(at.Type, subject.Host, rules[at.ScopeTarget]).AllowsURL(address) {
			t.Errorf("%s may still visit %s", at.ScopeTarget, address)
		}
	}
}
