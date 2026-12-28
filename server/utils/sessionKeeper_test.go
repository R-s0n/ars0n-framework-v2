package utils

import "testing"

// KeeperHosts is what derives the keeper's egress allowlist, so it has to split the in-scope
// (header-bearing) side from the auth-only side correctly and never let a deny leak into either.
func TestKeeperHostsSplitsInScopeFromAuth(t *testing.T) {
	s := &ScanScope{
		primary:   "app.example.com",
		domains:   map[string]bool{"example.com": true},
		extra:     map[string]bool{"api.example.net": true},
		authHosts: map[string]bool{"cognito-idp.us-east-1.amazonaws.com": true, "login.example.com": false},
		refused:   map[string]int{},
		rules: []ScopeRule{
			{Effect: EffectAuth, Kind: KindSubdomains, Value: "okta.com", Enabled: true},
			{Effect: EffectAllow, Kind: KindSubtree, Value: "partner.example.org", Enabled: true},
			{Effect: EffectDeny, Kind: KindSubtree, Value: "cdn.example.com", Enabled: true},
			{Effect: EffectAuth, Kind: KindContains, Value: "amazoncognito", Enabled: true}, // wide, omitted
			{Effect: EffectAllow, Kind: KindSubtree, Value: "disabled.example.com", Enabled: false},
		},
	}
	ruled := s.KeeperHosts()
	allow, auth := ruled.inScope, ruled.auth
	open := (&ScanScope{primary: s.primary, domains: s.domains, extra: s.extra, rules: s.rules[:1]}).KeeperHosts()
	ownBoundary := open.inScope

	has := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}

	// An allow rule replaces the target's own boundary. Without one, that boundary is what is allowed.
	if !has(allow, "partner.example.org") || !has(allow, "*.partner.example.org") || has(allow, "example.com") {
		t.Errorf("allow side with an allow rule: %v", allow)
	}
	if len(ruled.page) != 0 {
		t.Errorf("allow rules decide, and the page may still load %v", ruled.page)
	}
	for _, want := range []string{"app.example.com", "example.com", "*.example.com", "api.example.net"} {
		if !has(ownBoundary, want) {
			t.Errorf("allow side missing %q: %v", want, ownBoundary)
		}
	}
	// "subdomains" is what is below okta.com, and a host of the target's own domain stands for itself alone.
	for _, want := range []string{"*.okta.com", "cognito-idp.us-east-1.amazonaws.com", "*.cognito-idp.us-east-1.amazonaws.com",
		"login.example.com"} {
		if !has(auth, want) {
			t.Errorf("auth side missing %q: %v", want, auth)
		}
	}
	if has(auth, "okta.com") || has(auth, "*.login.example.com") || has(ownBoundary, "*.api.example.net") {
		t.Errorf("a single host opened more than itself: %v %v", auth, ownBoundary)
	}
	// A deny value must never appear on either side.
	if has(allow, "cdn.example.com") || has(auth, "cdn.example.com") {
		t.Error("a deny rule value leaked into the egress allowlist")
	}
	// A wide contains rule cannot be flattened to a suffix and must be omitted.
	if has(auth, "amazoncognito") {
		t.Error("a wide contains rule leaked into the allowlist as a bogus suffix")
	}
	// A disabled rule contributes nothing.
	if has(allow, "disabled.example.com") {
		t.Error("a disabled rule leaked into the allowlist")
	}
	// An auth-only host must not appear on the in-scope (header-bearing) side.
	if has(allow, "*.okta.com") || has(allow, "cognito-idp.us-east-1.amazonaws.com") {
		t.Error("an auth-only host appeared on the in-scope side; it would wrongly get the attribution header")
	}
}

// A URL target covers one host, while the page the keeper opens there needs the API next to it. That may
// load, and it does not get the header, because the target does not cover it.
func TestThePageOfAKeeperReachesItsOwnDomain(t *testing.T) {
	hosts := newScanScope("app.example.com", []string{"shop.example.com"}, nil).KeeperHosts()
	for host, want := range map[string][2]bool{ // may load, gets the header
		"app.example.com": {true, true}, "shop.example.com": {true, true}, "api.example.com": {true, false},
		"example.com": {true, false}, "example.org": {false, false}, "api.shop.example.com": {true, false},
	} {
		if got := [2]bool{hostAllowed(host, hosts.all()), hostAllowed(host, hosts.inScope)}; got != want {
			t.Errorf("%s: may load and header %v, want %v", host, got, want)
		}
	}
	if hosts := (&ScanScope{refuseAll: true, primary: "app.example.com"}).KeeperHosts(); len(hosts.all()) != 0 {
		t.Errorf("an unreadable scope still lets the browser reach %v", hosts.all())
	}
}

func TestKeeperStatusValidation(t *testing.T) {
	for _, s := range []string{"pending", "seeding", "live", "logging_in", "needs_recapture", "stopped", "error"} {
		if !keeperStatusValid(s) {
			t.Errorf("%q should be a valid keeper status", s)
		}
	}
	if keeperStatusValid("bogus") {
		t.Error("an unknown status must be rejected so a bad keeper report cannot write garbage")
	}
}

// buildKeeperAutoLogin is the arm/disarm state machine for the desired file. It must arm only when the
// keeper is fully configured, in scope, credentialled, and under the failure cap, and must return nil
// (no auto_login key -> byte-identical pre-feature desired file) otherwise. This is the lockout and
// egress safety guard, so it is pinned.
func TestBuildKeeperAutoLogin(t *testing.T) {
	allow := []string{"app.example.com", "login.example.com"}
	base := SessionKeeper{
		AutoLoginEnabled: true,
		LoginURL:         "https://login.example.com/login",
		FillSequence: []KeeperLoginStep{
			{Selector: "#user", Action: "type", ValueRef: "username"},
			{Selector: "#pass", Action: "type", ValueRef: "password"},
			{Selector: "#submit", Action: "click"},
		},
		SuccessProbe: KeeperSuccessProbe{Kind: "bearer"},
	}

	// Disabled: nil, so the desired file carries no auto_login key (backward-safe).
	off := base
	off.AutoLoginEnabled = false
	if buildKeeperAutoLogin(off, allow, "u", "p") != nil {
		t.Error("auto-login disabled must not arm")
	}

	// Fully armable: carries the creds and the cap.
	al := buildKeeperAutoLogin(base, allow, "u", "p")
	if al == nil || al.Username != "u" || al.Password != "p" || al.MaxAttempts != keeperMaxLoginAttempts {
		t.Fatalf("expected an armed auto-login block, got %#v", al)
	}
	if len(al.Steps) != 3 || al.LoginURL != "https://login.example.com/login" {
		t.Errorf("login config was not conveyed verbatim: %#v", al)
	}

	// Missing either credential: nil.
	if buildKeeperAutoLogin(base, allow, "", "p") != nil {
		t.Error("no username must not arm")
	}
	if buildKeeperAutoLogin(base, allow, "u", "") != nil {
		t.Error("no password must not arm")
	}

	// No fill sequence: nil.
	nosteps := base
	nosteps.FillSequence = nil
	if buildKeeperAutoLogin(nosteps, allow, "u", "p") != nil {
		t.Error("no login steps must not arm")
	}

	// Login host off the egress allowlist: nil (fail-closed).
	oos := base
	oos.LoginURL = "https://evil.example.net/login"
	if buildKeeperAutoLogin(oos, allow, "u", "p") != nil {
		t.Error("an out-of-scope login host must not arm")
	}
	// A lookalike suffix must not satisfy the label-boundary match.
	lookalike := base
	lookalike.LoginURL = "https://notlogin.example.com.evil.com/login"
	if buildKeeperAutoLogin(lookalike, allow, "u", "p") != nil {
		t.Error("a lookalike host must not satisfy the allowlist")
	}

	// At the attempt cap: nil (durable lockout guard).
	capped := base
	capped.ConsecutiveLoginFailures = keeperMaxLoginAttempts
	if buildKeeperAutoLogin(capped, allow, "u", "p") != nil {
		t.Error("at the attempt cap auto-login must be disarmed so it cannot hammer the account")
	}
}

// hostAllowed is the Go-side fail-closed egress predicate; it must match on a label boundary only.
func TestHostAllowedLabelBoundary(t *testing.T) {
	allow := []string{"app.example.com", "*.example.com", "login.example.org"}
	if !hostAllowed("app.example.com", allow) {
		t.Error("an exact host must be allowed")
	}
	if !hostAllowed("x.example.com", allow) {
		t.Error("a subdomain of an allowed suffix must be allowed")
	}
	if hostAllowed("example.com", allow) || hostAllowed("a.login.example.org", allow) || hostAllowed("a.test", []string{"*", "*."}) {
		t.Error("an entry allowed more than it says")
	}
	if hostAllowed("notexample.com", allow) {
		t.Error("a bare-suffix lookalike must be refused")
	}
	if hostAllowed("example.com.evil.com", allow) {
		t.Error("a trailing lookalike must be refused")
	}
	if hostAllowed("app.example.com", []string{}) {
		t.Error("an empty allowlist must refuse everything (fail closed)")
	}
}
