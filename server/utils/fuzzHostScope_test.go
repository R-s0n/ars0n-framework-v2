package utils

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func useFuzzWordlists(t *testing.T, lists map[string]string) {
	t.Helper()
	prev := readFuzzWordlist
	readFuzzWordlist = func(_ context.Context, path string) ([]string, error) {
		if lists[path] == "too large" {
			return nil, errFuzzListTooLarge
		}
		return strings.Split(lists[path], " "), nil
	}
	t.Cleanup(func() { readFuzzWordlist = prev })
}

func fuzzHostStep(mode, request string, positions ...FuzzPosition) FuzzStep {
	return FuzzStep{Tool: "ffuf", FFUFMode: mode, Scheme: "https", RawRequest: request, Positions: positions}
}

// A position in the Host line makes every value of the wordlist a destination.
func TestAFuzzedHostIsCheckedValueByValue(t *testing.T) {
	useFuzzWordlists(t, map[string]string{
		"/w/names": "api admin evil.test/ evil.test# x:8443 api FUZZP02",
		"/w/hosts": "api.example.test evil.test api.example.test@evil.test",
		"/w/paths": "one two three",
		"/w/out":   "evil.test other.test",
		"/w/large": "too large",
	})
	scope := scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: "example.test"},
		ScopeRule{Effect: EffectDeny, Kind: KindHost, Value: "admin.example.test"})
	p := func(token, list string) FuzzPosition { return FuzzPosition{Token: token, Wordlist: list} }
	const inName = "GET /{{p02}} HTTP/1.1\nHost: {{p01}}.example.test\n\n"
	const whole = "GET /{{p02}} HTTP/1.1\nHost: {{p01}}\n\n"

	check := func(name string, step FuzzStep, wantLists map[string]string, wantRefused int, wantErr string) {
		t.Helper()
		var hostTokens, paths []string
		for _, position := range step.Positions {
			paths = append(paths, position.Wordlist)
			if strings.Contains(fuzzHostLine(step.RawRequest), position.Token) {
				hostTokens = append(hostTokens, position.Token)
			}
		}
		got, err := checkFuzzHosts(context.Background(), step, step.FFUFMode, step.Positions, hostTokens, paths, scope, "/tmp/run.req")
		if wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Errorf("%s: error is %v, want %q", name, err, wantErr)
			}
			return
		}
		if err != nil || got.refused != wantRefused || len(got.lists) != len(wantLists) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		for path, want := range wantLists {
			if strings.Join(got.lists[path], " ") != want {
				t.Errorf("%s: ffuf reads %q from %s, want %q", name, got.lists[path], path, want)
			}
		}
	}
	check("names", fuzzHostStep("clusterbomb", inName, p("{{p01}}", "/w/names"), p("{{p02}}", "/w/paths")),
		map[string]string{"/tmp/run-p01.txt": "api api"}, 5, "")
	check("pitchfork keeps its pairs", fuzzHostStep("pitchfork", whole, p("{{p01}}", "/w/hosts"), p("{{p02}}", "/w/paths")),
		map[string]string{"/tmp/run-p01.txt": "api.example.test", "/tmp/run-p02.txt": "one"}, 2, "")
	check("nothing left", fuzzHostStep("clusterbomb", whole, p("{{p01}}", "/w/out")), nil, 0, "outside this scope target")
	check("too large", fuzzHostStep("clusterbomb", whole, p("{{p01}}", "/w/large")), nil, 0, "too large to check")
	check("two in the host", fuzzHostStep("clusterbomb", "GET / HTTP/1.1\nHost: {{p01}}.{{p02}}\n\n",
		p("{{p01}}", "/w/names"), p("{{p02}}", "/w/hosts")), nil, 0, "Two positions")
	encoded := p("{{p01}}", "/w/hosts")
	encoded.Encoder = "urlencode"
	check("encoder", fuzzHostStep("clusterbomb", whole, encoded), nil, 0, "encoder")

	resting := p("{{p01}}", "/w/hosts")
	resting.RestingValue = "app.example.test"
	check("sniper", fuzzHostStep("sniper", whole, resting), map[string]string{"/tmp/run-p01.txt": "api.example.test"}, 2, "")
	resting.RestingValue = "evil.test"
	check("sniper at rest", fuzzHostStep("sniper", whole, resting), nil, 0, "outside this scope target")
}

func TestAStepThatFuzzesTheHostRunsWithTheCheckedList(t *testing.T) {
	useFakeDocker(t, "", 0)
	useFuzzWordlists(t, map[string]string{ffufWordlistDir + "/ffuf-wordlist-default-small.txt": "api.example.test evil.test"})
	scope := scopeWithRules(ScopeRule{Effect: EffectAllow, Kind: KindSubtree, Value: "example.test"})
	req := filepath.Join(t.TempDir(), "run.req")
	step := fuzzHostStep("clusterbomb", "GET / HTTP/1.1\nHost: {{p01}}\n\n", FuzzPosition{Token: "{{p01}}", Wordlist: "builtin-small"})
	step.Options = map[string]any{"followRedirects": true}
	out := RenderFuzzStep(context.Background(), step, scope, req, "/tmp/o")
	list := strings.TrimSuffix(req, ".req") + "-p01.txt"
	args, warnings := strings.Join(out.Args, " "), strings.Join(out.Warnings, " ")
	if len(out.Errors) != 0 || !strings.Contains(args, list) || strings.Contains(args, "default-small") || out.Estimate != 1 {
		t.Fatalf("errors %v, %d requests, args %s", out.Errors, out.Estimate, args)
	}
	if !strings.Contains(warnings, "1 of 2 values") || !strings.Contains(warnings, "Redirects are not followed") || containsFlag(out.Args, "-r") {
		t.Errorf("warnings %q, args %s", warnings, args)
	}
	if err := writeFuzzLists(out); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(list); err != nil || string(got) != "api.example.test\n" {
		t.Errorf("the list holds %q, %v", got, err)
	}
}
