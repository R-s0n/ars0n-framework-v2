package utils

import (
	"strings"
	"testing"
)

// These guard the step that has silently failed before: a setting the operator changed, or the
// probe measured, has to reach the command line. A config field with no corresponding flag is
// indistinguishable from a working one until someone reads the target's access log.
//
// UseFFUFAuth is off throughout because the auth path needs a database; it is covered by the live
// run rather than here.

func joined(cmd []string) string { return strings.Join(cmd, " ") }

func TestKatanaRateLimitReachesTheCommandLine(t *testing.T) {
	cfg := DefaultKatanaURLConfig()
	cfg.UseFFUFAuth = false
	cfg.RateLimit = 5

	got := joined(buildKatanaCommand("https://example.test/", cfg, crawlAuth{}))
	if !strings.Contains(got, "-rl 5") {
		t.Fatalf("a measured rate must appear as -rl, got: %s", got)
	}
}

func TestKatanaOmitsRateLimitWhenUnset(t *testing.T) {
	// Zero means "no cap". Emitting `-rl 0` would pin katana at zero requests per second.
	cfg := DefaultKatanaURLConfig()
	cfg.UseFFUFAuth = false
	cfg.RateLimit = 0

	if got := joined(buildKatanaCommand("https://example.test/", cfg, crawlAuth{})); strings.Contains(got, "-rl") {
		t.Fatalf("an unset rate must not emit -rl at all, got: %s", got)
	}
}

func TestKatanaDefaultsMatchThePreviousHardcodedFlags(t *testing.T) {
	// An operator who never opens the modal must get exactly the behaviour they had before.
	cfg := DefaultKatanaURLConfig()
	cfg.UseFFUFAuth = false

	got := joined(buildKatanaCommand("https://example.test/", cfg, crawlAuth{}))
	for _, want := range []string{"-d 5", "-jc", "-kf all", "-silent", "-nc", "-p 15"} {
		if !strings.Contains(got, want) {
			t.Errorf("default command lost %q, got: %s", want, got)
		}
	}
}

func TestKatanaTogglesAreOmittedWhenOff(t *testing.T) {
	cfg := DefaultKatanaURLConfig()
	cfg.UseFFUFAuth = false
	cfg.JSCrawl = false
	cfg.Headless = false

	got := joined(buildKatanaCommand("https://example.test/", cfg, crawlAuth{}))
	if strings.Contains(got, "-jc") {
		t.Errorf("disabling JS crawling must drop -jc, got: %s", got)
	}
	if strings.Contains(got, "-hl") {
		t.Errorf("headless is off by default and must not appear, got: %s", got)
	}
}

func TestGoSpiderDelayReachesTheCommandLine(t *testing.T) {
	cfg := DefaultGoSpiderURLConfig()
	cfg.UseFFUFAuth = false
	cfg.DelayS = 3

	got := joined(buildGoSpiderCommand("https://example.test/", cfg, crawlAuth{}))
	if !strings.Contains(got, "-k 3") {
		t.Fatalf("gospider expresses rate as a delay, so -k must be present, got: %s", got)
	}
}

func TestGoSpiderDefaultsMatchThePreviousHardcodedFlags(t *testing.T) {
	cfg := DefaultGoSpiderURLConfig()
	cfg.UseFFUFAuth = false

	got := joined(buildGoSpiderCommand("https://example.test/", cfg, crawlAuth{}))
	for _, want := range []string{"-d 5", "-c 10", "-t 2", "--sitemap", "--robots", "-a",
		"--no-redirect", "--json"} {
		if !strings.Contains(got, want) {
			t.Errorf("default command lost %q, got: %s", want, got)
		}
	}
}

// -d fetches every script a page loads, on any host, with the page's cookie attached. The runner queues
// those scripts itself after a scope check, so the flag must never come back.
func TestLinkFinderNeverUsesDomainMode(t *testing.T) {
	cfg := DefaultLinkFinderURLConfig()
	for _, in := range []linkFinderInput{{url: "https://example.test/"}, {url: "https://example.test/a.js", isJSFile: true}} {
		if got := joined(buildLinkFinderCommand(in, cfg, "")); strings.Contains(got, " -d") || strings.Contains(got, " -c") {
			t.Errorf("unexpected flag for %s: %s", in.url, got)
		}
	}
	if got := joined(buildLinkFinderCommand(linkFinderInput{url: "https://example.test/"}, cfg, "session=a")); !strings.Contains(got, "-c session=a") {
		t.Errorf("the host's own cookie was not passed: %s", got)
	}
}

func TestLinkFinderPageScripts(t *testing.T) {
	got := linkFinderPageScripts([]string{"https://example.test/static/app.js?v=3", "https://example.test/about",
		"https://cdn.test/lib.JS", "https://example.test/js/jquery.js", "https://example.test/node_modules/x/y.js"})
	want := []string{"https://example.test/static/app.js", "https://cdn.test/lib.JS"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestLinkFinderInputSelection(t *testing.T) {
	cfg := DefaultLinkFinderURLConfig()

	cfg.InputSource = "target"
	got := linkFinderInputs("https://example.test/", "t", cfg)
	if len(got) != 1 || got[0].isJSFile {
		t.Fatalf("target mode must yield exactly the page, got %+v", got)
	}

	// discovered_js reads the database, which this test has no connection to. What matters here is
	// that it does not silently fall back to scanning the page, which is the behaviour the
	// operator just turned off.
	cfg.InputSource = "discovered_js"
	got = linkFinderInputs("https://example.test/", "t", cfg)
	for _, in := range got {
		if !in.isJSFile {
			t.Fatalf("discovered_js mode must not include the target page, got %+v", got)
		}
	}
}

// fetch("v1/users") in a script is resolved against the page, import "./users.js" against the script.
// The output does not say which one it was, so both addresses are kept.
func TestLinkFinderKeepsBothMeaningsOfARelativePath(t *testing.T) {
	cfg := DefaultLinkFinderURLConfig()
	out := parseLinkFinderOutput("v1/users\n", "https://example.test/static/js/app.js",
		"https://example.test/shop/", cfg)
	want := "https://example.test/static/js/v1/users https://example.test/shop/v1/users"
	if strings.Join(out, " ") != want {
		t.Fatalf("got %v, want %s", out, want)
	}

	// On the page itself there is only one meaning.
	out = parseLinkFinderOutput("v1/users\n", "https://example.test/shop/", "https://example.test/shop/", cfg)
	if len(out) != 1 || out[0] != "https://example.test/shop/v1/users" {
		t.Fatalf("relative path on a page resolved wrongly: %v", out)
	}
}

// A target that is a page and not a site root used to have its whole path glued in front of the link.
func TestLinkFinderRootRelativeIgnoresTheTargetPath(t *testing.T) {
	cfg := DefaultLinkFinderURLConfig()
	out := parseLinkFinderOutput("/api/v1/users\n", "https://example.test/shop/index.html",
		"https://example.test/shop/index.html", cfg)
	if len(out) != 1 || out[0] != "https://example.test/api/v1/users" {
		t.Fatalf("root-relative link resolved wrongly: %v", out)
	}
}

func TestLinkFinderUnescapesItsLinks(t *testing.T) {
	out := parseLinkFinderOutput("/item?id=1&amp;copy=2&amp;name=a&#x27;b\n", "https://example.test/", "https://example.test/",
		DefaultLinkFinderURLConfig())
	if len(out) != 1 || out[0] != "https://example.test/item?id=1&copy=2&name=a'b" {
		t.Fatalf("the HTML escaping survived: %v", out)
	}
}

// Links whose own text looks like an error used to throw away everything the file contained.
func TestLinkFinderKeepsLinksThatLookLikeErrors(t *testing.T) {
	raw := "/docs/urlerror\n/api/httperror/list\nInvalid input defined or SSL error for: https://example.test/x.js\n/api/real\n"
	out := parseLinkFinderOutput(raw, "https://example.test/", "https://example.test/", DefaultLinkFinderURLConfig())
	want := "https://example.test/docs/urlerror https://example.test/api/httperror/list https://example.test/api/real"
	if strings.Join(out, " ") != want {
		t.Fatalf("got %v, want %s", out, want)
	}
}

func TestLinkFinderFailureNamesTheReason(t *testing.T) {
	cases := map[string]string{
		"Usage: python linkfinder.py [Options] use -h for help\nError: invalid input defined or SSL error: <urlopen error [Errno 111] Connection refused>\n": "invalid input defined or SSL error: <urlopen error [Errno 111] Connection refused>",
		"Traceback (most recent call last):\n  File \"linkfinder.py\", line 3\nValueError: bad\n":                                                            "ValueError: bad",
		"":                 "",
		"/docs/urlerror\n": "",
	}
	for out, want := range cases {
		if got := linkFinderFailure(out); got != want {
			t.Errorf("linkFinderFailure(%q) = %q, want %q", out, got, want)
		}
	}
}

func TestLinkFinderResolvesRootRelativeAgainstTheSite(t *testing.T) {
	cfg := DefaultLinkFinderURLConfig()
	out := parseLinkFinderOutput("/api/v1/users\n", "https://example.test/static/js/app.js",
		"https://example.test/", cfg)

	if len(out) != 1 || out[0] != "https://example.test/api/v1/users" {
		t.Fatalf("root-relative endpoint resolved wrongly: %v", out)
	}
}

func TestLinkFinderOutputParsingDropsNoise(t *testing.T) {
	cfg := DefaultLinkFinderURLConfig()
	raw := strings.Join([]string{
		"Running against: https://example.test/a.js", // -d mode progress line, not an endpoint
		"",
		"whatever",             // no slash, no dot: a regex artefact
		"/api/real",            // keep
		"https://other.test/x", // keep
		"//cdn.test/lib.js",    // protocol relative, keep
	}, "\n")

	out := parseLinkFinderOutput(raw, "https://example.test/a.js", "https://example.test/", cfg)

	if len(out) != 3 {
		t.Fatalf("expected 3 endpoints, got %d: %v", len(out), out)
	}
	for _, u := range out {
		if strings.Contains(u, "Running against") || strings.HasSuffix(u, "/whatever") {
			t.Fatalf("noise survived parsing: %v", out)
		}
	}
	if out[2] != "https://cdn.test/lib.js" {
		t.Fatalf("protocol-relative URL not given a scheme: %v", out)
	}
}

func TestLinkFinderRelativeCanBeTurnedOff(t *testing.T) {
	cfg := DefaultLinkFinderURLConfig()
	cfg.IncludeRelative = false
	out := parseLinkFinderOutput("v1/users\n/api/real\n", "https://example.test/static/js/app.js",
		"https://example.test/", cfg)

	if len(out) != 1 || out[0] != "https://example.test/api/real" {
		t.Fatalf("relative endpoints should have been dropped: %v", out)
	}
}
