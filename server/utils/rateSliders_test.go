package utils

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// dockerCommands starts a scan with a stand-in for docker and returns what it was asked to run.
func dockerCommands(t *testing.T, scan func()) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "docker.log")
	t.Setenv("URLFLOW_FAKE_LOG", path)
	scan()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the scan started nothing: %v", err)
	}
	return string(text)
}

func commandWith(t *testing.T, log string, words ...string) []string {
	t.Helper()
	for _, line := range strings.Split(log, "\n") {
		found := true
		for _, word := range words {
			found = found && strings.Contains(line, word)
		}
		if found {
			return strings.Fields(line)
		}
	}
	t.Fatalf("no command with %v in:\n%s", words, log)
	return nil
}

func setSlider(t *testing.T, ctx context.Context, key string, value int) {
	t.Helper()
	if _, err := dbPool.Exec(ctx, "UPDATE user_settings SET "+key+"_rate_limit = $1", value); err != nil {
		t.Fatalf("the slider %s has nowhere to be stored: %v", key, err)
	}
}

// Every slider in Settings > Rate limits has to reach the command line of its tool. Seven of eleven once
// did nothing. The rate typed for the tool wins, then the rate of the target, then the slider.
func TestEverySliderReachesTheCommandOfItsTool(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	targetID := targetWithHTTP(t, ctx, TargetHTTP{})
	limited := targetWithHTTP(t, ctx, TargetHTTP{MaxRPS: 3})

	insertScan := func(table, target string) string {
		id := uuid.New().String()
		if _, err := dbPool.Exec(ctx, `INSERT INTO `+table+` (scan_id, domain, status, scope_target_id) VALUES ($1, 'example.com', 'pending', $2)`,
			id, target); err != nil {
			t.Fatal(err)
		}
		return id
	}
	httpx := func(target string, typed int) []string {
		id := insertScan("httpx_scans", target)
		return commandWith(t, dockerCommands(t, func() {
			ExecuteAndParseHttpxScan(id, "example.com", &HttpxScanConfig{RateLimit: typed})
		}), " httpx -", "-json")
	}
	nuclei := func(target string, typed int) []string {
		id := uuid.New().String()
		if _, err := dbPool.Exec(ctx, `INSERT INTO nuclei_scans (scan_id, status, scope_target_id, targets, templates)
			VALUES ($1, 'running', $2, '{}', '{}')`, id, target); err != nil {
			t.Fatal(err)
		}
		return commandWith(t, dockerCommands(t, func() {
			_, _ = executeNucleiScan(ctx, id, []string{"https://example.com"}, nil, nil, nil, nil, nil, nil,
				map[string]any{"rate_limit": float64(typed)}, filepath.Join(t.TempDir(), "out"), nil, target)
		}), " nuclei -", "-jsonl")
	}
	shared := func(target string, argv []string) []string {
		return withTargetHTTPArgs(WithTargetHTTP(ctx, target), argv)
	}
	typedSetting := func(key string, typed int) map[string]any {
		if typed == 0 {
			return map[string]any{}
		}
		return map[string]any{key: typed}
	}
	katana := func(target string, typed int) []string {
		cfg := DefaultKatanaURLConfig()
		cfg.RateLimit = typed
		return shared(target, buildKatanaCommand("https://example.com", cfg, crawlAuth{}))
	}
	ffuf := func(target string, typed int) []string {
		cfg := defaultFFUFConfig()
		cfg.RateLimit = typed
		return shared(target, append([]string{"docker", "exec", ffufContainer, "ffuf"}, buildFFUFFlags(cfg, ffufPhase{})...))
	}

	// asksTarget is false for tools that ask name servers or other services, so the target's rate is not theirs.
	tools := map[string]struct {
		flag       string
		build      func(target string, typed int) []string
		asksTarget bool
	}{
		"amass": {flag: "-rqps", build: func(_ string, typed int) []string {
			argv, _ := amassWildcardCommandArgs("example.com", GetAmassRateLimit(), typedSetting("resolverQPS", typed))
			return argv
		}},
		"subfinder": {flag: "-rl", build: func(_ string, typed int) []string {
			argv, _ := subfinderWildcardCommandArgs("example.com", GetSubfinderRateLimit(), typedSetting("rateLimit", typed))
			return argv
		}},
		"shuffledns": {flag: "-t", build: func(target string, typed int) []string {
			if _, err := dbPool.Exec(ctx, `INSERT INTO wildcard_tool_settings (scope_target_id, tool, settings) VALUES ($1, 'shuffledns', $2)
				ON CONFLICT (scope_target_id, tool) DO UPDATE SET settings = EXCLUDED.settings`, target, typedSetting("concurrency", typed)); err != nil {
				t.Fatal(err)
			}
			id := insertScan("shuffledns_scans", target)
			return commandWith(t, dockerCommands(t, func() { ExecuteAndParseShuffleDNSScan(id, "example.com") }), " shuffledns -duc ")
		}},
		"nuclei_screenshot": {flag: "-hbs", build: func(_ string, typed int) []string {
			argv, _ := buildNucleiScreenshotCommand(wildcardTestTool(t, "nuclei-screenshot"), typedSetting("concurrency", typed))
			return argv
		}},
		"httpx":  {flag: "-rl", build: httpx, asksTarget: true},
		"nuclei": {flag: "-rl", build: nuclei, asksTarget: true},
		"katana": {flag: "-rl", build: katana, asksTarget: true},
		"ffuf":   {flag: "-rate", build: ffuf, asksTarget: true},
	}

	screen, err := os.ReadFile("../../client/src/data/rateLimits.js")
	if err != nil {
		t.Fatal(err)
	}
	sliders := regexp.MustCompile(`\{ key: '(\w+)', label: '[^']+', defaultValue: (\d+), min: (\d+), max: (\d+)`).FindAllStringSubmatch(string(screen), -1)
	if len(sliders) != len(tools) || len(sliders) != len(rateSliderDefaults) {
		t.Fatalf("the screen has %d sliders, this test knows %d tools and the server %d", len(sliders), len(tools), len(rateSliderDefaults))
	}
	for _, slider := range sliders {
		key := slider[1]
		t.Run(key, func(t *testing.T) {
			tool, known := tools[key]
			if !known {
				t.Fatal("no tool gets this slider")
			}
			start, _ := strconv.Atoi(slider[2])
			least, _ := strconv.Atoi(slider[3])
			most, _ := strconv.Atoi(slider[4])
			if start != rateSliderDefaults[key] || !strings.Contains(string(screen), key+"_rate_limit: "+slider[2]+",") {
				t.Errorf("the screen starts at %d and the server at %d", start, rateSliderDefaults[key])
			}
			check := func(when, target string, typed, want int) {
				t.Helper()
				flag := tool.flag
				argv := tool.build(target, typed)
				if key == "httpx" && typed > 0 {
					flag = "-rate-limit"
				}
				got := argvValue(argv, flag)
				if want == 0 && got == "" || got == strconv.Itoa(want) {
					return
				}
				t.Errorf("%s: %s is %q, want %d in %v", when, flag, got, want, argv)
			}
			defer setSlider(t, ctx, key, start)
			check("nobody moved it", targetID, 0, start)
			for _, value := range []int{max(least, 1), most} {
				setSlider(t, ctx, key, value)
				check("moved", targetID, 0, value)
			}
			check("typed for the tool", limited, 7, 7)
			if tool.asksTarget {
				check("set for the target", limited, 0, 3)
			}
		})
	}
}

// Katana crawls a company's sites slower than the slider starts at.
func TestTheSliderReplacesTheCompanyRateOnlyWhenItWasMoved(t *testing.T) {
	ctx := wildcardTestDB(t)
	argv, _ := katanaCompanyCommandArgs("https://example.com", companyToolFor(t, "katana_company"), nil)
	rate := func() string {
		return argvValue(withTargetHTTPArgs(withOwnRate(ctx, katanaCompanyRate), argv), "-rl")
	}
	if got := rate(); got != "10" {
		t.Errorf("-rl is %q, want the 10 of the company crawl", got)
	}
	setSlider(t, ctx, "katana", 4)
	defer setSlider(t, ctx, "katana", rateSliderDefaults["katana"])
	if got := rate(); got != "4" {
		t.Errorf("-rl is %q, want the 4 of the slider", got)
	}
}

// Files copied with "docker cp" do not appear in the container's /tmp, which is in memory. Every Nuclei scan
// then stopped with "could not open targets file".
func TestNucleiGetsItsFilesOverStdin(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	log := dockerCommands(t, func() {
		_, _ = executeNucleiScan(ctx, "", []string{"https://a.example.com", "https://b.example.com"}, []string{"custom"}, nil, nil, nil, nil,
			[]map[string]any{{"name": "mine.yaml", "content": "id: mine"}}, nil, filepath.Join(t.TempDir(), "out"), nil, targetWithHTTP(t, ctx, TargetHTTP{}))
	})
	list := argvValue(commandWith(t, log, "-jsonl"), "-list")
	if list == "" || !strings.Contains(log, `cat > "$1" _ `+list+"\nhttps://a.example.com\nhttps://b.example.com\n") || !strings.Contains(log, "id: mine") {
		t.Errorf("the list %q or the template did not reach the container:\n%s", list, log)
	}
	if strings.HasPrefix(log, "cp ") || strings.Contains(log, "\ncp ") {
		t.Errorf("docker cp cannot write there:\n%s", log)
	}
}
