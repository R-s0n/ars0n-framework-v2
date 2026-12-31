package utils

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

var testTargetHTTP = TargetHTTP{HeaderName: "X-Bug-Bounty", HeaderValue: "tester", UserAgent: "Tester/1 (a; b)", MaxRPS: 4}

// containersThatSendNothing are the services that never send a request to a target's web server. The
// tools in the first group ask outside services, which must never get the header.
var containersThatSendNothing = map[string]string{
	"assetfinder": "outside service", "metabigor": "outside service", "subfinder": "outside service",
	"github-recon": "outside service", "waybackurls": "outside service", "gau": "outside service",
	"cloud_enum": "outside service",

	"shuffledns": "DNS only", "dnsx": "DNS only",

	"nginx": "framework", "docker-broker": "framework", "api": "framework", "db": "framework",
	"db-init": "framework", "client": "framework", "mcp-server": "framework", "oracle": "framework",
}

// containersWithOwnTest get the values in a file or on standard input instead of on a command line.
var containersWithOwnTest = map[string]string{
	"waf-probe":      "TestTheWAFProbeGetsTheTargetsHeader and probe_tests/test_probe.py",
	"session-keeper": "TestTheSessionKeeperGetsTheTargetsHeader",
}

func attackToolContainers() map[string]bool {
	out := map[string]bool{}
	for _, tool := range VectorTools() {
		if _, ok := vectorHTTPTools[tool.Key]; ok {
			out[strings.TrimSuffix(strings.TrimPrefix(tool.Container, "ars0n-framework-v2-"), "-1")] = true
		}
	}
	return out
}

// A new container has to be put in one of these lists. A tool that sends requests to a target belongs in
// httpTools, or in vectorHTTPTools when it is an attack tool.
func TestEveryContainerIsClassified(t *testing.T) {
	compose, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, services, _ := strings.Cut(strings.ReplaceAll(string(compose), "\r\n", "\n"), "\nservices:\n")
	if at := regexp.MustCompile(`(?m)^[a-z]`).FindStringIndex(services); at != nil {
		services = services[:at[0]]
	}
	names := regexp.MustCompile(`(?m)^  ([a-z0-9_-]+):\s*$`).FindAllStringSubmatch(services, -1)
	if len(names) < 50 {
		t.Fatalf("read only %d services from docker-compose.yml", len(names))
	}
	attack := attackToolContainers()
	for _, match := range names {
		name := match[1]
		labelled := attack[name] || slices.ContainsFunc(httpTools, func(tool httpTool) bool { return tool.container == name })
		_, silent := containersThatSendNothing[name]
		_, own := containersWithOwnTest[name]
		if !labelled && !silent && !own {
			t.Errorf("%s is new here. If it sends requests to a target, add it to httpTools so they carry the "+
				"target's header, User-Agent and rate. If not, add it to containersThatSendNothing.", name)
		}
		if labelled && silent {
			t.Errorf("%s is listed as sending nothing to a target and as a tool that does", name)
		}
	}
}

func TestEveryToolCarriesTheTargetsHeader(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := targetWithHTTP(t, ctx, testTargetHTTP)
	run := WithTargetHTTP(ctx, targetID)
	for _, tool := range httpTools {
		t.Run(tool.container, func(t *testing.T) {
			argv := []string{"docker", "exec", "ars0n-framework-v2-" + tool.container + "-1", tool.program, "-x"}
			cmd, stop := NewTaggedDockerCommand(run, "", argv)
			stop()
			line := strings.Join(cmd.Args, " ")
			if tool.refuses != nil && len(tool.headers) == 0 {
				_, notes, _ := targetHTTPCommand(run, argv)
				if len(notes) != 2 || strings.Contains(line, "tester") {
					t.Errorf("a tool without the option has to say so and get nothing: %v, %s", notes, line)
				}
				return
			}
			if !strings.Contains(line, "X-Bug-Bounty: tester") || !strings.Contains(line, "Tester/1 (a; b)") {
				t.Errorf("the header or the User-Agent is missing: %s", line)
			}
			again, _, _ := targetHTTPCommand(run, cmd.Args)
			if !slices.Equal(again, cmd.Args) {
				t.Errorf("applying it twice changed the command:\n%v\n%v", cmd.Args, again)
			}

			flag := tool.headers[0]
			own := append(slices.Clone(argv), flag, "x-bug-bounty: mine")
			ownLine := strings.Join(withTargetHTTPArgs(run, own), " ")
			if strings.Contains(ownLine, "tester") || !strings.Contains(ownLine, "x-bug-bounty: mine") {
				t.Errorf("a header set for the tool itself has to win: %s", ownLine)
			}
			plain := withTargetHTTPArgs(WithTargetHTTP(ctx, targetWithHTTP(t, ctx, TargetHTTP{})), argv)
			if want := len(argv) + 2*min(1, rateSliderDefaults[tool.slider]); len(plain) != want {
				t.Errorf("nothing is set, so only the rate of the slider belongs here: %v", plain)
			}
		})
	}
}

// The runners build these commands themselves. Each has to be recognised, whatever starts the program.
func TestTheRunnersCommandsAreRecognised(t *testing.T) {
	screenshots, _ := BuildMetaDataScreenshotArgs("/tmp/urls.txt")
	gospider, _ := buildGoSpiderWildcardCommand("https://www.example.com", wildcardTestTool(t, "gospider"), nil)
	shots, _ := buildNucleiScreenshotCommand(wildcardTestTool(t, "nuclei-screenshot"), nil)
	subdomainizer, _ := buildSubdomainizerWildcardCommand("/tmp/x", "https://www.example.com", wildcardTestTool(t, "subdomainizer"), nil)
	katana, _ := katanaCompanyCommandArgs("https://www.example.com", companyToolFor(t, "katana_company"), nil)
	for name, argv := range map[string][]string{
		"metadata screenshots": screenshots,
		"gospider":             gospider,
		"nuclei screenshots":   shots,
		"subdomainizer":        subdomainizer,
		"katana company":       katana,
		"cewl":                 cewlArgs("https://www.example.com"),
		"linkfinder":           buildLinkFinderCommand(linkFinderInput{url: "https://www.example.com/a.js"}, LinkFinderURLConfig{}, ""),
	} {
		if _, _, ok := httpToolFor(argv); !ok {
			t.Errorf("%s would start without the target's header: %v", name, argv)
		}
	}
}

// Only NewTaggedDockerCommand adds the values, so no tool may be started around it.
func TestNoToolIsStartedAroundTheSharedStep(t *testing.T) {
	programs := map[string]bool{}
	for _, tool := range httpTools {
		programs[strconv.Quote(tool.program)] = true
	}
	allowed := map[string]string{
		"newTaggedDockerCommand":       "this is the shared step",
		"executeFuzzFlow":              "RenderFuzzStep writes them into the request",
		"runFuzzCanary":                "RenderFuzzStep writes them into the request",
		"DetectGraphQLEndpoints":       "adds them itself",
		"metabigorStdinCommandForTest": "asks an outside service",
		"nucleiScopeArgs":              "searches the templates",
		"CountNucleiCategoryTemplates": "counts the templates without running any",
	}
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || !strings.HasPrefix(sel.Sel.Name, "Command") {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "exec" {
					return true
				}
				if call.Ellipsis != token.NoPos && allowed[fn.Name.Name] == "" {
					t.Errorf("%s: %s starts a prepared command with exec.Command. Use NewTaggedDockerCommand, so a tool's requests "+
						"carry the target's header.", name, fn.Name.Name)
				}
				words := []string{}
				ast.Inspect(call, func(n ast.Node) bool {
					switch v := n.(type) {
					case *ast.BasicLit:
						words = append(words, v.Value)
					case *ast.Ident:
						words = append(words, v.Name)
					}
					return true
				})
				for i, word := range words {
					if i > 0 && strings.HasPrefix(word, `"`) && programs[word] && !strings.Contains(words[i-1], "pkill") && allowed[fn.Name.Name] == "" {
						t.Errorf("%s: %s starts %s with exec.Command. Use NewTaggedDockerCommand, so its requests carry the target's header.",
							name, fn.Name.Name, word)
					}
				}
				return true
			})
		}
	}
}

func TestToolsThatAskOutsideServicesNeverGetTheHeader(t *testing.T) {
	ctx := wildcardTestDB(t)
	run := WithTargetHTTP(ctx, targetWithHTTP(t, ctx, testTargetHTTP))
	for container := range containersThatSendNothing {
		argv := []string{"docker", "exec", "ars0n-framework-v2-" + container + "-1", container, "-d", "example.com"}
		if got := withTargetHTTPArgs(run, argv); !slices.Equal(got, argv) {
			t.Errorf("%s: %v", container, got)
		}
	}
}

// What a person typed for the tool wins, then the rate of the target counts.
func TestTheRateOfTheTargetIsWritten(t *testing.T) {
	for _, tc := range []struct {
		tool string
		rps  float64
		in   []string
		want []string
	}{
		{"katana", 5, []string{"-rl", "150"}, []string{"-rl", "150"}},
		{"katana", 5, []string{"-rl", "0"}, []string{"-rl", "5"}},
		{"katana", 5, []string{"-rl", "2"}, []string{"-rl", "2"}},
		{"katana", 5, nil, []string{"-rl", "5"}},
		{"katana", 5, []string{"-rlm", "600"}, []string{"-rlm", "600"}},
		{"katana", 0.5, []string{"-c", "10"}, []string{"-rl", "1", "-rd", "2", "-p", "1", "-c", "1"}},
		{"httpx", 0.5, nil, []string{"-rl", "1", "-delay", "2s", "-t", "1"}},
		{"nuclei", 5, []string{"-rate-limit", "10"}, []string{"-rate-limit", "10"}},
		{"nuclei", 5, []string{"-rld", "60s"}, []string{"-rl", "5"}},
		{"nuclei", 0.5, nil, []string{"-rl", "1", "-rld", "2s"}},
		{"nuclei", 5, []string{"-rl", "10", "-rld", "10s"}, []string{"-rl", "10", "-rld", "10s"}},
		{"ffuf", 5, []string{"-rate", "0"}, []string{"-rate", "5"}},
		{"ffuf", 0.5, []string{"-t", "40"}, []string{"-rate", "1", "-p", "2", "-t", "1"}},
		{"arjun", 5, nil, []string{"--rate-limit", "5"}},
		{"arjun", 0.5, nil, []string{"--rate-limit", "1", "-d", "2"}},
		{"x8", 4, []string{"-W", "2"}, []string{"--delay", "500", "-W", "2"}},
		{"x8", 4, []string{"-d", "900"}, []string{"-d", "900"}},
	} {
		i := slices.IndexFunc(httpTools, func(tool httpTool) bool { return tool.container == tc.tool })
		got, _ := httpTools[i].apply(toolArgs(slices.Clone(tc.in)), TargetHTTP{MaxRPS: tc.rps}, 0)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s at %v from %v: got %v, want %v", tc.tool, tc.rps, tc.in, got, tc.want)
		}
	}
}

// A rate that was typed may be higher than the one of the target, but not silently.
func TestATypedRateAboveTheTargetIsTold(t *testing.T) {
	for _, tc := range []struct {
		tool, in string
		told     bool
	}{
		{"katana", "-rl 150", true}, {"katana", "-rl 5", false}, {"katana", "", false},
		{"katana", "-rlm 600", true}, {"katana", "-rlm 120", false},
		{"nuclei", "-rl 10 -rld 10s", false}, {"nuclei", "-rl 100 -rld 10s", true},
		{"ffuf", "-rate 0", false}, {"arjun", "--rate-limit 50", true},
	} {
		i := slices.IndexFunc(httpTools, func(tool httpTool) bool { return tool.container == tc.tool })
		_, notes := httpTools[i].apply(strings.Fields(tc.in), TargetHTTP{MaxRPS: 5}, 0)
		if told := len(notes) == 1 && strings.Contains(notes[0], "more than the 5 you set"); told != tc.told || len(notes) > 1 {
			t.Errorf("%s %s: %v", tc.tool, tc.in, notes)
		}
	}
	for _, tool := range httpTools {
		if tool.limit == nil {
			continue
		}
		for _, rps := range []float64{0.5, 1, 7.5} {
			args, _ := tool.apply(nil, TargetHTTP{MaxRPS: rps}, 0)
			if _, notes := tool.apply(args, TargetHTTP{MaxRPS: rps}, 0); len(notes) != 0 {
				t.Errorf("%s at %v: its own rate was taken for a typed one: %v", tool.program, rps, notes)
			}
		}
	}
}

func TestCeWLSaysWhatItCannotSend(t *testing.T) {
	i := slices.IndexFunc(httpTools, func(tool httpTool) bool { return tool.container == "cewl" })
	args, notes := httpTools[i].apply(nil, TargetHTTP{HeaderName: "X-Contact", HeaderValue: "https://example.com/me"}, 0)
	if len(args) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "X-Contact was not sent") {
		t.Errorf("got %v, %v", args, notes)
	}
}

func TestAScreenshotTakesTheUserAgentAsAVariable(t *testing.T) {
	i := slices.IndexFunc(httpTools, func(tool httpTool) bool { return tool.container == "nuclei" })
	args, _ := httpTools[i].apply(toolArgs{"-t", screenshotByNameTemplate}, testTargetHTTP, 0)
	if argvValue(args, "-V") != "agent=Tester/1 (a; b)" {
		t.Errorf("the template would send its own User-Agent: %v", args)
	}
	args, _ = httpTools[i].apply(toolArgs{"-t", "/root/nuclei-templates/headless/screenshot.yaml"}, testTargetHTTP, 0)
	if slices.Contains(args, "-V") || !slices.Contains(args, "User-Agent: Tester/1 (a; b)") {
		t.Errorf("the browser takes the User-Agent as a header: %v", args)
	}
}

func TestAScreenshotHasAUserAgentWithoutOneInTheSettings(t *testing.T) {
	i := slices.IndexFunc(httpTools, func(tool httpTool) bool { return tool.container == "nuclei" })
	for _, template := range []string{"/root/nuclei-templates/headless/screenshot.yaml", screenshotByNameTemplate} {
		args, _ := httpTools[i].apply(toolArgs{"-t", template}, TargetHTTP{}, 0)
		if !slices.Contains(args, "User-Agent: "+browserUserAgent) {
			t.Errorf("Nuclei would pick one at random: %v", args)
		}
	}
	if args, _ := httpTools[i].apply(toolArgs{"-t", "/root/nuclei-templates/http/"}, TargetHTTP{}, 0); slices.Contains(args, "User-Agent: "+browserUserAgent) {
		t.Errorf("a normal scan keeps the User-Agent of Nuclei: %v", args)
	}
}

func TestABrowserIsNotGivenAHostHeader(t *testing.T) {
	target := TargetHTTP{AskFor: "vpn.northwind.example", AskAt: "203.0.113.27"}
	for _, tool := range httpTools {
		if tool.container != "nuclei" && tool.container != "katana" {
			continue
		}
		args, notes := tool.apply(toolArgs{"-u", "https://203.0.113.27", "-headless"}, target, 0)
		if slices.Contains(args, "Host: vpn.northwind.example") || len(notes) != 1 || !strings.Contains(notes[0], target.AskFor) {
			t.Errorf("%s: the browser would open nothing: %v, %v", tool.container, args, notes)
		}
		if args, _ = tool.apply(toolArgs{"-u", "https://203.0.113.27"}, target, 0); !slices.Contains(args, "Host: vpn.northwind.example") {
			t.Errorf("%s does not ask for the name: %v", tool.container, args)
		}
	}
}

// ---------------------------------------------------------------------------
// Where the values come from
// ---------------------------------------------------------------------------

func targetWithHTTP(t *testing.T, ctx context.Context, values TargetHTTP) string {
	t.Helper()
	id := wildcardTestTarget(t, ctx, "URL", "https://"+strings.ToLower(t.Name()[:4])+strconv.FormatInt(time.Now().UnixNano(), 36)+".example.com", "workspace", nil)
	// The scans in these tests ask example.com and hosts below it.
	testExec(t, ctx, `UPDATE scope_targets SET whole_domain = TRUE WHERE id = $1`, id)
	setTargetHTTP(t, ctx, id, values)
	return id
}

func setTargetHTTP(t *testing.T, ctx context.Context, id string, values TargetHTTP) {
	t.Helper()
	mode := "replace"
	if values.Tag != "" {
		mode = "append"
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_target_engagement_config
			(scope_target_id, custom_header_name, custom_header_value, custom_user_agent, user_agent_mode, max_rps)
		VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), NULLIF($4, ''), $5, NULLIF($6::numeric, 0))`,
		id, values.HeaderName, values.HeaderValue, firstNonEmpty(values.Tag, values.UserAgent), mode, values.MaxRPS); err != nil {
		t.Fatal(err)
	}
}

func setGlobalHTTP(t *testing.T, ctx context.Context, header, agent string) {
	t.Helper()
	set := func(header, agent any) {
		if _, err := dbPool.Exec(ctx, `UPDATE user_settings SET custom_header = $1, custom_user_agent = $2`, header, agent); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO user_settings (custom_header) SELECT '' WHERE NOT EXISTS (SELECT 1 FROM user_settings)`); err != nil {
		t.Fatal(err)
	}
	set(header, agent)
	t.Cleanup(func() { set("", "") })
}

func TestValuesComeFromTheTargetThenItsParentThenSettings(t *testing.T) {
	ctx := wildcardTestDB(t)
	setGlobalHTTP(t, ctx, "X-Global: g", "Global/1")
	parent := targetWithHTTP(t, ctx, TargetHTTP{HeaderName: "X-Parent", HeaderValue: "p", MaxRPS: 3})
	child := targetWithHTTP(t, ctx, TargetHTTP{UserAgent: "Child/1"})
	if _, err := dbPool.Exec(ctx, `UPDATE scope_targets SET parent_id = $1 WHERE id = $2`, parent, child); err != nil {
		t.Fatal(err)
	}
	alone := targetWithHTTP(t, ctx, TargetHTTP{})
	for id, want := range map[string]TargetHTTP{
		parent: {HeaderName: "X-Parent", HeaderValue: "p", UserAgent: "Global/1", MaxRPS: 3},
		child:  {HeaderName: "X-Parent", HeaderValue: "p", UserAgent: "Child/1", MaxRPS: 3},
		alone:  {HeaderName: "X-Global", HeaderValue: "g", UserAgent: "Global/1"},
		"":     {HeaderName: "X-Global", HeaderValue: "g", UserAgent: "Global/1"},
	} {
		if got, err := LoadTargetHTTP(id); err != nil || got != want {
			t.Errorf("got %+v, %v, want %+v", got, err, want)
		}
	}
}

func TestATargetWithNothingSetChangesNothing(t *testing.T) {
	ctx := wildcardTestDB(t)
	setGlobalHTTP(t, ctx, "", "")
	if got, err := LoadTargetHTTP(targetWithHTTP(t, ctx, TargetHTTP{})); err != nil || !got.isEmpty() {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestAToolDoesNotStartWhenTheValuesCannotBeRead(t *testing.T) {
	ctx := wildcardTestDB(t)
	broken := WithTargetHTTP(ctx, "not-a-uuid")
	cmd, stop := NewTaggedDockerCommand(broken, "", []string{"docker", "exec", "ars0n-framework-v2-katana-1", "katana", "-u", "x"})
	stop()
	if cmd.Err == nil || !strings.Contains(cmd.Err.Error(), "nothing was sent") {
		t.Errorf("got %v", cmd.Err)
	}
	cmd, stop = NewTaggedDockerCommand(broken, "", []string{"docker", "exec", "ars0n-framework-v2-subfinder-1", "subfinder"})
	stop()
	if cmd.Err != nil && strings.Contains(cmd.Err.Error(), "nothing was sent") {
		t.Errorf("a tool that never sends the header was stopped: %v", cmd.Err)
	}
}

// ---------------------------------------------------------------------------
// Requests the framework sends itself
// ---------------------------------------------------------------------------

type seenRequests struct {
	mu   sync.Mutex
	all  []*http.Request
	when []time.Time
}

func (s *seenRequests) take() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.all
	s.all, s.when = nil, nil
	return out
}

func recordingServer(t *testing.T) (*httptest.Server, *seenRequests) {
	t.Helper()
	seen := &seenRequests{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.mu.Lock()
		seen.all, seen.when = append(seen.all, r), append(seen.when, time.Now())
		seen.mu.Unlock()
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "/landed", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, seen
}

// A site with a certificate for another name answers all the same, and the answer belongs in the results.
func TestASiteWithAWrongCertificateStillAnswers(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "lab")
		_, _ = io.WriteString(w, "<title>Northwind shop</title>")
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	if info, match := getHTTPInfo(t.Context(), nil, host, "northwind"); info == nil || info.StatusCode != 200 || info.Title != "Northwind shop" || !match {
		t.Errorf("root domains: got %+v, company match %v", info, match)
	}
	if status, title, server := getHTTPInfoFast(t.Context(), host); status != 200 || title != "Northwind shop" || server != "lab" {
		t.Errorf("attack surface: got %d, %q, %q", status, title, server)
	}
}

func TestTheFrameworksOwnRequestsCarryTheHeader(t *testing.T) {
	ctx := wildcardTestDB(t)
	values := testTargetHTTP
	values.MaxRPS = 0
	targetID := targetWithHTTP(t, ctx, values)
	run := WithTargetHTTP(ctx, targetID)
	srv, seen := recordingServer(t)
	jar, _ := cookiejar.New(nil)
	scope := scopeFor("127.0.0.1")
	scope.http = newTargetHTTPSource(targetID)
	raw := "GET /hop HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n"

	for name, send := range map[string]func(){
		"scan client": func() {
			NewScanClient(NewHostBudget(), time.Second, "", nil).WithScope(scope).
				Do(ctx, ScanRequest{URL: srv.URL, Method: "GET"})
		},
		"scan client without a scope": func() {
			NewScanClient(NewHostBudget(), time.Second, "", nil).Do(run, ScanRequest{URL: srv.URL, Method: "GET"})
		},
		"status check":     func() { fetchStatusCode(run, srv.URL) },
		"crawl start":      func() { _, _, _ = seedAnswer(run, srv.URL, crawlAuth{}) },
		"fuzz preflight":   func() { preflightTarget(run, srv.URL+"/hop", nil) },
		"investigate":      func() { getHTTPInfo(run, nil, strings.TrimPrefix(srv.URL, "http://"), "") },
		"attack surface":   func() { getHTTPInfoFast(run, strings.TrimPrefix(srv.URL, "http://")) },
		"auth flow":        func() { _, _, _, _, _, _ = sendRawRequestFor(targetID, raw, srv.URL, jar) },
		"repeater":         func() { executeReplaySend(targetID, raw, srv.URL, false) },
		"repeater, chain":  func() { runReplayRedirectChain(targetID, raw, srv.URL, jar, 3, func(string) string { return "" }) },
		"endpoint details": func() { investigateEndpointCtx(run, "", srv.URL+"/hop", srv.URL+"/hop", "GET", nil, nil, nil) },
	} {
		send()
		requests := seen.take()
		if len(requests) == 0 {
			t.Errorf("%s: sent nothing", name)
		}
		for _, r := range requests {
			if r.Header.Get("X-Bug-Bounty") != "tester" || r.Header.Get("User-Agent") != "Tester/1 (a; b)" {
				t.Errorf("%s: %s went out with %q and %q", name, r.URL.Path, r.Header.Get("X-Bug-Bounty"), r.Header.Get("User-Agent"))
			}
		}
	}
}

func TestTheWAFProbeGetsTheTargetsHeader(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := targetWithHTTP(t, ctx, testTargetHTTP)
	raw, err := resolveProbeConfig(targetID, "https://www.example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Target struct {
			HTTP map[string]any `json:"http"`
		} `json:"target"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"header_name": "X-Bug-Bounty", "header_value": "tester", "user_agent": "Tester/1 (a; b)", "max_rps": 4.0}
	if !reflect.DeepEqual(cfg.Target.HTTP, want) {
		t.Errorf("got %v", cfg.Target.HTTP)
	}
	if _, err := resolveProbeConfig("not-a-uuid", "https://www.example.com/", nil); err == nil {
		t.Error("the probe would run without the header")
	}
}

func TestTheSessionKeeperGetsTheTargetsHeader(t *testing.T) {
	ctx := wildcardTestDB(t)
	desired, err := keeperDesiredFor(ctx, SessionKeeper{ID: uuid.NewString(), ScopeTargetID: targetWithHTTP(t, ctx, testTargetHTTP)})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"X-Bug-Bounty": "tester", "user-agent": "Tester/1 (a; b)"}
	if !reflect.DeepEqual(desired.ProgramHeaders, want) || desired.MaxRPS != 4 {
		t.Errorf("got %v at %v per second", desired.ProgramHeaders, desired.MaxRPS)
	}
}

// filesWithOwnRequests are the files that make HTTP requests without a label call of their own.
var filesWithOwnRequests = map[string]string{
	"announcedRanges.go":   "outside service",
	"apiPopulatorUtils.go": "outside service", "burpsuiteUtils.go": "outside service", "censysCompanyUtils.go": "outside service",
	"companyDomainUtils.go": "outside service", "companyWireRootDomains.go": "outside service",
	"companyWireRootDomainsApi.go": "outside service", "dbImportExport.go": "outside service",
	"domainRecords.go":       "outside service (IANA and public RDAP registries; never carries target headers or cookies)",
	"githubReconUtils.go":    "outside service",
	"hackeroneProxyUtils.go": "outside service", "oobWebhook.go": "outside service", "redirectPayloads.go": "outside service",
	"securitytrailsCompanyUtils.go": "outside service", "shodanCompanyUtils.go": "outside service",
	"subdomainScrapingUtils.go": "outside service",

	"httpNoFollow.go": "builds clients for others", "safeHTTP.go": "builds clients for others", "vectorCanary.go": "the framework's own oracle",
	"customToolBroker.go": "the framework's own docker broker",

	"authFlowsUtils.go":  "sendRawRequestFor labels the text first",
	"detectedFlowRun.go": "takes the values with the run's settings",
	"flowConditions.go":  "takes the values with the run's settings",
	"triageEncode.go":    "the run labels its templates",
	"triagePrelude.go":   "the run labels its templates",
	"triageRun.go":       "labels its templates with addToTemplate",
}

// Every request the server makes itself needs labelRequest, or a line above that says why not.
func TestEveryHTTPClientIsClassified(t *testing.T) {
	opens := regexp.MustCompile(`(?m)^[^/\n"]*(http\.Client\{|http\.Get\(|http\.Post\(|http\.DefaultClient|http\.NewRequest)`)
	labels := regexp.MustCompile(`labelRequest\(|\.addToRequest\(`)
	raw := regexp.MustCompile(`(?m)^[^/\n]*sendRawRequest(WithNote)?\(`)
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if opens.Match(source) && !labels.Match(source) && filesWithOwnRequests[name] == "" {
			t.Errorf("%s makes HTTP requests. Call labelRequest on those that go to a target, or add the file to filesWithOwnRequests.", name)
		}
		if raw.Match(source) && name != "authFlowsUtils.go" && name != "engagementTools.go" {
			t.Errorf("%s: use sendRawRequestFor, which adds the target's header", name)
		}
	}
}

func TestARecordedRequestKeepsWhatItAlreadyCarries(t *testing.T) {
	raw := "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Recorded/1\r\nX-Bug-Bounty: mine\r\n\r\nbody"
	if got := testTargetHTTP.addToRawRequest(raw); got != raw {
		t.Errorf("got %q", got)
	}
	tagged := TargetHTTP{UserAgent: "Default/1 tag", Tag: "tag"}.addToRawRequest(raw)
	if value, _ := getRawRequestHeader(tagged, "User-Agent"); value != "Recorded/1 tag" || !strings.HasSuffix(tagged, "\r\n\r\nbody") {
		t.Errorf("got %q", tagged)
	}
}

func TestOwnRequestsKeepTheRate(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := targetWithHTTP(t, ctx, TargetHTTP{MaxRPS: 10})
	srv, seen := recordingServer(t)
	run := WithTargetHTTP(ctx, targetID)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fetchStatusCode(run, srv.URL)
			_, _, _, _, _, _ = sendRawRequestFor(targetID, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", srv.URL, nil)
		}()
	}
	wg.Wait()
	first, last := seen.when[0], seen.when[len(seen.when)-1]
	if len(seen.when) != 8 || last.Sub(first) < 600*time.Millisecond {
		t.Errorf("%d requests in %v at a limit of 10 per second", len(seen.when), last.Sub(first))
	}
}

func TestATriageRunLabelsItsRequests(t *testing.T) {
	template := RequestTemplate{Headers: [][2]string{{"User-Agent", "Recorded/1"}, {"Accept", "*/*"}}}
	testTargetHTTP.addToTemplate(&template)
	want := [][2]string{{"User-Agent", "Tester/1 (a; b)"}, {"Accept", "*/*"}, {"X-Bug-Bounty", "tester"}}
	if !reflect.DeepEqual(template.Headers, want) {
		t.Errorf("got %v", template.Headers)
	}
}
