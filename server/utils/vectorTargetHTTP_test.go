package utils

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
)

// These tools have no option for the value, which their run notes and docs/reference/custom-http.md say.
var (
	attackToolsWithoutAHeader = []string{"cacheboom", "http2smugl", "lfihunt", "mantra", "snallygaster"}
	attackToolsWithoutAnAgent = []string{"cacheboom", "http2smugl", "lfihunt"}
)

const vectorTestJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.vYy1jZrYp1mZJxCy0Q9mYf6bQGkZkZk0b0Z0Z0Z0Z0Q"

// composedAttack is everything a tool is started with for one target: its command and its input file.
func composedAttack(t *testing.T, tool VectorTool, scopeTargetID string, settings map[string]any) (string, []string) {
	t.Helper()
	v := VectorInput{ScopeTargetID: scopeTargetID, Method: "GET", Scheme: "https", Domain: "www.example.com", Port: 443,
		Path: "/item", InsertionPoint: "query", Parameters: []string{"q"}, ObservedValues: map[string]string{"q": "1"},
		EvidenceURL: "https://www.example.com/item?q=1", Token: "tok1", VectorID: "v1"}
	if len(tool.Runs) > 0 {
		v.Run = tool.Runs[0]
	}
	switch tool.Key {
	case "graphql-cop", "clairvoyance", "graphw00f":
		v.EvidenceURL, v.Path, v.InsertionPoint = "https://www.example.com/graphql", "/graphql", "endpoint"
	case "jwt-tool":
		settings["targetURL"] = "https://www.example.com/me"
		if settings["headers"] == nil {
			settings["headers"] = []any{}
		}
		settings["headers"] = append(settings["headers"].([]any), "Authorization: Bearer "+vectorTestJWT)
		v.RawRequestOverride = vectorTestJWT
	case "upload-bypass":
		settings["extension"], settings["success"] = "php", "uploaded"
		v.RawRequestOverride = "POST /up HTTP/1.1\r\nHost: www.example.com\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n" +
			"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nxyz\r\n--B--\r\n"
	}
	in, settings, notes, err := applyVectorTargetHTTP(tool, v, settings)
	if err != nil {
		t.Fatal(err)
	}
	args, refused := tool.Compose(in, settings, "/tmp/out")
	if args == nil {
		t.Fatalf("%s: no command: %v", tool.Key, refused)
	}
	all := strings.Join(args, " ")
	switch tool.Key {
	case "nuclei-dast":
		record, _ := NucleiBodyRecord(in)
		all += "\n" + record
	case "upload-bypass":
		request, _ := MarkUploadRequest(in.RawRequestOverride)
		all += "\n" + request
	case "ssrfmap":
		request, _, _ := ssrfmapRequest(in)
		all += "\n" + request
	}
	return all, notes
}

// A new attack tool fails here until it says how it takes the header.
func TestEveryAttackToolCarriesTheTargetsHeader(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := targetWithHTTP(t, ctx, testTargetHTTP)
	for _, tool := range VectorTools() {
		t.Run(tool.Key, func(t *testing.T) {
			how, ok := vectorHTTPTools[tool.Key]
			if !ok {
				t.Fatal("add a line to vectorHTTPTools, so its requests carry the target's header, User-Agent and rate")
			}
			if how.sender {
				return // TestTheFrameworksOwnRequestsCarryTheHeader covers the ScanClient it sends with
			}
			composed, notes := composedAttack(t, tool, targetID, map[string]any{})
			for _, value := range []struct {
				name, text string
				without    []string
			}{
				{"X-Bug-Bounty", "tester", attackToolsWithoutAHeader},
				{"User-Agent", "Tester/1 (a; b)", attackToolsWithoutAnAgent},
			} {
				sent := strings.Count(composed, value.text)
				said := strings.Count(strings.Join(notes, " "), "Your "+value.name+" was not sent")
				if slices.Contains(value.without, tool.Key) {
					if sent != 0 || said != 1 {
						t.Errorf("%s cannot be sent, so the run has to say so once: %v\n%s", value.name, notes, composed)
					}
				} else if sent == 0 || said != 0 {
					t.Errorf("%s is missing: %v\n%s", value.name, notes, composed)
				}
			}

			if how.headers == "" {
				return
			}
			write := func(name, value string) string { return name + ": " + value }
			if how.write != nil {
				write = func(name, value string) string { return how.write(name, value, nil) }
			}
			var own any = []any{write("X-Bug-Bounty", "mine"), write("User-Agent", "Mine/1")}
			if how.joined != "" {
				own = strings.Join([]string{write("X-Bug-Bounty", "mine"), write("User-Agent", "Mine/1")}, how.joined)
			}
			composed, _ = composedAttack(t, tool, targetID, map[string]any{how.headers: own})
			command, _, _ := strings.Cut(composed, "\n{") // the request Nuclei fuzzes, which -H overrides
			if strings.Contains(command, "tester") || strings.Contains(command, "Tester/1") || !strings.Contains(command, "mine") {
				t.Errorf("headers set for the tool itself have to win:\n%s", command)
			}
		})
	}
}

func TestTheHelpPageListsWhatToolsCannotDo(t *testing.T) {
	page, err := os.ReadFile("../docs/reference/custom-http.md")
	if err != nil {
		t.Fatal(err)
	}
	lineWith := func(text string) string {
		for line := range strings.Lines(string(page)) {
			if strings.Contains(line, text) {
				return strings.ToLower(line)
			}
		}
		t.Fatalf("no line with %q", text)
		return ""
	}
	noRate := lineWith("**No option for a rate:**")
	noHeader := lineWith("| The header and the User-Agent. |") + lineWith("| The header. ")
	for _, tool := range VectorTools() {
		how, name := vectorHTTPTools[tool.Key], strings.ToLower(tool.Name)
		if listed := strings.Contains(noRate, name); listed != (how.limit == nil && !how.sender) {
			t.Errorf("%s: listed as without a rate option is %v", tool.Name, listed)
		}
		if listed := strings.Contains(noHeader, name); listed != slices.Contains(attackToolsWithoutAHeader, tool.Key) {
			t.Errorf("%s: listed as without a header is %v", tool.Name, listed)
		}
	}
	for _, tool := range httpTools {
		if listed := strings.Contains(noRate, tool.container); listed != (tool.limit == nil) {
			t.Errorf("%s: listed as without a rate option is %v", tool.container, listed)
		}
		if listed := strings.Contains(noHeader, tool.container); listed != (len(tool.headers) == 0) {
			t.Errorf("%s: listed as without a header is %v", tool.container, listed)
		}
	}
}

func TestAttackToolsKeepTheRateOfTheTarget(t *testing.T) {
	for _, tc := range []struct {
		tool string
		rps  float64
		in   map[string]any
		want map[string]any
		slow bool // the tool cannot go this slow
	}{
		{tool: "sqlmap", rps: 2, want: map[string]any{"delay": 0.5}},
		{tool: "sqlmap", rps: 2, in: map[string]any{"threads": 4}, want: map[string]any{"threads": 4, "delay": 2.0}},
		{tool: "sqlmap", rps: 2, in: map[string]any{"delay": 3}, want: map[string]any{"delay": 3}},
		{tool: "ghauri", rps: 2, want: map[string]any{"delay": 1.0}},
		{tool: "commix", rps: 2, want: map[string]any{"delay": 1.0}},
		{tool: "nomore403", rps: 2, want: map[string]any{"hostDelay": 500.0}},
		{tool: "jwt-tool", rps: 2, want: map[string]any{"rate": 120.0}},
		{tool: "sqlmap", rps: 2, in: map[string]any{"delay": 0.1}, want: map[string]any{"delay": 0.1}},
		{tool: "dalfox", rps: 2, in: map[string]any{"rateLimit": 50}, want: map[string]any{"rateLimit": 50}},
		{tool: "dalfox", rps: 2, in: map[string]any{"rateLimit": 0}, want: map[string]any{"rateLimit": 2.0}},
		{tool: "dalfox", rps: 0.5, want: map[string]any{"rateLimit": 1.0}, slow: true},
		{tool: "wcvs", rps: 0.5, want: map[string]any{"reqrate": 0.5}},
	} {
		got := map[string]any{}
		for key, value := range tc.in {
			got[key] = value
		}
		kept := vectorHTTPTools[tc.tool].limit(got, tc.rps)
		for key, value := range tc.want {
			if got[key] != value || len(got) != len(tc.want) || kept == tc.slow {
				t.Errorf("%s at %v from %v: got %v (kept %v), want %v", tc.tool, tc.rps, tc.in, got, kept, tc.want)
			}
		}
	}
}

func TestWCVSGetsEveryHeader(t *testing.T) {
	args, files := wcvsLists([]string{"-u", "x", "--setheaders", "A: 1", "--setcookies", "c=1", "--setheaders", "B: 2"}, "/tmp/out")
	if got := strings.Join(args, " "); got != "-u x --setcookies c=1 --setheaders file:/tmp/out.setheaders" ||
		files["/tmp/out.setheaders"] != "A: 1\nB: 2\n" || len(files) != 1 {
		t.Errorf("got %s and %q", got, files)
	}
}

func TestTheInjectedHeaderIsNotReplaced(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := targetWithHTTP(t, ctx, testTargetHTTP)
	for _, name := range []string{"User-Agent", "X-Bug-Bounty"} {
		v := VectorInput{ScopeTargetID: targetID, InsertionPoint: "header", Parameters: []string{name}}
		tool, _ := VectorToolByKey("sqlmap")
		_, settings, _, err := applyVectorTargetHTTP(tool, v, nil)
		if err != nil {
			t.Fatal(err)
		}
		if name == "User-Agent" && settings["userAgent"] != nil || name == "X-Bug-Bounty" && settings["header"] != nil {
			t.Errorf("%s is what the tool tests, but the setting replaced it: %v", name, settings)
		}
	}
}

// The header that names the tester is not a login, so it must not be counted as one.
func TestTheTargetsHeaderIsNotACredential(t *testing.T) {
	ctx := wildcardTestDB(t)
	tool, _ := VectorToolByKey("commix")
	v := VectorInput{ScopeTargetID: targetWithHTTP(t, ctx, testTargetHTTP), Domain: "www.example.com"}
	v, settings, _, err := applyVectorTargetHTTP(tool, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := cmdiCredentialsFor(v, settings, "").Sources; len(settingValues(settings["header"])) == 0 || len(got) != 0 {
		t.Errorf("settings %v count as credentials: %v", settings, got)
	}
}

func TestAnAttackDoesNotStartWhenTheValuesCannotBeRead(t *testing.T) {
	wildcardTestDB(t)
	tool, _ := VectorToolByKey("dalfox")
	if _, _, _, err := applyVectorTargetHTTP(tool, VectorInput{ScopeTargetID: "not-a-uuid"}, nil); err == nil {
		t.Error("the tool would run without the header")
	}
}

func TestRunNotesSayOnceWhatWasNotSent(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := targetWithHTTP(t, ctx, testTargetHTTP)
	var scanID string
	if err := dbPool.QueryRow(ctx, `INSERT INTO vector_scans (id, scope_target_id, tool, status)
		VALUES (gen_random_uuid(), $1, 'cacheboom', 'running') RETURNING id::text`, targetID).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	tool, _ := VectorToolByKey("cacheboom")
	recordTargetHTTPNotes(context.Background(), scanID, targetID, tool, nil)
	recordTargetHTTPNotes(context.Background(), scanID, targetID, tool, nil)
	var advice string
	if err := dbPool.QueryRow(ctx, `SELECT rate_advice FROM vector_scans WHERE id = $1`, scanID).Scan(&advice); err != nil {
		t.Fatal(err)
	}
	if strings.Count(advice, "Your X-Bug-Bounty was not sent") != 1 {
		t.Errorf("got %q", advice)
	}
}
