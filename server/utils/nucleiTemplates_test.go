package utils

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

const nucleiTemplateKeys = `/root/nuclei-templates/http/cves/2024/CVE-2024-0001.yaml:id: CVE-2024-0001
/root/nuclei-templates/http/exposures/old-file-name.yaml:id: exposed-config
/root/nuclei-templates/headless/screenshot.yaml:id: screenshot
/root/nuclei-templates/headless/screenshot.yaml:headless:
/root/nuclei-templates/code/check-host.yaml:id: check-host
/root/nuclei-templates/code/check-host.yaml:self-contained: true
/root/nuclei-templates/code/check-host.yaml:code:
/root/nuclei-templates/dast/xss.yaml:id: reflected-xss
`

func forgetNucleiTemplates(t *testing.T) {
	t.Helper()
	forget := func() {
		nucleiTemplateCache.mu.Lock()
		defer nucleiTemplateCache.mu.Unlock()
		nucleiTemplateCache.templates = nil
	}
	forget()
	t.Cleanup(forget)
}

func TestPickedNucleiTemplates(t *testing.T) {
	all := parseNucleiTemplates(nucleiTemplateKeys)
	if len(all) != 5 {
		t.Fatalf("read %d templates, want 5: %v", len(all), all)
	}
	for id, want := range map[string]string{
		"cve-2024-0001":  "http/cves/2024/CVE-2024-0001.yaml",
		"exposed-config": "http/exposures/old-file-name.yaml",
		"old-file-name":  "http/exposures/old-file-name.yaml", // how the window used to save it
		"CVE-2024-*":     "http/cves/2024/CVE-2024-0001.yaml",
		"check-host":     "",
		"reflected-xss":  "",
		"no-such-id":     "",
	} {
		picked, missing := pickNucleiTemplates(all, []string{id, id})
		if want == "" {
			if len(picked) != 0 || !slices.Contains(missing, id) {
				t.Errorf("%s cannot run and has to be named, got %v and missing %v", id, picked, missing)
			}
		} else if len(picked) != 1 || picked[0].Path != want || len(missing) != 0 {
			t.Errorf("%s gave %v, missing %v, want %s", id, picked, missing, want)
		}
	}
}

// One uploaded template next to a category once made Nuclei stop with "no templates provided for scan".
func TestWhatIsTickedInNucleiIsWhatRuns(t *testing.T) {
	browser := NucleiTemplate{ID: "screenshot", Path: "headless/screenshot.yaml", Browser: true}
	plain := NucleiTemplate{ID: "plain", Path: "http/plain.yaml"}
	for name, test := range map[string]struct {
		choice  nucleiChoice
		want    []string
		browser []bool
	}{
		"nothing chosen":         {nucleiChoice{}, []string{"categories"}, []bool{false}},
		"a category":             {nucleiChoice{categories: []string{"cves"}}, []string{"categories"}, []bool{false}},
		"an upload":              {nucleiChoice{categories: []string{"custom"}, own: 1}, []string{"uploaded"}, []bool{false}},
		"an upload and category": {nucleiChoice{categories: []string{"cves", "custom"}, own: 1}, []string{"uploaded", "categories"}, []bool{false, false}},
		"all three":              {nucleiChoice{categories: []string{"cves"}, own: 1, picked: []NucleiTemplate{plain}}, []string{"picked", "uploaded", "categories"}, []bool{false, false, false}},
		"the browser category":   {nucleiChoice{categories: []string{"headless"}}, []string{"categories"}, []bool{true}},
		"a browser template":     {nucleiChoice{categories: []string{"cves"}, picked: []NucleiTemplate{browser}}, []string{"picked", "categories"}, []bool{true, false}},
		"an uploaded browser":    {nucleiChoice{own: 1, ownBrowser: true}, []string{"uploaded"}, []bool{true}},
		"the browser protocol": {nucleiChoice{categories: []string{"cves"}, config: map[string]any{"protocol_types": []any{"headless"}}},
			[]string{"categories"}, []bool{true}},
		"the browser option": {nucleiChoice{categories: []string{"cves"}, config: map[string]any{"headless": true}}, []string{"categories"}, []bool{true}},
	} {
		passes := withNucleiDefaults(test.choice, len(test.choice.picked)+test.choice.own).passes()
		if len(passes) != len(test.want) {
			t.Errorf("%s: %d runs, want %v", name, len(passes), test.want)
			continue
		}
		for i, pass := range passes {
			if !strings.Contains(pass.what, test.want[i]) || pass.browser != test.browser[i] {
				t.Errorf("%s: run %d is %q with browser %t, want %s and %t", name, i, pass.what, pass.browser, test.want[i], test.browser[i])
			}
			narrowed := argvIndex(pass.args, "-tags") >= 0 || argvIndex(pass.args, "-severity") >= 0
			if narrowed != strings.Contains(pass.what, "categories") {
				t.Errorf("%s: only the categories are narrowed by tag and severity, got %v", name, pass.args)
			}
		}
	}
	passes := nucleiChoice{categories: []string{"cves"}, picked: []NucleiTemplate{plain}}.passes()
	if got := argvValue(passes[1].args, "-eid"); got != "plain" {
		t.Errorf("a picked template would run twice: %v", passes[1].args)
	}
}

func TestNucleiScanRunsEveryChoiceAndSaysWhatDidNotRun(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	forgetNucleiTemplates(t)
	answerDocker(t,
		dockerReply{When: " grep -rE ", Out: nucleiTemplateKeys},
		dockerReply{When: "_0.jsonl -", Err: "[INF] Templates loaded for current scan: 1"},
		dockerReply{When: "_1.jsonl -", Err: "[WRN] Excluded 1 code template[s] (disabled as default), use -code option to run code templates.\n[INF] Templates loaded for current scan: 1"},
		dockerReply{When: "_2.jsonl -", Err: "[INF] Templates loaded for current scan: 963"},
		dockerReply{When: "_0.jsonl", Out: `{"template-id":"exposed-config"}`},
		dockerReply{When: "_1.jsonl", Out: `{"template-id":"mine"}` + "\n"},
		dockerReply{When: "_2.jsonl", Out: `{"template-id":"tech"}` + "\n"},
	)
	target := targetWithHTTP(t, ctx, TargetHTTP{})
	scan := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO nuclei_scans (scan_id, scope_target_id, status, targets, templates, error) VALUES ($1, $2, 'running', '{}', '{}', 'One asset was skipped.')`, scan, target)
	out := filepath.Join(t.TempDir(), "out")
	var command string
	log := dockerCommands(t, func() {
		var err error
		command, err = executeNucleiScan(context.Background(), scan, []string{"https://a.example.com"}, []string{"technologies", "custom"}, nil,
			[]string{"old-file-name", "check-host"}, nil, nil,
			[]map[string]any{{"name": "one.yaml", "content": "id: one"}, {"name": "two.yaml", "content": "id: two\ncode:"}}, nil, out, nil, target)
		if err != nil {
			t.Error(err)
		}
	})
	picked := commandWith(t, log, "-jsonl", "http/exposures/old-file-name.yaml")
	uploaded := commandWith(t, log, "-jsonl", "-t /tmp/custom_templates_")
	category := commandWith(t, log, "-jsonl", "-tags tech")
	if argvIndex(picked, "-tags") >= 0 || argvIndex(uploaded, "-severity") >= 0 || argvValue(category, "-severity") == "" {
		t.Errorf("the filters belong to the categories only:\n%s", log)
	}
	for _, line := range []string{"-tags tech", "# Ran the picked templates: 1.", "# Ran the templates from the categories: 963."} {
		if !strings.Contains(command, line) {
			t.Errorf("the stored command does not say %q:\n%s", line, command)
		}
	}
	note := strings.Join(companyColumn(t, ctx, `SELECT COALESCE(error, '') FROM nuclei_scans WHERE scan_id = $1`, scan), "")
	for _, part := range []string{"One asset was skipped.", "check-host", "Only 1 of the 2 uploaded templates ran.", "-code"} {
		if !strings.Contains(note, part) {
			t.Errorf("the scan does not say %q: %q", part, note)
		}
	}
	results, err := os.ReadFile(out)
	if err != nil || strings.Count(string(results), "\n") != 3 {
		t.Errorf("the findings of the three runs were not joined: %q %v", results, err)
	}
}

func TestNucleiScanStopsWhenNothingCouldRun(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	answerDocker(t, dockerReply{When: " -jsonl ", Err: "[FTL] Could not run nuclei: no templates provided for scan", Exit: 1})
	_, err := executeNucleiScan(ctx, "", []string{"https://a.example.com"}, []string{"cves"}, nil, nil, nil, nil, nil, nil,
		filepath.Join(t.TempDir(), "out"), nil, targetWithHTTP(t, ctx, TargetHTTP{}))
	if err == nil || !strings.Contains(err.Error(), "no templates provided for scan") {
		t.Errorf("got %v", err)
	}
}

// A denied path stays out of every run of a scan. Nuclei runs what is named with -it also when -et leaves
// it out, so a picked or uploaded template has to be taken out before.
func TestNucleiAsksForNoDeniedPathInAnyRun(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	forgetNucleiTemplates(t)
	answerDocker(t,
		dockerReply{When: " grep -rliE ", Out: "/root/nuclei-templates/http/exposures/old-file-name.yaml\n"},
		dockerReply{When: " grep -rE ", Out: nucleiTemplateKeys},
		dockerReply{When: " -jsonl ", Err: "[INF] Templates loaded for current scan: 1"})
	target := targetWithHTTP(t, ctx, TargetHTTP{})
	saveRules(t, ctx, target, "!/admin", "!cdn.example.com")
	scan := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO nuclei_scans (scan_id, scope_target_id, status, targets, templates) VALUES ($1, $2, 'running', '{}', '{}')`, scan, target)
	var address string
	if err := dbPool.QueryRow(ctx, `SELECT scope_target FROM scope_targets WHERE id = $1`, target).Scan(&address); err != nil {
		t.Fatal(err)
	}
	log := dockerCommands(t, func() {
		if _, err := executeNucleiScan(ctx, scan, []string{address}, []string{"headless", "custom"}, nil, []string{"old-file-name", "screenshot"}, nil, nil,
			[]map[string]any{
				{"name": "bad.yaml", "content": "id: bad\r\nhttp:\r\n  - path: ['{{BaseURL}}/admin']\r\n"},
				{"name": "good.yaml", "content": "id: good\nhttp:\n  - path: ['{{BaseURL}}/login']\n"},
			}, nil, filepath.Join(t.TempDir(), "out"), nil, target); err != nil {
			t.Error(err)
		}
	})
	if runs := strings.Count(log, " -jsonl "); runs != 3 {
		t.Errorf("%d runs, want the picked, the uploaded and the category templates", runs)
	}
	for _, line := range strings.Split(log, "\n") {
		argv := strings.Fields(line)
		if !strings.Contains(line, " -jsonl ") {
			continue
		}
		if argvIndex(argv, "-fhr") < 0 || !strings.HasSuffix(argvValue(argv, "-et"), "-skip.txt") || strings.Contains(line, "old-file-name") && argvIndex(argv, "-t") >= 0 {
			t.Errorf("this run can leave the scope: %s", line)
		}
	}
	if argvIndex(commandWith(t, log, "-jsonl", "-tags headless"), "-headless") < 0 {
		t.Error("the category headless ran without a browser")
	}
	if with, without := strings.Count(log, "-ho \"--host-resolver-rules=MAP cdn.example.com "), strings.Count(log, " -headless "); with != without || with == 0 {
		t.Errorf("%d of %d runs with a browser keep it off the denied host", with, without)
	}
	if !strings.Contains(log, "/root/nuclei-templates/http/exposures/old-file-name.yaml\nhttp/exposures/old-file-name.yaml\n") {
		t.Errorf("the list needs both paths of a template:\n%s", log)
	}
	if strings.Contains(log, "id: bad") || !strings.Contains(log, "id: good") {
		t.Errorf("the uploaded templates in the container:\n%s", log)
	}
	note := strings.Join(companyColumn(t, ctx, `SELECT COALESCE(error, '') FROM nuclei_scans WHERE scan_id = $1`, scan), "")
	for _, part := range []string{"out of scope: exposed-config.", "bad.yaml did not run, because it requests a path that is out of scope.", "templates of the categories that request a path out of scope"} {
		if !strings.Contains(note, part) {
			t.Errorf("the scan does not say %q: %q", part, note)
		}
	}
}

// A restart of the container ends every tool in it with exit status 137 and an empty stderr.
func TestAScanSaysThatItsContainerStopped(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	forgetNucleiTemplates(t)
	target := targetWithHTTP(t, ctx, TargetHTTP{})
	finding := `{"template-id":"exposed-config"}` + "\n"
	answerDocker(t,
		dockerReply{When: " grep -rE ", Out: nucleiTemplateKeys},
		dockerReply{When: " -jsonl ", Out: finding + `{"template-id":"cut o`, Exit: 137},
		dockerReply{When: " enum ", Exit: 137}, dockerReply{When: " assetfinder ", Exit: 137}, dockerReply{When: " gau ", Exit: 137},
		dockerReply{When: " subfinder ", Exit: 137}, dockerReply{When: " httpx -", Exit: 137})
	out := filepath.Join(t.TempDir(), "out")
	log := dockerCommands(t, func() {
		_, err := executeNucleiScan(ctx, "", []string{"https://a.example.com"}, []string{"cves"}, nil, []string{"exposed-config"}, nil, nil, nil, nil, out, nil, target)
		if err == nil || !strings.Contains(err.Error(), "stopped halfway, because "+toolKilledReason) || !strings.Contains(err.Error(), "The templates from the categories did not run.") {
			t.Errorf("Nuclei says %v", err)
		}
	})
	if strings.Contains(log, "_1.jsonl -") {
		t.Errorf("the next templates ran without their list of targets:\n%s", log)
	}
	if kept, _ := os.ReadFile(out); string(kept) != finding {
		t.Errorf("findings from before the stop: %q", kept)
	}
	for table, run := range map[string]func(id string){
		"amass_scans":       func(id string) { ExecuteAndParseAmassScan(id, "example.com") },
		"assetfinder_scans": func(id string) { ExecuteAndParseAssetfinderScan(id, "example.com") },
		"gau_scans":         func(id string) { ExecuteAndParseGauScan(id, "example.com") },
		"subfinder_scans":   func(id string) { ExecuteAndParseSubfinderScan(id, "example.com") },
		"httpx_scans":       func(id string) { ExecuteAndParseHttpxScan(id, "example.com", nil) },
	} {
		id := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO `+table+` (scan_id, domain, status, scope_target_id) VALUES ($1, 'example.com', 'pending', $2)`, id, target)
		run(id)
		if got := strings.Join(companyColumn(t, ctx, `SELECT status || ': ' || COALESCE(stderr, '') || COALESCE(error, '') FROM `+table+` WHERE scan_id = $1`, id), ""); !strings.HasPrefix(got, "error: The tool stopped halfway, because "+toolKilledReason) {
			t.Errorf("%s shows %q", table, got)
		}
	}
}

func TestCountOfNucleiTemplatesLeavesOutWhatCannotRun(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	forgetNucleiTemplates(t)
	answerDocker(t,
		dockerReply{When: " grep -rE ", Out: nucleiTemplateKeys},
		dockerReply{When: " -tl ", Out: "http/cves/2024/CVE-2024-0001.yaml\nheadless/screenshot.yaml\ncode/check-host.yaml\ndast/xss.yaml\n"},
	)
	for want, categories := range map[int][]string{0: {"custom"}, 1: {"cves"}, 2: {"cves", "headless"}} {
		if got, err := CountNucleiCategoryTemplates(ctx, categories, nil, nil, nil, nil); err != nil || got != want {
			t.Errorf("%v: %d templates, %v, want %d", categories, got, err, want)
		}
	}
}

// Nuclei asked public DNS servers, so a host that only this network knows was skipped without a word.
func TestTheNucleiImageUsesTheDNSOfTheComputer(t *testing.T) {
	dockerfile, err := os.ReadFile("../../docker/nuclei/Dockerfile")
	if err != nil {
		t.Skipf("the repository is not here: %v", err)
	}
	if !strings.Contains(string(dockerfile), `system-resolvers: true\n' \`) {
		t.Error("docker/nuclei/Dockerfile no longer writes system-resolvers: true into the settings of Nuclei")
	}
}
