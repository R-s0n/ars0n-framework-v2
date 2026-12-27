package utils

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestAStoredCommandHasNoCredentialsInIt(t *testing.T) {
	saved := &ScopedAuthContext{
		byHost: map[string]*ScopedAuthMaterial{"app.example.test": {Cookies: "sid=saved-session-1; theme=dark"}},
		tokensByHost: map[string]*ScopedAuthMaterial{"app.example.test": {Headers: map[string]string{"X-Tenant": "tenant-secret-9"},
			QueryParams: map[string]string{"key": "query-secret"}}},
	}
	for _, c := range []struct {
		args  []string
		flags []string
		want  string
	}{
		{[]string{"katana", "-u", "https://app.example.test/", "-H", "Cookie: a=1; b=2", "-H", "X-Plain: yes", "-d", "3"}, nil,
			"katana -u https://app.example.test/ -H Cookie: [REDACTED] -H X-Plain: yes -d 3"},
		{[]string{"gospider", "--cookie", "a=1; b=2", "-c", "5"}, nil, "gospider --cookie [REDACTED] -c 5"},
		{[]string{"linkfinder.py", "-i", "https://app.example.test/a.js", "-c", "a=1"}, []string{"-c"},
			"linkfinder.py -i https://app.example.test/a.js -c [REDACTED]"},
		{[]string{"arjun", "--headers", "X-Plain: yes\nAuthorization: Basic YTpi\nX-Api-Key: k", "-t", "1"}, nil,
			"arjun --headers X-Plain: yes\nAuthorization: [REDACTED]\nX-Api-Key: [REDACTED] -t 1"},
		{[]string{"x8", "-H", `Cookie: a="1"; b=2`, "X-Session: s"}, nil, "x8 -H Cookie: [REDACTED] X-Session: [REDACTED]"},
		{[]string{"graphw00f", "-H", `{"Authorization": "Basic YTpi", "X-Plain": "yes"}`}, nil,
			`graphw00f -H {"Authorization": "[REDACTED]", "X-Plain": "yes"}`},
		{[]string{"tool", "-H", "Cookie=a", "--auth-cred", "bob:pw", "--batch"}, nil, "tool -H Cookie=[REDACTED] --auth-cred [REDACTED] --batch"},
		// What the target's own session holds goes wherever it stands, and a header needs no telling name for it.
		{[]string{"x8", "-u", "https://app.example.test/?key=query-secret&a=1", "-H", "X-Tenant: tenant-secret-9", "-b", "a=1&sid=saved-session-1"}, nil,
			"x8 -u https://app.example.test/?key=[REDACTED]&a=1 -H X-Tenant: [REDACTED] -b a=1&sid=[REDACTED]"},
		// Names that only look like one stay readable.
		{[]string{"nuclei", "-u", "https://token.example.test:8443/session?token=1", "--data", "session=1&a=2"}, nil,
			"nuclei -u https://token.example.test:8443/session?token=1 --data session=1&a=2"},
	} {
		if got := saved.MaskedCommand(c.args, c.flags...); got != c.want {
			t.Errorf("stored\n%s\nwant\n%s", got, c.want)
		}
	}
	if got := MaskedCommand([]string{"httpx", "-H", "Cookie: a=1"}); got != "httpx -H Cookie: [REDACTED]" {
		t.Errorf("stored %s", got)
	}
}

func TestARunsSettingsAreListedWithoutTheirCredentials(t *testing.T) {
	for _, c := range []struct {
		key   string
		value any
		want  string
	}{{"cookie", "a=1", "[REDACTED]"}, {"cookies", true, "true"}, {"rateLimit", 5, "5"},
		{"customHeaders", []any{"X-Plain: yes", "Cookie: a=1"}, "[X-Plain: yes Cookie: [REDACTED]"}} {
		if got := maskedSetting(c.key, c.value); got != c.want {
			t.Errorf("%s is listed as %q, want %q", c.key, got, c.want)
		}
	}
}

// Rows from before the masking keep nothing either.
func TestTheMigrationMasksCommandsAlreadyStored(t *testing.T) {
	ctx := triageTestDB(t)
	target := urlFlowTarget(t, ctx, "https://app.example.test")
	sql, err := os.ReadFile("../migrations/0027_mask_stored_commands.sql")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	id := uuid.New().String()
	const command = "docker exec c katana -u https://app.example.test/ -H Cookie: sid=1; b=2 -d 3"
	if _, err := tx.Exec(ctx, `INSERT INTO katana_url_scans (scan_id, url, status, scope_target_id, command, target_results)
		VALUES ($1, 'https://app.example.test', 'success', $2, $3::text || ' ; ' || $3::text,
		        jsonb_build_array(jsonb_build_object('host', 'app.example.test', 'command', $3::text), jsonb_build_object('host', 'b')))`,
		id, target, command); err != nil {
		t.Fatal(err)
	}
	linkID := uuid.New().String()
	if _, err := tx.Exec(ctx, `INSERT INTO linkfinder_url_scans (scan_id, url, status, scope_target_id, stdout)
		VALUES ($1, 'https://app.example.test', 'success', $2, $3)`, linkID, target,
		"$ docker exec c linkfinder.py -o cli -c sid=1; b=2\n/found -c a=1\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, string(sql)); err != nil {
		t.Fatal(err)
	}
	const masked = "docker exec c katana -u https://app.example.test/ -H Cookie: [REDACTED] -d 3"
	var got, perHost, second, stdout string
	if err := tx.QueryRow(ctx, `SELECT command, target_results->0->>'command', target_results->1->>'host' FROM katana_url_scans WHERE scan_id = $1`, id).
		Scan(&got, &perHost, &second); err != nil {
		t.Fatal(err)
	}
	if got != masked+" ; "+masked || perHost != masked || second != "b" {
		t.Errorf("the row holds %q, %q, %q", got, perHost, second)
	}
	if err := tx.QueryRow(ctx, `SELECT stdout FROM linkfinder_url_scans WHERE scan_id = $1`, linkID).Scan(&stdout); err != nil ||
		stdout != "$ docker exec c linkfinder.py -o cli -c [REDACTED]\n/found -c a=1\n" {
		t.Errorf("the output holds %q, %v", stdout, err)
	}
}

func TestVectorToolsKeepTypedCredentialsOnTheTargetsHost(t *testing.T) {
	tool, ok := VectorToolByKey("sqlmap")
	if !ok {
		t.Fatal("sqlmap is gone")
	}
	settings := map[string]any{"cookie": "a=1", "header": []any{"X-Key: b"}, "level": 3}
	own, note := vectorSettingsFor(tool, settings, "app.example.test", "v2.app.example.test")
	if own["cookie"] != "a=1" || note != "" {
		t.Errorf("a subdomain of the target gets %v (%s)", own, note)
	}
	other, note := vectorSettingsFor(tool, settings, "app.example.test", "api.example.test")
	if other["cookie"] != nil || other["header"] != nil || other["level"] != 3 || !strings.Contains(note, "api.example.test") {
		t.Errorf("a neighbour gets %v (%s)", other, note)
	}
	if settings["cookie"] != "a=1" {
		t.Error("the saved settings were changed")
	}
	if _, note := vectorSettingsFor(tool, map[string]any{"level": 3}, "app.example.test", "api.example.test"); note != "" {
		t.Errorf("a warning about nothing: %s", note)
	}
	if help := vectorOptions(tool)["cookie"].Help; !strings.Contains(help, "own host and its subdomains") || strings.Contains(tool.Options["cookie"].Help, "own host") {
		t.Errorf("the field says %q", help)
	}
}

// Every runner that sends a header or a cookie from a setting hands its command over masked, and a vector
// tool gets the settings that are left for the host it is about to test.
func TestTheRunnersUseTheMaskAndTheHostRule(t *testing.T) {
	for file, wants := range map[string][]string{
		"urlCrawlerRun.go":           {"LoadScopedAuthContext(scopeTargetID).MaskedCommand(cmdArgs)"},
		"urlScanUtils.go":            {"lastCmd = saved.MaskedCommand("},
		"arjunUtils.go":              {"auth.MaskedCommand(args)", "ParamTypedHeaders("},
		"x8Utils.go":                 {"auth.MaskedCommand(args)", "ParamTypedHeaders("},
		"vectorScan.go":              {"credentials.MaskedCommand(execArgs", "vectorSettingsFor(tool, settings, targetHost, vector.Domain)"},
		"nucleiUtils.go":             {"MaskedCommand(dockerArgs)"},
		"companyDomainStore.go":      {"MaskedCommand(cmd.Args)"},
		"liveWebServers.go":          {"MaskedCommand(cmd.Args)"},
		"screenshotUtils.go":         {"MaskedCommand(cmd.Args)"},
		"javaScriptLinkDiscovery.go": {"MaskedCommand(cmd.Args)"},
	} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(src), want) {
				t.Errorf("%s no longer has %s", file, want)
			}
		}
		if strings.Contains(string(src), "cmd.String()") {
			t.Errorf("%s stores or logs a command as it is", file)
		}
	}
	if src, _ := os.ReadFile("vectorScan.go"); strings.Count(string(src), "tool, vector, hostSettings,") != 2 {
		t.Error("a vector run gets the settings before they were checked against its host")
	}
}
