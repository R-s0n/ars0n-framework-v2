package utils

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestOneBrowserJobRunsAtATime(t *testing.T) {
	release, ok := takeHeadlessSlot(context.Background(), "nuclei_screenshot", "first")
	if !ok {
		t.Fatal("the first job did not get the slot")
	}

	stopped, stop := context.WithCancel(context.Background())
	stop()
	if _, ok := takeHeadlessSlot(stopped, "nuclei_screenshot", "stopped"); ok {
		t.Fatal("a job that was stopped while waiting still got the slot")
	}

	got := make(chan func(), 1)
	go func() {
		next, ok := takeHeadlessSlot(context.Background(), "metadata", "second")
		if ok {
			got <- next
		}
	}()
	select {
	case <-got:
		t.Fatal("two browser jobs ran at the same time")
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case next := <-got:
		next()
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting job never got its turn")
	}
}

func TestScreenshotTimeLimitFollowsTheNumberOfPages(t *testing.T) {
	t.Setenv("ARS0N_SCAN_TIMEOUT_MINUTES", "")
	for _, tc := range []struct {
		urls, pages int
		want        time.Duration
	}{
		{1, 5, 5*time.Minute + 45*time.Second},
		{40, 5, 11 * time.Minute},
		{41, 5, 11*time.Minute + 45*time.Second},
		{1000, 5, 155 * time.Minute},
		{3, 0, 7*time.Minute + 15*time.Second},
	} {
		if got := screenshotTimeLimit(tc.urls, tc.pages); got != tc.want {
			t.Errorf("%d pages, %d at once: %v, want %v", tc.urls, tc.pages, got, tc.want)
		}
	}
}

func TestHeadlessNucleiScanOpensALimitedNumberOfPages(t *testing.T) {
	run := func(args ...string) (hosts, templates int, note string) {
		out, note := limitHeadlessPages(args)
		return flagNumber(out, nucleiWildcardBaseArity, "-hbs", 10), flagNumber(out, nucleiWildcardBaseArity, "-headc", 10), note
	}
	for _, args := range [][]string{
		{"-list", "/t", "-headless", "-hbs", "10", "-headc", "10"},
		{"-list", "/t", "-headless", "-hbs", "100", "-headc", "1"},
		{"-list", "/t", "-headless"}, // Nuclei's own defaults are 10 and 10
	} {
		if hosts, templates, note := run(args...); hosts*templates > maxHeadlessPages || note == "" {
			t.Errorf("%v still opens %d x %d pages, note %q", args, hosts, templates, note)
		}
	}
	if hosts, templates, note := run("-headless", "-hbs", "2", "-headc", "10"); hosts != 2 || templates != 10 || note != "" {
		t.Errorf("a scan inside the limit was changed to %d x %d, note %q", hosts, templates, note)
	}
	if out, note := limitHeadlessPages([]string{"-list", "/t"}); len(out) != 2 || note != "" {
		t.Errorf("a scan without a browser was changed: %v %q", out, note)
	}
}

func TestPagesWithoutAScreenshotAreNamed(t *testing.T) {
	if note := missingScreenshotsNote(nil, 4); note != "" {
		t.Errorf("nothing is missing, got %q", note)
	}
	if got, want := missingScreenshotsNote([]string{"https://a.test"}, 4), "1 of 4 pages gave no screenshot: https://a.test."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	many := strings.Split("a b c d e f g", " ")
	if got := missingScreenshotsNote(many, 9); !strings.HasSuffix(got, "a, b, c, d, e and 2 more.") {
		t.Errorf("got %q", got)
	}
}

func TestPagesWithoutAScreenshotAreTriedOnceMoreAlone(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	target := targetWithHTTP(t, ctx, TargetHTTP{})
	run := nucleiScreenshotRun{id: "first"}
	answerDocker(t,
		dockerReply{When: "ls -1", Out: "https:__late.example.com.png\n"},
		dockerReply{When: "cat /app/screenshots/", Out: "image"},
	)
	argv := append([]string{"docker", "exec", nucleiContainer, "nuclei", "-l", "/tmp/list", "-hbs", "5", "-headc", "1"}, run.templateArgs()...)
	var results, missing []string
	log := dockerCommands(t, func() {
		results, missing = run.tryAgain(ctx, "", target, argv, "/tmp/list", []string{"https://late.example.com", "https://gone.example.com"})
	})
	if len(results) != 1 || !strings.Contains(results[0], "late.example.com") || len(missing) != 1 || missing[0] != "https://gone.example.com" {
		t.Errorf("results %v, still missing %v", results, missing)
	}
	again := commandWith(t, log, " nuclei ")
	if argvValue(again, "-hbs") != "1" || argvValue(again, "-V") != "dir=screenshots/first-again" || !strings.Contains(log, "/tmp/list\nhttps://late.example.com\nhttps://gone.example.com\n") {
		t.Errorf("the second try has to open only the missing pages, one at a time, into its own folder:\n%s", log)
	}
	if argv[7] != "5" {
		t.Error("the command of the first run was changed")
	}
}

func TestSavedScreenshotSettingsStayValid(t *testing.T) {
	ctx := wildcardTestDB(t)
	migration, err := os.ReadFile("../migrations/0018_screenshot_pages.sql")
	if err != nil {
		t.Fatal(err)
	}
	for saved, want := range map[string]string{
		`{"bulkSize": 25, "concurrency": 90, "retries": 2}`: `{"retries": 2, "concurrency": 20}`,
		`{"concurrency": 8}`: `{"concurrency": 8}`,
		`{"retries": 1}`:     `{"retries": 1}`,
	} {
		target := wildcardTestTarget(t, ctx, "Wildcard", "*.saved-shots.test", "workspace", nil)
		if _, err := dbPool.Exec(ctx, `INSERT INTO wildcard_tool_settings (scope_target_id, tool, settings) VALUES ($1, 'nuclei-screenshot', $2)`, target, saved); err != nil {
			t.Fatal(err)
		}
		if _, err := dbPool.Exec(ctx, string(migration)); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := dbPool.QueryRow(ctx, `SELECT settings::text FROM wildcard_tool_settings WHERE scope_target_id = $1`, target).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s became %s, want %s", saved, got, want)
		}
		if _, err := dbPool.Exec(ctx, `DELETE FROM scope_targets WHERE id = $1`, target); err != nil {
			t.Fatal(err)
		}
	}
}
