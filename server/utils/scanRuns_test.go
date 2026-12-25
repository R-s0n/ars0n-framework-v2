package utils

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBeginScanRunCancelBeforeStart(t *testing.T) {
	orig := scanRunRowFn
	defer func() { scanRunRowFn = orig }()

	scanRunRowFn = func(ctx context.Context, kind, runID string) (string, string, error) {
		return "cancelled", "11111111-2222-3333-4444-555555555555", nil
	}

	ctx, end := BeginScanRun("subfinder", "aaaaaaaa-1111-2222-3333-444444444444")
	defer end()

	if ctx.Err() == nil {
		t.Fatal("expected context to be born cancelled when row is already cancelled")
	}
	if !errors.Is(context.Cause(ctx), ErrCancelledByOperator) {
		t.Fatalf("context.Cause = %v, want ErrCancelledByOperator", context.Cause(ctx))
	}
	if !ScanRunCancelled(ctx) {
		t.Fatal("ScanRunCancelled(ctx) = false, want true")
	}
}

func TestCancelScanRunCancelsContextWithCause(t *testing.T) {
	orig := scanRunRowFn
	defer func() { scanRunRowFn = orig }()
	scanRunRowFn = func(ctx context.Context, kind, runID string) (string, string, error) {
		return "running", "11111111-2222-3333-4444-555555555555", nil
	}

	const runID = "bbbbbbbb-1111-2222-3333-444444444444"
	ctx, end := BeginScanRun("katana_url", runID)
	defer end()

	cause := &StopCause{By: "agent", UserID: "user-1"}
	if !CancelScanRun(runID, cause) {
		t.Fatal("CancelScanRun returned false for live run")
	}
	if ctx.Err() == nil {
		t.Fatal("expected ctx to be cancelled")
	}
	if !ScanRunCancelled(ctx) {
		t.Fatal("ScanRunCancelled(ctx) = false, want true")
	}
	got, ok := ScanStopCauseOf(ctx)
	if !ok || got.By != "agent" || got.UserID != "user-1" {
		t.Fatalf("ScanStopCauseOf = (%+v, %v), want By=agent UserID=user-1", got, ok)
	}
	// Second cancel is harmless.
	_ = CancelScanRun(runID, &StopCause{By: "user", UserID: "user-2"})
	got2, _ := ScanStopCauseOf(ctx)
	if got2.By != "agent" {
		t.Fatalf("second cancel overwrote cause to %+v", got2)
	}
}

func TestRunWithTimeLimitEndsAsALimitStop(t *testing.T) {
	// Case 1: timer expires -> limit stop, ScanRunCancelled is false.
	parent := context.Background()
	limitCtx, cancel := RunWithTimeLimit(parent, 25*time.Millisecond)
	defer cancel()

	<-limitCtx.Done()
	sc, ok := ScanStopCauseOf(limitCtx)
	if !ok {
		t.Fatal("expected StopCause on expired RunWithTimeLimit context")
	}
	if sc.By != "limit" || sc.Reason != "run_time_limit" {
		t.Fatalf("StopCause = %+v, want By=limit Reason=run_time_limit", sc)
	}
	if ScanRunCancelled(limitCtx) {
		t.Fatal("ScanRunCancelled must be false for a limit stop")
	}

	// Case 2: parent cancelled by user before timer expires -> reports user.
	userCtx, userCancel := context.WithCancelCause(context.Background())
	runCtx, runCancel := RunWithTimeLimit(userCtx, 5*time.Second)
	defer runCancel()

	userCancel(&StopCause{By: "user", UserID: "u-1"})
	<-runCtx.Done()
	sc2, ok2 := ScanStopCauseOf(runCtx)
	if !ok2 || sc2.By != "user" {
		t.Fatalf("parent user cancel StopCause = (%+v, %v), want By=user", sc2, ok2)
	}
	if !ScanRunCancelled(runCtx) {
		t.Fatal("ScanRunCancelled must be true for parent user cancel")
	}
}

func TestScanRunsAreReferenceCounted(t *testing.T) {
	orig := scanRunRowFn
	defer func() { scanRunRowFn = orig }()
	scanRunRowFn = func(ctx context.Context, kind, runID string) (string, string, error) {
		return "running", "11111111-2222-3333-4444-555555555555", nil
	}

	const id = "cccccccc-1111-2222-3333-444444444444"
	_, end1 := BeginScanRun("cewl", id)
	_, end2 := BeginScanRun("cewl", id)

	done, ok := ScanRunDone(id)
	if !ok || !ScanRunAlive(id) {
		t.Fatal("expected run to read as alive")
	}
	end1()
	end1() // idempotent release must not decrement twice
	if !ScanRunAlive(id) {
		t.Fatal("run marked dead while second ref still alive")
	}
	select {
	case <-done:
		t.Fatal("done channel closed while second ref still alive")
	default:
	}

	end2()
	if ScanRunAlive(id) {
		t.Fatal("run still alive after last ref ended")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("done channel did not close after last ref ended")
	}
}

func TestCancelScanRunsForTargetOnlyTouchesThatTarget(t *testing.T) {
	orig := scanRunRowFn
	defer func() { scanRunRowFn = orig }()
	const targetA = "11111111-1111-1111-1111-111111111111"
	const targetB = "22222222-2222-2222-2222-222222222222"
	const runA = "dddddddd-1111-1111-1111-111111111111"
	const runB = "eeeeeeee-2222-2222-2222-222222222222"

	scanRunRowFn = func(ctx context.Context, kind, runID string) (string, string, error) {
		if runID == runA {
			return "running", targetA, nil
		}
		return "running", targetB, nil
	}

	ctxA, endA := BeginScanRun("subfinder", runA)
	defer endA()
	ctxB, endB := BeginScanRun("subfinder", runB)
	defer endB()

	n := CancelScanRunsForTarget(targetA, ErrTargetDeleted)
	if n != 1 {
		t.Fatalf("CancelScanRunsForTarget(targetA) = %d, want 1", n)
	}
	if ctxA.Err() == nil || !errors.Is(context.Cause(ctxA), ErrTargetDeleted) {
		t.Fatalf("targetA ctx not cancelled with ErrTargetDeleted: err=%v cause=%v", ctxA.Err(), context.Cause(ctxA))
	}
	if ctxB.Err() != nil {
		t.Fatalf("targetB ctx should not have been cancelled, got %v", ctxB.Err())
	}
	if n2 := CancelScanRunsForTarget(targetA, ErrTargetDeleted); n2 != 0 {
		t.Fatalf("second CancelScanRunsForTarget(targetA) = %d, want 0", n2)
	}
}

func TestStopWordsAreClosedCodes(t *testing.T) {
	allowed := map[string]bool{
		"run_time_limit":   true,
		"safety_limit":     true,
		"declined":         true,
		"approval_timeout": true,
	}
	re := regexp.MustCompile(`StopCause\{[^}]*Reason:\s*"([^"]+)"`)
	roots := []string{".", ".."}
	checked := 0
	for _, dir := range roots {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range re.FindAllStringSubmatch(string(src), -1) {
				checked++
				if !allowed[m[1]] {
					t.Errorf("%s: StopCause Reason %q is not in closed stop codes", f, m[1])
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected at least one StopCause Reason in server source")
	}
}

func extractGoFuncBody(t *testing.T, path, fnName string) string {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	start := strings.Index(text, "\nfunc "+fnName+"(")
	if start < 0 {
		t.Fatalf("%s: function %s not found", path, fnName)
	}
	end := strings.Index(text[start+1:], "\nfunc ")
	if end >= 0 {
		return text[start : start+1+end]
	}
	return text[start:]
}

func TestEveryRunnerBeginsTagsAndChecks(t *testing.T) {
	taggedRe := regexp.MustCompile(`NewTaggedDockerCommand\([^,]+,\s*([a-zA-Z0-9_"]+)\)`)
	checkedKinds := 0
	for _, kind := range ScanKinds() {
		if kind.Cancel != CancelFlip {
			continue
		}
		checkedKinds++
		if len(kind.Runners) == 0 {
			t.Errorf("%s: CancelFlip kind has no Runners declared", kind.Key)
			continue
		}
		for _, r := range kind.Runners {
			idVar := r.IDVar
			if idVar == "" {
				idVar = "scanID"
			}
			body := extractGoFuncBody(t, r.File, r.Func)
			if !strings.Contains(body, `BeginScanRun("`+kind.Key+`", `+idVar+`)`) {
				t.Errorf("%s (%s): missing BeginScanRun(%q, %s)", r.Func, kind.Key, kind.Key, idVar)
			}
			if r.HasLoop && !strings.Contains(body, "ScanStopped(") {
				t.Errorf("%s (%s): HasLoop=true but missing ScanStopped(", r.Func, kind.Key)
			}
			for _, m := range taggedRe.FindAllStringSubmatch(body, -1) {
				if m[1] != idVar {
					t.Errorf("%s (%s): NewTaggedDockerCommand tags with %q, want %s", r.Func, kind.Key, m[1], idVar)
				}
			}
			if strings.Contains(body, "ScanWallClockTimeout(") && !strings.Contains(body, "RunWithTimeLimit(") {
				t.Errorf("%s (%s): names ScanWallClockTimeout( without RunWithTimeLimit(", r.Func, kind.Key)
			}
			for _, bad := range []string{
				"WithTimeout(context.Background()",
				`"archive-"+uuid`,
				`"metabigor-"+uuid`,
				`"tech-"+uuid`,
				`"meta-ffuf-"+uuid`,
				`exec.Command("docker"`,
			} {
				if strings.Contains(body, bad) {
					t.Errorf("%s (%s): still contains forbidden pattern %s", r.Func, kind.Key, bad)
				}
			}
		}
	}
	if checkedKinds < 36 {
		t.Fatalf("expected at least 36 CancelFlip kinds audited, got %d", checkedKinds)
	}

	// Also audit shared runner helpers directly.
	helpers := []struct {
		file, fn, wantTag string
	}{
		{"metabigorCompanyUtils.go", "metabigorStdin", "NewTaggedDockerCommand(runCtx, scanID, argv)"},
		{"urlArchiveRun.go", "runArchiveHosts", "NewTaggedDockerCommand(hostCtx, scanID, cmdArgs)"},
		{"urlCrawlerRun.go", "executeCrawlerScan", "NewTaggedDockerCommand(hostCtx, scanID, cmdArgs)"},
		{"arjunUtils.go", "runArjunGroup", "NewTaggedDockerCommand(runCtx, scanID,"},
		{"x8Utils.go", "runX8Group", "NewTaggedDockerCommand(runCtx, scanID,"},
		{"ffufURLScan.go", "runFFUFPhase", "NewTaggedDockerCommand(ctx, scanID,"},
		{"metaDataUtils.go", "executeAndParseNucleiTechScanWithContext", "NewTaggedDockerCommand(techCtx, dockerTag,"},
		{"metaDataUtils.go", "executeFfufScanWithContext", "NewTaggedDockerCommand(ffufCtx, dockerTag,"},
	}
	for _, h := range helpers {
		body := extractGoFuncBody(t, h.file, h.fn)
		if !strings.Contains(body, h.wantTag) {
			t.Errorf("%s:%s missing %s", h.file, h.fn, h.wantTag)
		}
		for _, bad := range []string{
			"WithTimeout(context.Background()",
			`"archive-"+uuid`,
			`"metabigor-"+uuid`,
			`"tech-"+uuid`,
			`"meta-ffuf-"+uuid`,
			`exec.Command("docker"`,
		} {
			if strings.Contains(body, bad) {
				t.Errorf("%s:%s still contains forbidden pattern %s", h.file, h.fn, bad)
			}
		}
	}
}

func TestScanStatusWritesKeepCancelled(t *testing.T) {
	tables := map[string]bool{}
	for _, kind := range ScanKinds() {
		if kind.Cancel == CancelFlip && kind.Table != "" && !kind.MemoryOnly && !kind.Aggregate {
			tables[kind.Table] = true
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, filepath.Join("..", "main.go"))

	updateRe := regexp.MustCompile("(?i)`\\s*UPDATE\\s+([a-z0-9_]+)\\s+SET\\s+([^`]*?)\\s+WHERE\\s+[^`]*`(?:\\s*\\+\\s*scanStatusGuard\\w+)?")
	setStatusRe := regexp.MustCompile(`(?i)\bstatus\s*=\s*(\$\d+|'[a-z_]+')`)
	found := map[string]int{}
	for _, f := range files {
		base := filepath.Base(f)
		if strings.HasSuffix(base, "_test.go") || base == "discoveryScanControl.go" || base == "scanCancel.go" || base == "scopeTargetUtils.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range updateRe.FindAllStringSubmatch(string(src), -1) {
			table := strings.ToLower(m[1])
			if !tables[table] {
				continue
			}
			sm := setStatusRe.FindStringSubmatch(m[2])
			if sm == nil {
				continue
			}
			if strings.EqualFold(sm[1], "'cancelled'") {
				continue
			}
			found[table]++
			if !strings.Contains(m[0], "IS DISTINCT FROM 'cancelled'") &&
				!strings.Contains(m[0], "status <> 'cancelled'") &&
				!strings.Contains(m[0], "scanStatusGuard") {
				t.Errorf("%s: status update on %s does not keep 'cancelled': %s", f, table, m[0])
			}
		}
	}
	for table := range tables {
		if found[table] == 0 {
			t.Errorf("no guarded status update found for %s", table)
		}
	}
}
