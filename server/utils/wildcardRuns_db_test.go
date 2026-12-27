package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/migrations"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// wildcardTestDB is the test database with every migration applied. PATH is emptied, so a runner that
// gets as far as starting a container fails there instead of reaching a real one.
func wildcardTestDB(t *testing.T) context.Context {
	t.Helper()
	// Before triageTestDB, which adds to tables the migrations create.
	if dsn := os.Getenv("TRIAGE_TEST_DATABASE_URL"); dsn != "" {
		pool, err := pgxpool.New(context.Background(), dsn)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		_, err = migrations.Apply(context.Background(), pool)
		pool.Close()
		if err != nil {
			t.Fatalf("apply migrations: %v", err)
		}
	}
	ctx := triageTestDB(t)
	t.Setenv("PATH", t.TempDir())
	return ctx
}

func wildcardTestUser(t *testing.T, ctx context.Context, role string) *AuthUser {
	t.Helper()
	id := uuid.New().String()
	if _, err := dbPool.Exec(ctx, `INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, 'test', $3)`,
		id, id+"@test.invalid", role); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, id) })
	return &AuthUser{ID: id, Role: role, AuthMethod: "session"}
}

func wildcardTestTarget(t *testing.T, ctx context.Context, targetType, value, visibility string, owner *AuthUser) string {
	t.Helper()
	id := uuid.New().String()
	createdBy := ""
	if owner != nil {
		createdBy = owner.ID
	}
	if _, err := dbPool.Exec(ctx, `
		INSERT INTO scope_targets (id, type, mode, scope_target, active, visibility, created_by)
		VALUES ($1, $2, 'Passive', $3, false, $4, NULLIF($5, '')::uuid)`,
		id, targetType, value, visibility, createdBy); err != nil {
		t.Fatalf("insert target: %v", err)
	}
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, id) })
	return id
}

func postAs(h http.HandlerFunc, user *AuthUser, body interface{}) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
	if user != nil {
		req = req.WithContext(WithAuthUser(req.Context(), user))
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestWildcardRunBelongsToTheTargetId(t *testing.T) {
	ctx := wildcardTestDB(t)
	first, second, stranger := wildcardTestUser(t, ctx, "member"), wildcardTestUser(t, ctx, "member"), wildcardTestUser(t, ctx, "member")
	host := uuid.New().String() + ".test"
	firstID := wildcardTestTarget(t, ctx, "Wildcard", "*."+host, "restricted", first)
	secondID := wildcardTestTarget(t, ctx, "Wildcard", "*."+host, "restricted", second)
	urlID := wildcardTestTarget(t, ctx, "URL", "https://"+host, "workspace", nil)
	if _, err := dbPool.Exec(ctx, `INSERT INTO scope_target_members (scope_target_id, user_id, access_role) VALUES ($1, $2, 'viewer')`,
		firstID, stranger.ID); err != nil {
		t.Fatalf("insert viewer: %v", err)
	}

	for name, c := range map[string]struct {
		user   *AuthUser
		id     string
		fqdn   string
		want   string
		status int
	}{
		"the id decides":                          {second, secondID, host, secondID, 0},
		"the id alone is enough":                  {first, firstID, "", firstID, 0},
		"the name picks the caller's own target":  {second, "", host, secondID, 0},
		"the name ignores letter case":            {first, "", strings.ToUpper(host), firstID, 0},
		"the api's own calls carry no user":       {nil, secondID, host, secondID, 0},
		"someone else's hidden target is refused": {second, firstID, host, "", 403},
		"a viewer cannot run":                     {stranger, firstID, "", "", 403},
		"a viewer cannot run by name":             {stranger, "", host, "", 400},
		"another type of target is refused":       {first, urlID, "", "", 400},
		"an id and a name that disagree":          {first, firstID, "other.test", "", 400},
		"an unknown id":                           {first, uuid.New().String(), "", "", 404},
		"not an id":                               {first, "abc", "", "", 400},
		"nothing at all":                          {first, "", "", "", 400},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			if c.user != nil {
				req = req.WithContext(WithAuthUser(req.Context(), c.user))
			}
			rec := httptest.NewRecorder()
			got, domain, ok := wildcardRunTarget(rec, req, c.id, c.fqdn)
			if ok != (c.want != "") || got != c.want {
				t.Fatalf("got target %q ok=%v, want %q (%d %s)", got, ok, c.want, rec.Code, rec.Body.String())
			}
			if ok && domain != host {
				t.Errorf("domain = %q, want %q", domain, host)
			}
			if !ok && rec.Code != c.status {
				t.Errorf("status = %d, want %d (%s)", rec.Code, c.status, rec.Body.String())
			}
		})
	}
}

// The handler has to store the run on the target the helper chose, not only choose it.
func TestWildcardRunHandlerStoresTheRunOnTheGivenTarget(t *testing.T) {
	ctx := wildcardTestDB(t)
	first, second := wildcardTestUser(t, ctx, "member"), wildcardTestUser(t, ctx, "member")
	host := uuid.New().String() + ".test"
	wildcardTestTarget(t, ctx, "Wildcard", "*."+host, "restricted", first)
	secondID := wildcardTestTarget(t, ctx, "Wildcard", "*."+host, "restricted", second)

	rec := postAs(RunGoSpiderScan, second, map[string]string{"scope_target_id": secondID, "fqdn": host})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("run answered %d: %s", rec.Code, rec.Body.String())
	}
	var owner string
	if err := dbPool.QueryRow(ctx, `SELECT scope_target_id::text FROM gospider_scans WHERE scan_id = $1`,
		scanIDFrom(rec.Body.Bytes())).Scan(&owner); err != nil || owner != secondID {
		t.Fatalf("run is stored on %q (%v), want %q", owner, err, secondID)
	}
}

// Without an API key a Censys run ends at once, so nothing is sent.
func TestCompanyRunBelongsToTheTargetId(t *testing.T) {
	ctx := wildcardTestDB(t)
	first, second := wildcardTestUser(t, ctx, "member"), wildcardTestUser(t, ctx, "member")
	name := "Example " + uuid.New().String()
	firstID := wildcardTestTarget(t, ctx, "Company", name, "restricted", first)
	secondID := wildcardTestTarget(t, ctx, "Company", name, "restricted", second)

	for body, want := range map[*map[string]string]string{
		{"scope_target_id": secondID, "company_name": name}: secondID,
		{"scope_target_id": secondID}:                       secondID,
		{"company_name": name}:                              secondID,
		{"scope_target_id": firstID, "company_name": name}:  "",
	} {
		rec := postAs(RunCensysCompanyScan, second, *body)
		if want == "" {
			if rec.Code != http.StatusForbidden {
				t.Errorf("%v answered %d %s, want 403", *body, rec.Code, rec.Body.String())
			}
			continue
		}
		var owner string
		if err := dbPool.QueryRow(ctx, `SELECT scope_target_id::text FROM censys_company_scans WHERE scan_id = $1`,
			scanIDFrom(rec.Body.Bytes())).Scan(&owner); err != nil || owner != want {
			t.Errorf("%v is stored on %q (%v, %d %s), want %q", *body, owner, err, rec.Code, rec.Body.String(), want)
		}
	}
}

// Every Wildcard and Company run handler goes through the one helper, and Auto scan always sends its
// target id.
func TestEveryRunHandlerUsesTheSharedLookup(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	byName := regexp.MustCompile("type = '(Wildcard|Company|URL)' AND scope_target = \\$1(`|$)")
	source := ""
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if byName.Match(raw) {
			t.Errorf("%s looks a target up by name on its own; use wildcardRunTarget or companyRunTarget", f)
		}
		source += string(raw)
	}
	for _, h := range []string{"RunAmassScan", "RunSublist3rScan", "RunAssetfinderScan", "RunGauScan", "RunCTLScan",
		"RunSubfinderScan", "RunHttpxScan", "RunShuffleDNSScan", "RunCeWLScan", "RunGoSpiderScan", "RunSubdomainizerScan",
		"RunAmassIntelScan", "RunCensysCompanyScan", "RunCloudEnumScan", "RunCTLCompanyScan", "RunGitHubReconScan",
		"RunMetabigorCompanyScan", "RunSecurityTrailsCompanyScan", "RunShodanCompanyScan"} {
		start := strings.Index(source, "func "+h+"(")
		if start < 0 {
			t.Fatalf("%s is gone", h)
		}
		body := source[start:]
		if end := strings.Index(body, "\n}"); end > 0 {
			body = body[:end]
		}
		if !strings.Contains(body, "wildcardRunTarget(w, r,") && !strings.Contains(body, "companyRunTarget(w, r,") {
			t.Errorf("%s does not use the shared lookup", h)
		}
	}

	run := &autoScanRun{sessionID: "s", targetID: "the-target", domain: "example.com"}
	for _, tool := range []string{"amass", "sublist3r", "assetfinder", "gau", "ctl", "subfinder", "shuffledns", "gospider", "subdomainizer", "metadata"} {
		_, body, _, _ := autoScanToolRequest(tool, run)
		if fields, _ := body.(map[string]interface{}); fields["scope_target_id"] != "the-target" {
			t.Errorf("Auto scan starts %s without its target id: %v", tool, body)
		}
	}
}

func TestAddingATargetThatExists(t *testing.T) {
	ctx := wildcardTestDB(t)
	owner, other := wildcardTestUser(t, ctx, "member"), wildcardTestUser(t, ctx, "member")
	host := uuid.New().String() + ".test"
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE scope_target LIKE '%' || $1 || '%'`, host)
	})
	add := func(u *AuthUser, targetType, value, visibility string) *httptest.ResponseRecorder {
		return postAs(CreateScopeTarget, u, map[string]string{"type": targetType, "scope_target": value, "visibility": visibility})
	}

	if rec := add(owner, "Wildcard", "*."+host, "restricted"); rec.Code != http.StatusCreated {
		t.Fatalf("first add answered %d: %s", rec.Code, rec.Body.String())
	}
	rec := add(owner, "Wildcard", "*."+strings.ToUpper(host), "workspace")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already in your target list") {
		t.Fatalf("adding it again answered %d: %s, want 409", rec.Code, rec.Body.String())
	}
	// The same name as another type of target is a different target.
	if rec := add(owner, "URL", "https://"+host, "restricted"); rec.Code != http.StatusCreated {
		t.Fatalf("adding the URL answered %d: %s", rec.Code, rec.Body.String())
	}
	// One site has several spellings, but a path, a port or a scheme of its own makes another target.
	for value, want := range map[string]int{
		"https://" + strings.ToUpper(host) + ":443/": http.StatusConflict,
		host:                        http.StatusConflict,
		"https://" + host + ":8443": http.StatusCreated,
		"http://" + host + ":80":    http.StatusCreated,
		"https://" + host + "/App":  http.StatusCreated,
	} {
		if rec := add(owner, "URL", value, "restricted"); rec.Code != want {
			t.Errorf("adding %s answered %d: %s, want %d", value, rec.Code, rec.Body.String(), want)
		}
	}
	// The other person cannot see the first copy. An answer that differs would tell them it exists.
	if rec := add(other, "Wildcard", "*."+host, "restricted"); rec.Code != http.StatusCreated {
		t.Fatalf("a hidden copy changed the answer to %d: %s", rec.Code, rec.Body.String())
	}
}

// autoScanTestConfig switches on only the named steps, and makes the waits short.
func autoScanTestConfig(t *testing.T, ctx context.Context, on ...string) {
	t.Helper()
	columns := []string{"amass", "sublist3r", "assetfinder", "gau", "ctl", "subfinder", "consolidate_httpx_round1", "shuffledns", "cewl",
		"consolidate_httpx_round2", "gospider", "subdomainizer", "consolidate_httpx_round3", "nuclei_screenshot", "metadata", "nuclei"}
	set := func(on map[string]bool) {
		var parts []string
		for _, c := range columns {
			value := "false"
			if on[c] {
				value = "true"
			}
			parts = append(parts, c+" = "+value)
		}
		if _, err := dbPool.Exec(context.Background(), `UPDATE auto_scan_config SET `+strings.Join(parts, ", ")); err != nil {
			t.Fatalf("set auto_scan_config: %v", err)
		}
	}
	if _, err := dbPool.Exec(ctx, `INSERT INTO auto_scan_config (id) SELECT gen_random_uuid() WHERE NOT EXISTS (SELECT 1 FROM auto_scan_config)`); err != nil {
		t.Fatalf("seed auto_scan_config: %v", err)
	}
	wanted, all := map[string]bool{}, map[string]bool{}
	for _, c := range on {
		wanted[c] = true
	}
	for _, c := range columns {
		all[c] = true
	}
	set(wanted)
	t.Cleanup(func() { set(all) })

	prev := scanPollInterval
	scanPollInterval = 50 * time.Millisecond
	t.Cleanup(func() { scanPollInterval = prev })
}

func autoScanTestSession(t *testing.T, ctx context.Context, targetID string) string {
	t.Helper()
	var id string
	if err := dbPool.QueryRow(ctx, `
		INSERT INTO auto_scan_sessions (scope_target_id, config_snapshot, status) VALUES ($1, '{}'::jsonb, 'running')
		RETURNING id::text`, targetID).Scan(&id); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	return id
}

type autoScanStored struct {
	status, message, step string
	stepsRun              []string
	failed                map[string]string
	paused, cancelled     bool
}

func readAutoScan(t *testing.T, ctx context.Context, sessionID string) autoScanStored {
	t.Helper()
	var out autoScanStored
	var steps, failed []byte
	if err := dbPool.QueryRow(ctx, `
		SELECT a.status, COALESCE(a.error_message, ''), COALESCE(a.steps_run, '[]'), a.failed_steps,
		       COALESCE(s.current_step, ''), COALESCE(s.is_paused, false), COALESCE(s.is_cancelled, false)
		  FROM auto_scan_sessions a LEFT JOIN auto_scan_state s ON s.scope_target_id = a.scope_target_id
		 WHERE a.id = $1`, sessionID).Scan(&out.status, &out.message, &steps, &failed, &out.step, &out.paused, &out.cancelled); err != nil {
		t.Fatalf("read session: %v", err)
	}
	_ = json.Unmarshal(steps, &out.stepsRun)
	_ = json.Unmarshal(failed, &out.failed)
	return out
}

func TestAutoScanRecordsFailedAndRefusedSteps(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)
	// Neither tool has an httpx result to work on. Nuclei is refused by its hook. With no live server
	// that is the one step that has nothing to do and so did not fail.
	autoScanTestConfig(t, ctx, "gospider", "metadata", "nuclei")
	sessionID := autoScanTestSession(t, ctx, targetID)

	RunAutoScanSync(ctx, sessionID, targetID, nil)

	got := readAutoScan(t, ctx, sessionID)
	reason := "No httpx results for this target yet. Run httpx first."
	if want := map[string]string{"gospider": reason, "metadata": reason}; !reflect.DeepEqual(got.failed, want) {
		t.Errorf("failed_steps = %v, want %v", got.failed, want)
	}
	if got.status != "completed" || got.message != "2 of 3 steps failed: GoSpider, Metadata" {
		t.Errorf("session = %q, %q", got.status, got.message)
	}
	if got.step != "completed" || got.paused || got.cancelled {
		t.Errorf("state after the run = %+v", got)
	}

	// With a live server the nuclei step runs, and its refusal is recorded with the api's own words.
	if _, err := dbPool.Exec(ctx, `INSERT INTO target_urls (url, scope_target_id) VALUES ($1, $2)`, "https://a."+uuid.New().String()+".test", targetID); err != nil {
		t.Fatalf("insert target url: %v", err)
	}
	prev := AutoScanNucleiStep
	defer func() { AutoScanNucleiStep = prev }()
	AutoScanNucleiStep = func(string, string) (string, error) {
		return "", AutoScanRefusal(409, []byte(`{"error":"busy","message":"A Nuclei scan is already running on this target."}`))
	}
	autoScanTestConfig(t, ctx, "nuclei")
	sessionID = autoScanTestSession(t, ctx, targetID)
	RunAutoScanSync(ctx, sessionID, targetID, nil)
	got = readAutoScan(t, ctx, sessionID)
	if got.failed["nuclei"] != "Could not start: A Nuclei scan is already running on this target." ||
		got.message != "1 of 1 step failed: Nuclei" {
		t.Errorf("refused nuclei: %+v", got)
	}

	// A hook that finds nothing to scan is not a failure.
	AutoScanNucleiStep = func(string, string) (string, error) { return "", nil }
	sessionID = autoScanTestSession(t, ctx, targetID)
	RunAutoScanSync(ctx, sessionID, targetID, nil)
	if got = readAutoScan(t, ctx, sessionID); len(got.failed) != 0 || got.message != "" || got.status != "completed" {
		t.Errorf("nothing to scan: %+v", got)
	}
}

// A failure recorded before a restart is still there after it: the step does not run again.
func TestAutoScanKeepsFailuresAcrossAResume(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)
	autoScanTestConfig(t, ctx, "amass", "gospider")
	sessionID := autoScanTestSession(t, ctx, targetID)
	recordAutoScanFailedSteps(sessionID, map[string]string{"amass": "The scan ran out of time."})

	RunAutoScanSync(ctx, sessionID, targetID, []string{"amass"})

	if got := readAutoScan(t, ctx, sessionID); len(got.failed) != 2 || got.message != "2 of 2 steps failed: Amass Enum, GoSpider" {
		t.Errorf("after the resume: %+v", got)
	}
}

func TestAutoScanCancelIsStoredAsCancelled(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)
	autoScanTestConfig(t, ctx, "gospider", "nuclei")

	// The cancel arrives while the first step runs, through the same call the state endpoint makes.
	sessionID := autoScanTestSession(t, ctx, targetID)
	if _, err := dbPool.Exec(ctx, `INSERT INTO target_urls (url, scope_target_id) VALUES ($1, $2)`, "https://b."+uuid.New().String()+".test", targetID); err != nil {
		t.Fatalf("insert target url: %v", err)
	}
	prev := AutoScanNucleiStep
	defer func() { AutoScanNucleiStep = prev }()
	AutoScanNucleiStep = func(string, string) (string, error) {
		autoScanRunningMu.Lock()
		autoScanRunning[sessionID] = func() {}
		autoScanRunningMu.Unlock()
		defer func() {
			autoScanRunningMu.Lock()
			delete(autoScanRunning, sessionID)
			autoScanRunningMu.Unlock()
		}()
		if _, running, err := SetAutoScanFlags(ctx, targetID, false, true); err != nil || !running {
			t.Errorf("cancel: running=%v err=%v", running, err)
		}
		// Resume does not take a cancel back.
		if flags, _, _ := SetAutoScanFlags(ctx, targetID, true, false); !flags.IsCancelled || flags.IsPaused {
			t.Errorf("flags after cancel then pause = %+v", flags)
		}
		return "", nil
	}
	RunAutoScanSync(ctx, sessionID, targetID, nil)
	got := readAutoScan(t, ctx, sessionID)
	if got.status != "cancelled" {
		t.Errorf("a run cancelled in its last step is stored as %q", got.status)
	}
	if got.step != "completed" || got.cancelled {
		t.Errorf("the flags were not cleared: %+v", got)
	}

	// With no run, there is nothing to flag, and nothing is written.
	if _, running, err := SetAutoScanFlags(ctx, targetID, true, false); err != nil || running {
		t.Errorf("flags without a run: running=%v err=%v", running, err)
	}
	if got := readAutoScan(t, ctx, sessionID); got.paused {
		t.Error("a pause was stored with no run to pause")
	}

	// A session whose sequencer is gone is closed by the cancel itself.
	orphan := autoScanTestSession(t, ctx, targetID)
	if _, running, err := SetAutoScanFlags(ctx, targetID, false, true); err != nil || !running {
		t.Fatalf("cancel an orphan: running=%v err=%v", running, err)
	}
	if got := readAutoScan(t, ctx, orphan); got.status != "cancelled" || got.cancelled {
		t.Errorf("orphan after cancel: %+v", got)
	}
}

// A pause pressed between two steps used to be overwritten by the next step's state write.
func TestAutoScanStepDoesNotClearAPause(t *testing.T) {
	ctx := wildcardTestDB(t)
	targetID := wildcardTestTarget(t, ctx, "Wildcard", "*."+uuid.New().String()+".test", "workspace", nil)
	sessionID := autoScanTestSession(t, ctx, targetID)
	if _, _, err := SetAutoScanFlags(ctx, targetID, true, false); err != nil {
		t.Fatal(err)
	}
	setAutoScanStep(targetID, "gau")
	if got := readAutoScan(t, ctx, sessionID); !got.paused || got.step != "gau" {
		t.Errorf("after the step write: %+v", got)
	}
}

func TestAutoScanFailureReasonIsOneShortLine(t *testing.T) {
	for name, c := range map[string]struct{ status, scanError, stderr, want string }{
		"last line of stderr":   {"error", "", "\x1b[31mstarting\x1b[0m\r\nresolver file not found\n\n", "resolver file not found"},
		"the error comes first": {"failed", "bad template", "noise", "bad template"},
		"nothing to go on":      {"timeout", "", " \n", "The scan ran out of time."},
		"a cancelled tool":      {"cancelled", "", "signal: killed", "The scan was cancelled before it finished."},
		"kept results":          {"partial", "one host failed", "", ""},
		"a clean run":           {"success", "", "a warning", ""},
	} {
		got := ""
		if err := autoScanRowFailure(c.status, c.scanError, c.stderr); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if long := shortReason(strings.Repeat("é", 500)); len([]rune(long)) != maxAutoScanReason+3 {
		t.Errorf("a long reason is cut to %d characters", len([]rune(long)))
	}
	for _, step := range autoScanSequence() {
		if autoScanStepLabels[step.Name] == "" {
			t.Errorf("step %s has no label", step.Name)
		}
	}
}
