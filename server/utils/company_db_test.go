package utils

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"ars0n-framework-v2-server/migrations"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// companyTestDB connects to TRIAGE_TEST_DATABASE_URL (never DATABASE_URL) with every migration
// applied, and restores the package pool afterwards.
func companyTestDB(t *testing.T) context.Context {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TRIAGE_TEST_DATABASE_URL"))
	if dsn == "" {
		triageNotMeasured(t, triageFacilityDatabase, "no TRIAGE_TEST_DATABASE_URL in the environment")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := migrations.Apply(ctx, pool); err != nil {
		pool.Close()
		t.Fatalf("apply migrations: %v", err)
	}
	prev := dbPool
	InitDB(pool)
	t.Cleanup(func() {
		pool.Close()
		InitDB(prev)
	})
	return ctx
}

func companyTestTarget(t *testing.T, ctx context.Context) string {
	t.Helper()
	id := uuid.New().String()
	if _, err := dbPool.Exec(ctx,
		`INSERT INTO scope_targets (id, type, mode, scope_target, active) VALUES ($1, 'Company', 'Passive', $2, FALSE)`,
		id, "Example "+id[:8]); err != nil {
		t.Fatalf("create company target: %v", err)
	}
	t.Cleanup(func() {
		if _, err := dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, id); err != nil {
			t.Errorf("could not clean up scope target %s: %v", id, err)
		}
	})
	return id
}

func companyMustExec(t *testing.T, ctx context.Context, query string, args ...any) {
	t.Helper()
	if _, err := dbPool.Exec(ctx, query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// companyColumn returns the single text column of a query as a slice.
func companyColumn(t *testing.T, ctx context.Context, query string, args ...any) []string {
	t.Helper()
	rows, err := dbPool.Query(ctx, query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return out
}

func assertStrings(t *testing.T, got, want []string, what string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

// stubCompanyDomainTool replaces the tool container for one test.
func stubCompanyDomainTool(t *testing.T, run func(domain string) companyDomainRun, domains ...string) {
	t.Helper()
	prev := runCompanyDomainTool
	runCompanyDomainTool = func(_ context.Context, _ string, _ time.Duration, argv []string, stdin string) companyDomainRun {
		call := strings.Join(argv, " ") + " " + stdin
		for _, d := range domains {
			if strings.Contains(call, d) {
				return run(d)
			}
		}
		t.Errorf("no test domain in the command %q", call)
		return companyDomainRun{Err: errors.New("unknown domain")}
	}
	t.Cleanup(func() { runCompanyDomainTool = prev })
}

// A domain's stored rows are replaced only when its own run succeeded, and the scan names the domains
// that failed.
func TestCompanyDomainRunsKeepOldResultsUntilReplaced(t *testing.T) {
	ctx := companyTestDB(t)

	tools := []struct {
		name    string
		table   string
		execute func(scanID string, domains []string, target string)
		output  func(domain, marker string) string
		rows    string
	}{
		{
			name: "Amass Enum", table: "amass_enum_company_scans", execute: ExecuteAmassEnumCompanyScan,
			output: func(domain, marker string) string {
				return marker + "." + domain + " (FQDN) --> a_record --> 192.0.2.1 (IPAddress)\n"
			},
			rows: `SELECT split_part(record, '.', 1) FROM amass_enum_company_dns_records WHERE scope_target_id = $1 AND root_domain = $2 ORDER BY 1`,
		},
		{
			name: "DNSx", table: "dnsx_company_scans", execute: ExecuteDNSxCompanyScan,
			output: func(domain, marker string) string {
				return `{"host":"` + domain + `","txt":["` + marker + `"]}` + "\n"
			},
			rows: `SELECT record FROM dnsx_company_dns_records WHERE scope_target_id = $1 AND root_domain = $2 ORDER BY 1`,
		},
		{
			name: "Katana", table: "katana_company_scans", execute: ExecuteKatanaCompanyScan,
			output: func(domain, marker string) string {
				return `{"request":{"endpoint":"https://` + domain + `/"},"response":{"status_code":200,"body":"` + marker + `.s3.amazonaws.com"}}` + "\n"
			},
			rows: `SELECT split_part(replace(asset_url, 'https://', ''), '.', 1) FROM katana_company_cloud_assets WHERE scope_target_id = $1 AND root_domain = $2 ORDER BY 1`,
		},
	}

	const good, bad = "good.example.com", "bad.example.net"
	for _, tool := range tools {
		t.Run(tool.name, func(t *testing.T) {
			target := companyTestTarget(t, ctx)
			scan := func(status string, domains []string, run func(domain string) companyDomainRun) (gotStatus, gotError string) {
				t.Helper()
				scanID := uuid.New().String()
				companyMustExec(t, ctx, `INSERT INTO `+tool.table+` (scan_id, domains, status, scope_target_id) VALUES ($1, '[]', $2, $3)`, scanID, status, target)
				stubCompanyDomainTool(t, func(d string) companyDomainRun {
					r := run(d)
					if errors.Is(r.Err, context.Canceled) {
						companyMustExec(t, ctx, `UPDATE `+tool.table+` SET status = 'cancelled' WHERE scan_id = $1`, scanID)
					}
					return r
				}, good, bad)
				tool.execute(scanID, domains, target)
				if err := dbPool.QueryRow(ctx, `SELECT status, COALESCE(error, '') FROM `+tool.table+` WHERE scan_id = $1`, scanID).Scan(&gotStatus, &gotError); err != nil {
					t.Fatalf("read scan: %v", err)
				}
				return gotStatus, gotError
			}
			expect := func(step, goodRow string, badRows ...string) {
				t.Helper()
				assertStrings(t, companyColumn(t, ctx, tool.rows, target, good), []string{goodRow}, step+", "+good)
				assertStrings(t, companyColumn(t, ctx, tool.rows, target, bad), badRows, step+", "+bad)
			}
			both := []string{good, bad}

			status, errText := scan("pending", both, func(d string) companyDomainRun {
				return companyDomainRun{Stdout: tool.output(d, "first")}
			})
			if status != "success" || errText != "" {
				t.Errorf("clean run: status %q, error %q", status, errText)
			}
			expect("clean run", "first", "first")

			status, errText = scan("pending", both, func(d string) companyDomainRun {
				if d == bad {
					return companyDomainRun{Err: companyDomainLimitError{10 * time.Minute}}
				}
				return companyDomainRun{Stdout: tool.output(d, "second")}
			})
			if status != "success" || !strings.Contains(errText, "failed for 1 of 2 domains: "+bad) || strings.Contains(errText, good) {
				t.Errorf("one failed domain: status %q, error %q", status, errText)
			}
			expect("one failed domain", "second", "first")

			// The tool is killed at the limit, in the middle of a line.
			status, errText = scan("pending", both, func(d string) companyDomainRun {
				if d == bad {
					cut := strings.TrimSuffix(tool.output(d, "cut"), "\n")
					return companyDomainRun{Stdout: tool.output(d, "partial") + cut, Err: companyDomainLimitError{10 * time.Minute}}
				}
				return companyDomainRun{Stdout: tool.output(d, "second")}
			})
			if status != "success" || !strings.Contains(errText, "did not finish 1 of 2 domains: "+bad+" (stopped at the 10 minute limit)") || strings.Contains(errText, "failed") {
				t.Errorf("one incomplete domain: status %q, error %q", status, errText)
			}
			expect("one incomplete domain", "second", "first", "partial")

			status, errText = scan("pending", both, func(d string) companyDomainRun {
				return companyDomainRun{Stderr: "resolver refused\n", Err: errors.New("exit status 1")}
			})
			if status != "error" || !strings.Contains(errText, bad) || !strings.Contains(errText, good) || !strings.Contains(errText, "resolver refused") {
				t.Errorf("every domain failed: status %q, error %q", status, errText)
			}
			expect("every domain failed", "second", "first", "partial")

			status, _ = scan("pending", both, func(d string) companyDomainRun {
				return companyDomainRun{Err: context.Canceled}
			})
			if status != "cancelled" {
				t.Errorf("cancelled run: status %q", status)
			}
			expect("cancelled run", "second", "first", "partial")

			status, errText = scan("pending", both, func(d string) companyDomainRun {
				return companyDomainRun{Stdout: tool.output(d, "third")}
			})
			if status != "success" || errText != "" {
				t.Errorf("clean run after the others: status %q, error %q", status, errText)
			}
			expect("clean run after the others", "third", "third")
		})
	}
}

// Katana exits 0 when a site never answers, so that must not count as "this site has no assets".
func TestKatanaCompanyUnreachableSiteKeepsOldAssets(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	companyMustExec(t, ctx, `INSERT INTO katana_company_cloud_assets (scope_target_id, root_domain, asset_domain, asset_url, asset_type, service)
		VALUES ($1, 'example.com', 'example.com', 'https://old.s3.amazonaws.com', 'cloud_service', 'aws_s3')`, target)
	scanID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO katana_company_scans (scan_id, status, scope_target_id) VALUES ($1, 'pending', $2)`, scanID, target)
	stubCompanyDomainTool(t, func(string) companyDomainRun {
		return companyDomainRun{Stdout: `{"request":{"endpoint":"https://example.com"},"error":"no address found for host"}` + "\n"}
	}, "example.com")

	ExecuteKatanaCompanyScan(scanID, []string{"example.com"}, target)

	assertStrings(t, companyColumn(t, ctx, `SELECT asset_url FROM katana_company_cloud_assets WHERE scope_target_id = $1`, target),
		[]string{"https://old.s3.amazonaws.com"}, "stored assets")
	assertStrings(t, companyColumn(t, ctx, `SELECT status FROM katana_company_scans WHERE scan_id = $1`, scanID), []string{"error"}, "status")
}

// Katana and Amass exit 0 when their own timer ends a run, which is no proof that older results are gone.
func TestCompanyRunsEndedByTheToolsTimerAreIncomplete(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	prev := runCompanyDomainTool
	t.Cleanup(func() { runCompanyDomainTool = prev })
	var limit time.Duration
	var command string
	scan := func(table string, execute func(string, []string, string), run companyDomainRun) string {
		t.Helper()
		scanID := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO `+table+` (scan_id, domains, status, scope_target_id) VALUES ($1, '[]', 'pending', $2)`, scanID, target)
		runCompanyDomainTool = func(_ context.Context, _ string, l time.Duration, argv []string, _ string) companyDomainRun {
			limit, command = l, strings.Join(argv, " ")
			return run
		}
		execute(scanID, []string{"example.com"}, target)
		return companyColumn(t, ctx, `SELECT status || ' ' || COALESCE(split_part(error, '. ', 1), '') FROM `+table+` WHERE scan_id = $1`, scanID)[0]
	}

	page := func(asset string) string {
		return `{"request":{"endpoint":"https://example.com/"},"response":{"body":"` + asset + `.s3.amazonaws.com"}}` + "\n"
	}
	assets := func() []string {
		return companyColumn(t, ctx, `SELECT split_part(asset_url, '.', 1) FROM katana_company_cloud_assets WHERE scope_target_id = $1 ORDER BY 1`, target)
	}
	katana := func(run companyDomainRun) string {
		return scan("katana_company_scans", ExecuteKatanaCompanyScan, run)
	}
	katana(companyDomainRun{Stdout: page("old")})
	timerEnd := "[\x1b[33mWRN\x1b[0m] Could not crawl https://example.com: cause=\"context deadline exceeded\" chain=\"standard\"\n"
	if got := katana(companyDomainRun{Stdout: page("new"), Stderr: timerEnd}); got != "success Katana did not finish 1 of 1 domains: example.com (stopped at the 9 minute limit)" {
		t.Errorf("crawl ended by its timer: %q", got)
	}
	assertStrings(t, assets(), []string{"https://new", "https://old"}, "assets after a crawl ended by its timer")
	slowPage := "[WRN] Could not request seed URL https://example.com: cause=\"context deadline exceeded\"\n"
	if got := katana(companyDomainRun{Stdout: page("third"), Stderr: slowPage}); got != "success " {
		t.Errorf("complete crawl with a slow page: %q", got)
	}
	assertStrings(t, assets(), []string{"https://third"}, "assets after a complete crawl")

	name := func(host string) string { return host + ".example.com (FQDN) --> a_record --> 192.0.2.1 (IPAddress)\n" }
	names := func() []string {
		return companyColumn(t, ctx, `SELECT split_part(record, '.', 1) FROM amass_enum_company_dns_records WHERE scope_target_id = $1 ORDER BY 1`, target)
	}
	amass := func(run companyDomainRun) string {
		return scan("amass_enum_company_scans", ExecuteAmassEnumCompanyScan, run)
	}
	t.Setenv("ARS0N_SCAN_TIMEOUT_MINUTES", "")
	if got := amass(companyDomainRun{Stdout: name("old"), Elapsed: 24 * time.Minute}); got != "success " {
		t.Errorf("complete Amass run: %q", got)
	}
	if limit != 30*time.Minute || !strings.Contains(command, " -timeout 25 ") {
		t.Errorf("default Amass limits: runner %s, command %q", limit, command)
	}
	if got := amass(companyDomainRun{Stdout: name("new"), Elapsed: 25 * time.Minute}); got != "success Amass Enum did not finish 1 of 1 domains: example.com (stopped at the 25 minute limit)" {
		t.Errorf("Amass run ended by its own limit: %q", got)
	}
	assertStrings(t, names(), []string{"new", "old"}, "records after a run ended by its own limit")

	companyMustExec(t, ctx, `INSERT INTO company_tool_settings (scope_target_id, tool, settings) VALUES ($1, 'amass_enum_company', '{"timeoutMinutes": 300}')`, target)
	if got := amass(companyDomainRun{Stdout: name("third"), Elapsed: 40 * time.Minute}); got != "success " {
		t.Errorf("Amass run within a longer limit: %q", got)
	}
	if limit != 305*time.Minute || !strings.Contains(command, " -timeout 300 ") {
		t.Errorf("Amass limits after a longer time was saved: runner %s, command %q", limit, command)
	}
	assertStrings(t, names(), []string{"third"}, "records after a complete run")

	if got := (companyDomainLimitError{90 * time.Second}).Error(); got != "stopped at the 90 second limit" {
		t.Errorf("limit in seconds: %q", got)
	}
}

func TestKatanaCompanyCrawlsThreeDomainsAtOnce(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	domains := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}

	started := make(chan string, len(domains))
	release := map[string]chan struct{}{}
	for _, d := range domains {
		release[d] = make(chan struct{})
	}
	prev := runCompanyDomainTool
	t.Cleanup(func() { runCompanyDomainTool = prev })
	runCompanyDomainTool = func(ctx context.Context, _ string, _ time.Duration, argv []string, _ string) companyDomainRun {
		call := strings.Join(argv, " ")
		for _, d := range domains {
			if !strings.Contains(call, d) {
				continue
			}
			started <- d
			select {
			case <-release[d]:
			case <-ctx.Done():
				return companyDomainRun{Command: "crawl " + d, Err: ctx.Err()}
			}
			if d == "b.example.com" {
				return companyDomainRun{Command: "crawl " + d, Err: errors.New("exit status 1")}
			}
			return companyDomainRun{Command: "crawl " + d, Stdout: `{"request":{"endpoint":"https://` + d + `/"},"response":{"body":"` + d[:1] + `.s3.amazonaws.com"}}` + "\n"}
		}
		return companyDomainRun{Err: errors.New("unknown domain")}
	}
	start := func() (scanID string, ended chan struct{}) {
		scanID, ended = uuid.New().String(), make(chan struct{})
		companyMustExec(t, ctx, `INSERT INTO katana_company_scans (scan_id, status, scope_target_id) VALUES ($1, 'pending', $2)`, scanID, target)
		go func() {
			defer close(ended)
			ExecuteKatanaCompanyScan(scanID, domains, target)
		}()
		return scanID, ended
	}
	// nextStarted waits for n crawls to start and fails when one more starts with them.
	nextStarted := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			select {
			case <-started:
			case <-time.After(20 * time.Second):
				t.Fatalf("only %d of %d crawls started", i, n)
			}
		}
		select {
		case d := <-started:
			t.Fatalf("%s started while three domains were being crawled", d)
		case <-time.After(200 * time.Millisecond):
		}
	}
	wait := func(ended chan struct{}) {
		t.Helper()
		select {
		case <-ended:
		case <-time.After(20 * time.Second):
			t.Fatal("the scan did not end")
		}
	}
	progress := func(scanID, want string) {
		t.Helper()
		assertStrings(t, companyColumn(t, ctx, `SELECT CONCAT_WS(' ', status, progress_done, progress_total, progress_item) FROM katana_company_scans WHERE scan_id = $1`, scanID), []string{want}, "progress")
	}

	cancelled, ended := start()
	nextStarted(3)
	companyMustExec(t, ctx, `UPDATE katana_company_scans SET status = 'cancelled' WHERE scan_id = $1`, cancelled)
	CancelScanRun(cancelled, ErrCancelledByOperator)
	wait(ended)
	if len(started) != 0 {
		t.Error("a crawl started after the cancel")
	}
	progress(cancelled, "cancelled 0 5 a.example.com, b.example.com, c.example.com")

	scanID, ended := start()
	nextStarted(3)
	progress(scanID, "running 0 5 a.example.com, b.example.com, c.example.com")
	close(release["b.example.com"])
	nextStarted(1)
	progress(scanID, "running 1 5 a.example.com, c.example.com, d.example.com")
	// These end in the same moment, and each of them has to count.
	close(release["c.example.com"])
	close(release["a.example.com"])
	nextStarted(1)
	progress(scanID, "running 3 5 d.example.com, e.example.com")
	close(release["d.example.com"])
	close(release["e.example.com"])
	wait(ended)
	progress(scanID, "success 5 5")

	assertStrings(t, companyColumn(t, ctx, `SELECT asset_url FROM katana_company_cloud_assets WHERE scope_target_id = $1 ORDER BY 1`, target),
		[]string{"https://a.s3.amazonaws.com", "https://c.s3.amazonaws.com", "https://d.s3.amazonaws.com", "https://e.s3.amazonaws.com"}, "stored assets")
	assertStrings(t, companyColumn(t, ctx, `SELECT command || ' | ' || (result::jsonb->>'domains_scanned') || ' | ' || split_part(error, '.', 1) FROM katana_company_scans WHERE scan_id = $1`, scanID),
		[]string{"crawl a.example.com; crawl b.example.com; crawl c.example.com; crawl d.example.com; crawl e.example.com | 4 | Katana failed for 1 of 5 domains: b"}, "summary")
}

// A domain that reaches its limit must not stop the other domains of the same scan.
func TestScanPartCommandStopsOnlyItsPart(t *testing.T) {
	prevScan, prevPart := remoteKillFn, remoteKillPartFn
	t.Cleanup(func() { remoteKillFn, remoteKillPartFn = prevScan, prevPart })
	killed := make(chan string, 4)
	remoteKillFn = func(isRun bool, _, scanID string) { killed <- "scan " + scanID }
	remoteKillPartFn = func(container, partID string) { killed <- container + " part " + partID }

	ctx, cancel := context.WithCancel(context.Background())
	cmd, stop := NewTaggedDockerPartCommand(ctx, "s1", "p1", []string{"docker", "exec", "-i", "ars0n-framework-v2-katana-1", "katana"})
	assertStrings(t, cmd.Args, []string{"docker", "exec", "-e", "ARS0N_SCAN_ID=s1", "-e", "ARS0N_SCAN_PART=p1", "-i", "ars0n-framework-v2-katana-1", "katana", "-rl", "150"}, "exec")
	cancel()
	stop()
	if got := <-killed; got != "ars0n-framework-v2-katana-1 part p1" {
		t.Errorf("the end of one part stopped %q", got)
	}

	// Amass runs in its own container, which is found by the scan id.
	ctx, cancel = context.WithCancel(context.Background())
	_, stop = NewTaggedDockerPartCommand(ctx, "s1", "p2", []string{"docker", "run", "--rm", "caffix/amass", "enum"})
	cancel()
	stop()
	if got := <-killed; got != "scan s1" {
		t.Errorf("the end of a container run stopped %q", got)
	}
}

func TestNucleiReportsSelectedAssetsItCannotScan(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	asset := func(assetType, identifier, url, domain string) string {
		id := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO consolidated_attack_surface_assets (id, scope_target_id, asset_type, asset_identifier, url, domain) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, target, assetType, identifier, url, domain)
		return id
	}
	server := asset("live_web_server", "https://www.example.test", "https://www.example.test", "")
	bucket := asset("cloud_asset", "files.s3.amazonaws.com", "", "files.s3.amazonaws.com")
	empty := asset("live_web_server", "empty", "", "")
	gone := uuid.New().String()
	scanID := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO nuclei_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'running')`, scanID, target)
	scanError := func() []string {
		return companyColumn(t, ctx, `SELECT COALESCE(error, '') FROM nuclei_scans WHERE scan_id = $1`, scanID)
	}

	targets, err := convertAttackSurfaceAssetsToTargets(scanID, []string{server, bucket}, target, dbPool)
	if err != nil {
		t.Fatal(err)
	}
	assertStrings(t, targets, []string{"https://www.example.test", "files.s3.amazonaws.com"}, "targets")
	assertStrings(t, scanError(), []string{""}, "error of a scan with every asset")

	targets, err = convertAttackSurfaceAssetsToTargets(scanID, []string{gone, server, empty, "not-an-id"}, target, dbPool)
	if err != nil {
		t.Fatal(err)
	}
	assertStrings(t, targets, []string{"https://www.example.test"}, "targets that are left")
	assertStrings(t, scanError(), []string{"2 of 4 selected assets no longer exist and were not scanned. Select the targets again in the Nuclei settings. 1 of 4 selected assets have no address to scan."}, "error")

	if _, err = convertAttackSurfaceAssetsToTargets(scanID, []string{gone}, target, dbPool); err == nil || !strings.Contains(err.Error(), "1 of 1 selected assets no longer exist") {
		t.Errorf("nothing left to scan: %v", err)
	}
}
