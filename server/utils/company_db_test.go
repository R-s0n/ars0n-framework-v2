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
			expect := func(step, goodRow, badRow string) {
				t.Helper()
				assertStrings(t, companyColumn(t, ctx, tool.rows, target, good), []string{goodRow}, step+", "+good)
				assertStrings(t, companyColumn(t, ctx, tool.rows, target, bad), []string{badRow}, step+", "+bad)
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
					return companyDomainRun{Stdout: tool.output(d, "partial"), Err: companyDomainLimitError{10 * time.Minute}}
				}
				return companyDomainRun{Stdout: tool.output(d, "second")}
			})
			if status != "success" || !strings.Contains(errText, bad) || strings.Contains(errText, good) {
				t.Errorf("one failed domain: status %q, error %q", status, errText)
			}
			expect("one failed domain", "second", "first")

			status, errText = scan("pending", both, func(d string) companyDomainRun {
				return companyDomainRun{Stderr: "resolver refused\n", Err: errors.New("exit status 1")}
			})
			if status != "error" || !strings.Contains(errText, bad) || !strings.Contains(errText, good) || !strings.Contains(errText, "resolver refused") {
				t.Errorf("every domain failed: status %q, error %q", status, errText)
			}
			expect("every domain failed", "second", "first")

			status, _ = scan("pending", both, func(d string) companyDomainRun {
				return companyDomainRun{Err: context.Canceled}
			})
			if status != "cancelled" {
				t.Errorf("cancelled run: status %q", status)
			}
			expect("cancelled run", "second", "first")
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
