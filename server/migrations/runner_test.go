package migrations

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"ars0n-framework-v2-server/utils"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestLoadEmbeddedMigrationsAreValidAndSequential(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(list) < 2 {
		t.Fatalf("expected at least 2 migrations (baseline + FK cleanup), got %d", len(list))
	}

	for i, m := range list {
		if m.Version != i+1 {
			t.Errorf("migration %d (%s) has version %d, want contiguous %d", i, m.Filename, m.Version, i+1)
		}
		if len(m.Checksum) != 64 {
			t.Errorf("migration %s checksum len = %d, want 64 hex chars", m.Filename, len(m.Checksum))
		}
		if strings.ContainsAny(m.SQL, "\u2013\u2014") {
			t.Errorf("migration %s contains forbidden em/en dash", m.Filename)
		}
		upper := strings.ToUpper(m.SQL)
		if strings.Contains(upper, "CONCURRENTLY") {
			t.Errorf("migration %s uses CONCURRENTLY, which cannot execute inside a migration transaction", m.Filename)
		}
		if strings.Contains(upper, "VACUUM ") {
			t.Errorf("migration %s uses VACUUM, which cannot execute inside a migration transaction", m.Filename)
		}
		if matched, _ := regexp.MatchString(`LIKE\s+'%'[a-zA-Z0-9_]+'%'`, m.SQL); matched {
			t.Errorf("migration %s has unescaped single quotes inside a LIKE literal (use doubled single quotes '')", m.Filename)
		}
	}
}

func TestBaselineIncludesAll188TablesAndNucleiDefaults(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	baseline := list[0]
	if baseline.Version != 1 || baseline.Name != "v2_0_baseline" {
		t.Fatalf("first migration = %04d_%s, want 0001_v2_0_baseline", baseline.Version, baseline.Name)
	}

	re := regexp.MustCompile(`(?i)CREATE TABLE IF NOT EXISTS\s+([a-z_][a-z0-9_]*)`)
	tables := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(baseline.SQL, -1) {
		tables[strings.ToLower(m[1])] = true
	}
	if len(tables) != 188 {
		t.Errorf("baseline table count = %d, want 188", len(tables))
	}

	mustHave := []string{
		"scope_targets", "nuclei_configs",
		// 4 previously lazy-only tables
		"ctl_company_scans", "flow_threat_links", "metabigor_asn_data", "metabigor_ip_intelligence",
		// Feature-boot tables
		"triage_runs", "triage_bodies", "request_flows", "detected_flow_names",
		"replay_request_versions", "replay_variant_meta", "session_refresh_runs", "flow_detection_config",
	}
	for _, tbl := range mustHave {
		if !tables[tbl] {
			t.Errorf("baseline is missing required table %q", tbl)
		}
	}

	// Ensure nuclei_configs defaults in 0001 stay locked to utils.DefaultNucleiTemplates/Severities.
	wantTmpl := utils.PostgresArrayLiteral(utils.DefaultNucleiTemplates)
	wantSev := utils.PostgresArrayLiteral(utils.DefaultNucleiSeverities)
	if !strings.Contains(baseline.SQL, wantTmpl) {
		t.Errorf("baseline does not contain DefaultNucleiTemplates literal %s", wantTmpl)
	}
	if !strings.Contains(baseline.SQL, wantSev) {
		t.Errorf("baseline does not contain DefaultNucleiSeverities literal %s", wantSev)
	}
}

func TestMigration0002CoversAllEightForeignKeys(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	m2 := list[1]
	if m2.Version != 2 || m2.Name != "fk_integrity_cleanup" {
		t.Fatalf("second migration = %04d_%s, want 0002_fk_integrity_cleanup", m2.Version, m2.Name)
	}
	expected := []struct {
		child  string
		parent string
	}{
		{"dns_records", "amass_scans"},
		{"ips", "amass_scans"},
		{"subdomains", "amass_scans"},
		{"asns", "amass_scans"},
		{"subnets", "amass_scans"},
		{"metabigor_asn_data", "metabigor_company_scans"},
		{"metabigor_ip_intelligence", "metabigor_company_scans"},
		{"endpoint_validation_queue", "endpoint_validation_scans"},
	}
	for _, tc := range expected {
		delToken := "DELETE FROM " + tc.child
		fkToken := "ADD CONSTRAINT fk_" + tc.child + "_scan_id\n\t\t\tFOREIGN KEY (scan_id) REFERENCES " + tc.parent + "(scan_id) ON DELETE CASCADE"
		delIdx := strings.Index(m2.SQL, delToken)
		fkIdx := strings.Index(m2.SQL, fkToken)
		if delIdx < 0 {
			t.Errorf("0002 missing orphan sweep for %s", tc.child)
		}
		if fkIdx < 0 {
			t.Errorf("0002 missing cascading FK for %s referencing %s(scan_id)", tc.child, tc.parent)
		}
		if delIdx >= 0 && fkIdx >= 0 && delIdx > fkIdx {
			t.Errorf("0002 sweeps %s after adding FK instead of before", tc.child)
		}
	}
}

func TestMigration0003IndexesCoverHotTablesAndTrigrams(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(list) < 3 {
		t.Fatalf("expected at least 3 migrations, got %d", len(list))
	}
	m3 := list[2]
	if m3.Version != 3 || m3.Name != "performance_indexes" {
		t.Fatalf("third migration = %04d_%s, want 0003_performance_indexes", m3.Version, m3.Name)
	}
	if !strings.Contains(m3.SQL, "CREATE EXTENSION IF NOT EXISTS pg_trgm;") {
		t.Errorf("0003 missing pg_trgm extension")
	}
	for _, want := range []string{
		"idx_auto_scan_sessions_target_started",
		"idx_subdomains_scan_subdomain",
		"idx_vector_reflection_probes_vector_status_probed",
		"idx_manual_crawl_captures_url_trgm",
		"idx_target_urls_url_trgm",
		"idx_consolidated_subdomains_subdomain_trgm",
	} {
		if !strings.Contains(m3.SQL, want) {
			t.Errorf("0003 missing expected index %s", want)
		}
	}
}

func TestMigration0004CreatesByteaScreenshotTableAndBackfill(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(list) < 4 {
		t.Fatalf("expected at least 4 migrations, got %d", len(list))
	}
	m4 := list[3]
	if m4.Version != 4 || m4.Name != "target_url_screenshots" {
		t.Fatalf("fourth migration = %04d_%s, want 0004_target_url_screenshots", m4.Version, m4.Name)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS target_url_screenshots",
		"data BYTEA NOT NULL",
		"REFERENCES target_urls(id) ON DELETE CASCADE",
		"UPDATE consolidated_attack_surface_assets",
	} {
		if !strings.Contains(m4.SQL, want) {
			t.Errorf("0004 missing expected clause %q", want)
		}
	}
}

func TestMigration0005CreatesAuthRBACTables(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(list) < 5 {
		t.Fatalf("expected at least 5 migrations, got %d", len(list))
	}
	m5 := list[4]
	if m5.Version != 5 || m5.Name != "auth_rbac_and_secrets" {
		t.Fatalf("fifth migration = %04d_%s, want 0005_auth_rbac_and_secrets", m5.Version, m5.Name)
	}
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS users",
		"CREATE TABLE IF NOT EXISTS auth_sessions",
		"CREATE TABLE IF NOT EXISTS webauthn_credentials",
		"CREATE TABLE IF NOT EXISTS invite_tokens",
		"CREATE TABLE IF NOT EXISTS api_tokens",
		"CREATE TABLE IF NOT EXISTS extension_pair_codes",
		"CREATE TABLE IF NOT EXISTS user_preferences",
		"CREATE TABLE IF NOT EXISTS security_audit_log",
		"CREATE TABLE IF NOT EXISTS scope_target_members",
		"ADD COLUMN IF NOT EXISTS created_by",
		"ADD COLUMN IF NOT EXISTS visibility",
	} {
		if !strings.Contains(m5.SQL, want) {
			t.Errorf("0005 missing expected clause %q", want)
		}
	}
}

func TestLoadFromFSRejectsMalformedAndDuplicateFiles(t *testing.T) {
	badName := fstest.MapFS{"bad_name.sql": {Data: []byte("SELECT 1;")}}
	if _, err := loadFromFS(badName); err == nil {
		t.Error("expected malformed filename to be rejected")
	}

	dupVer := fstest.MapFS{
		"0001_first.sql":  {Data: []byte("SELECT 1;")},
		"0001_second.sql": {Data: []byte("SELECT 2;")},
	}
	if _, err := loadFromFS(dupVer); err == nil {
		t.Error("expected duplicate version number to be rejected")
	}

	emptySQL := fstest.MapFS{"0001_empty.sql": {Data: []byte("   \n  ")}}
	if _, err := loadFromFS(emptySQL); err == nil {
		t.Error("expected empty migration file to be rejected")
	}
}

// --- Fake connRunner / txRunner / pgx.Rows for unit-testing Apply orchestration ---

type fakeAppliedRows struct {
	items []struct {
		ver int
		sum string
	}
	idx int
}

func (r *fakeAppliedRows) Close()                                       {}
func (r *fakeAppliedRows) Err() error                                   { return nil }
func (r *fakeAppliedRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *fakeAppliedRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakeAppliedRows) Next() bool {
	if r.idx >= len(r.items) {
		return false
	}
	r.idx++
	return true
}
func (r *fakeAppliedRows) Scan(dest ...any) error {
	cur := r.items[r.idx-1]
	*(dest[0].(*int)) = cur.ver
	*(dest[1].(*string)) = cur.sum
	return nil
}
func (r *fakeAppliedRows) Values() ([]any, error) { return nil, nil }
func (r *fakeAppliedRows) RawValues() [][]byte    { return nil }
func (r *fakeAppliedRows) Conn() *pgx.Conn        { return nil }

type fakeTx struct {
	execs      []string
	failOn     string
	committed  bool
	rolledBack bool
}

func (f *fakeTx) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	f.execs = append(f.execs, sql)
	if f.failOn != "" && strings.Contains(sql, f.failOn) {
		return pgconn.CommandTag{}, errors.New("simulated migration error")
	}
	return pgconn.CommandTag{}, nil
}
func (f *fakeTx) Commit(context.Context) error   { f.committed = true; return nil }
func (f *fakeTx) Rollback(context.Context) error { f.rolledBack = true; return nil }

type fakeConn struct {
	locked   bool
	unlocked bool
	released bool
	applied  []struct {
		ver int
		sum string
	}
	txs    []*fakeTx
	failOn string
}

func (c *fakeConn) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, "pg_advisory_lock") {
		c.locked = true
	}
	if strings.Contains(sql, "pg_advisory_unlock") {
		c.unlocked = true
	}
	return pgconn.CommandTag{}, nil
}
func (c *fakeConn) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return &fakeAppliedRows{items: c.applied}, nil
}
func (c *fakeConn) Begin(context.Context) (txRunner, error) {
	tx := &fakeTx{failOn: c.failOn}
	c.txs = append(c.txs, tx)
	return tx, nil
}
func (c *fakeConn) Release() { c.released = true }

func TestApplyWithConnSkipsAppliedAndCommitsPendingUnderLock(t *testing.T) {
	m1 := Migration{Version: 1, Name: "first", Filename: "0001_first.sql", Checksum: "aaa", SQL: "SELECT 1;"}
	m2 := Migration{Version: 2, Name: "second", Filename: "0002_second.sql", Checksum: "bbb", SQL: "SELECT 2;"}

	fc := &fakeConn{
		applied: []struct {
			ver int
			sum string
		}{{ver: 1, sum: "aaa"}},
	}
	summary, err := applyWithConn(context.Background(), fc, []Migration{m1, m2})
	if err != nil {
		t.Fatalf("applyWithConn returned error: %v", err)
	}
	if !fc.locked || !fc.unlocked || !fc.released {
		t.Fatalf("lock lifecycle broken: locked=%v unlocked=%v released=%v", fc.locked, fc.unlocked, fc.released)
	}
	if summary.AlreadyApplied != 1 {
		t.Errorf("AlreadyApplied = %d, want 1", summary.AlreadyApplied)
	}
	if len(summary.NewlyApplied) != 1 || summary.NewlyApplied[0] != 2 {
		t.Errorf("NewlyApplied = %v, want [2]", summary.NewlyApplied)
	}
	if len(fc.txs) != 1 || !fc.txs[0].committed || fc.txs[0].rolledBack {
		t.Fatalf("expected 1 committed tx, got %d", len(fc.txs))
	}
}

func TestApplyWithConnRollsBackAndUnlocksOnFailure(t *testing.T) {
	m1 := Migration{Version: 1, Name: "ok", Filename: "0001_ok.sql", Checksum: "aaa", SQL: "SELECT 1;"}
	m2 := Migration{Version: 2, Name: "boom", Filename: "0002_boom.sql", Checksum: "bbb", SQL: "FAIL_HERE;"}

	fc := &fakeConn{failOn: "FAIL_HERE"}
	summary, err := applyWithConn(context.Background(), fc, []Migration{m1, m2})
	if err == nil {
		t.Fatal("expected error from failing migration 0002")
	}
	if !fc.locked || !fc.unlocked || !fc.released {
		t.Fatalf("lock lifecycle must always release on failure: locked=%v unlocked=%v released=%v", fc.locked, fc.unlocked, fc.released)
	}
	if len(summary.NewlyApplied) != 1 || summary.NewlyApplied[0] != 1 {
		t.Errorf("NewlyApplied = %v, want [1]", summary.NewlyApplied)
	}
	if len(fc.txs) != 2 || !fc.txs[0].committed || !fc.txs[1].rolledBack || fc.txs[1].committed {
		t.Fatalf("tx rollback state wrong: tx0.committed=%v tx1.rolledBack=%v tx1.committed=%v",
			fc.txs[0].committed, fc.txs[1].rolledBack, fc.txs[1].committed)
	}
}

func TestMigration0006GrantsOnlyAllowlistedMcpTables(t *testing.T) {
	list, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(list) < 6 {
		t.Fatalf("expected at least 6 migrations, got %d", len(list))
	}
	m6 := list[5]
	if m6.Version != 6 || m6.Name != "least_privilege_grants" {
		t.Fatalf("sixth migration = %04d_%s, want 0006_least_privilege_grants", m6.Version, m6.Name)
	}
	for _, mustAllow := range []string{
		"'scope_targets'",
		"'scope_target_members'",
		"'target_urls'",
		"'nuclei_scans'",
		"'vector_scans'",
	} {
		if !strings.Contains(m6.SQL, mustAllow) {
			t.Errorf("0006_least_privilege_grants.sql missing required allowlist entry %s", mustAllow)
		}
	}
	// Verify NONE of the auth or secret tables appear inside the quoted allowlist array.
	for _, mustDeny := range []string{
		"'users'",
		"'auth_sessions'",
		"'webauthn_credentials'",
		"'api_tokens'",
		"'api_keys'",
		"'ai_api_keys'",
		"'oob_webhook_settings'",
		"'framework_secrets'",
		"'user_settings'",
		"'session_tokens'",
		"'session_keepers'",
	} {
		if strings.Contains(m6.SQL, mustDeny) {
			t.Errorf("0006_least_privilege_grants.sql must never grant MCP access to %s", mustDeny)
		}
	}
}
