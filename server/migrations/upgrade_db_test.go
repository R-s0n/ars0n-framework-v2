package migrations

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// upgradeTestDB makes an empty database beside the one in TRIAGE_TEST_DATABASE_URL and drops it again.
func upgradeTestDB(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TRIAGE_TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("no TRIAGE_TEST_DATABASE_URL in the environment")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	name := "upgrade_test_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		admin.Close()
		t.Fatalf("create database: %v", err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect to %s: %v", name, err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop database: %v", err)
		}
		admin.Close()
	})
	return ctx, pool
}

// schemaBeta007 is every table of beta-0.0.7 that a later migration gave a unique index, a foreign key
// or a check, as that release created it.
const schemaBeta007 = `
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE scope_targets (id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	type VARCHAR(50) NOT NULL CHECK (type IN ('Company', 'Wildcard', 'URL')),
	mode VARCHAR(50) NOT NULL CHECK (mode IN ('Passive', 'Active')),
	scope_target TEXT NOT NULL, active BOOLEAN DEFAULT false, created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE auto_scan_sessions (id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
	config_snapshot JSONB NOT NULL, status VARCHAR(32) NOT NULL DEFAULT 'pending',
	started_at TIMESTAMP DEFAULT NOW(), ended_at TIMESTAMP, steps_run JSONB, error_message TEXT,
	final_consolidated_subdomains INTEGER, final_live_web_servers INTEGER);
CREATE TABLE amass_scans (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scan_id UUID NOT NULL UNIQUE,
	domain TEXT NOT NULL, status VARCHAR(50) NOT NULL, result TEXT, error TEXT, stdout TEXT, stderr TEXT,
	command TEXT, execution_time TEXT, created_at TIMESTAMP DEFAULT NOW(),
	scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
	auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL);
CREATE TABLE dns_records (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scan_id UUID NOT NULL,
	record TEXT NOT NULL, record_type TEXT NOT NULL, created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE ips (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scan_id UUID NOT NULL,
	ip_address TEXT NOT NULL, created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE subdomains (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scan_id UUID NOT NULL,
	subdomain TEXT NOT NULL, created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE asns (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scan_id UUID NOT NULL,
	number TEXT NOT NULL, raw_data TEXT NOT NULL, created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE subnets (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scan_id UUID NOT NULL,
	cidr TEXT NOT NULL, raw_data TEXT NOT NULL, created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE metabigor_asn_data (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scan_id UUID NOT NULL,
	asn_number VARCHAR(20), organization TEXT, country VARCHAR(10), scan_type VARCHAR(20),
	created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE metabigor_ip_intelligence (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scan_id UUID NOT NULL,
	ip_address INET, asn VARCHAR(20), organization TEXT, country VARCHAR(10), city VARCHAR(100),
	open_ports INTEGER[], services TEXT[], created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE threat_model (id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
	category TEXT NOT NULL, url TEXT NOT NULL, mechanism TEXT, target_object TEXT, steps TEXT,
	security_controls TEXT, impact_customer_data TEXT, impact_attacker_scope TEXT,
	impact_company_reputation TEXT, created_at TIMESTAMP DEFAULT NOW(), updated_at TIMESTAMP DEFAULT NOW());
CREATE TABLE parameter_enumeration_results (id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	scan_id UUID NOT NULL, scan_type VARCHAR(50) NOT NULL,
	scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
	endpoint_url TEXT NOT NULL, parameter_name TEXT NOT NULL, parameter_type VARCHAR(50) NOT NULL,
	example_value TEXT, confidence VARCHAR(50), created_at TIMESTAMP DEFAULT NOW());
CREATE TABLE consolidated_url_endpoints (id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
	url TEXT NOT NULL, normalized_url TEXT NOT NULL, domain TEXT NOT NULL, path TEXT NOT NULL,
	method VARCHAR(10) DEFAULT 'GET', is_direct BOOLEAN DEFAULT true, origin_url TEXT,
	status_codes JSONB DEFAULT '[]', headers JSONB DEFAULT '{}', response_headers JSONB DEFAULT '{}',
	request_count INTEGER DEFAULT 1, first_seen TIMESTAMP DEFAULT NOW(), last_seen TIMESTAMP DEFAULT NOW(),
	sources TEXT[] DEFAULT '{}', created_at TIMESTAMP DEFAULT NOW(), UNIQUE(scope_target_id, url, method));
CREATE TABLE ai_api_keys (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), provider VARCHAR(100) NOT NULL,
	api_key_name VARCHAR(200) NOT NULL, key_values JSONB NOT NULL, created_at TIMESTAMP DEFAULT NOW(),
	updated_at TIMESTAMP DEFAULT NOW(), UNIQUE(provider, api_key_name));

INSERT INTO ai_api_keys (provider, api_key_name, key_values) VALUES ('OpenAI', 'old', '{"api_key": "sk-old"}');
INSERT INTO scope_targets (id, type, mode, scope_target) VALUES
	('00000000-0000-0000-0000-0000000000a1', 'Wildcard', 'Passive', '*.Shop.Example.com'),
	('00000000-0000-0000-0000-0000000000a2', 'Wildcard', 'Passive', '*.Api.Example.com'),
	('00000000-0000-0000-0000-0000000000a3', 'Wildcard', 'Passive', '*.api.example.com'),
	('00000000-0000-0000-0000-0000000000a4', 'URL', 'Passive', 'https://Example.com/Case');

-- Two Auto scans that a closed tab left open, and one that finished.
INSERT INTO auto_scan_sessions (scope_target_id, config_snapshot, status, started_at) VALUES
	('00000000-0000-0000-0000-0000000000a1', '{}', 'running', '2026-01-01'),
	('00000000-0000-0000-0000-0000000000a1', '{}', 'running', '2026-01-02'),
	('00000000-0000-0000-0000-0000000000a1', '{}', 'completed', '2026-01-03');

-- One row of a scan that is still there and one of a scan that is gone, in each child table.
INSERT INTO amass_scans (scan_id, domain, status, scope_target_id)
	VALUES ('00000000-0000-0000-0000-0000000000b1', 'example.com', 'success', '00000000-0000-0000-0000-0000000000a1');
INSERT INTO dns_records (scan_id, record, record_type) SELECT s, 'www', 'A' FROM unnest(ARRAY['00000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000000b9']::uuid[]) s;
INSERT INTO ips (scan_id, ip_address) SELECT s, '192.0.2.1' FROM unnest(ARRAY['00000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000000b9']::uuid[]) s;
INSERT INTO subdomains (scan_id, subdomain) SELECT s, 'www.example.com' FROM unnest(ARRAY['00000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000000b9']::uuid[]) s;
INSERT INTO asns (scan_id, number, raw_data) SELECT s, 'AS64500', '' FROM unnest(ARRAY['00000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000000b9']::uuid[]) s;
INSERT INTO subnets (scan_id, cidr, raw_data) SELECT s, '192.0.2.0/24', '' FROM unnest(ARRAY['00000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000000b9']::uuid[]) s;
INSERT INTO metabigor_asn_data (scan_id, asn_number) VALUES ('00000000-0000-0000-0000-0000000000b9', 'AS64500');
INSERT INTO metabigor_ip_intelligence (scan_id, ip_address) VALUES ('00000000-0000-0000-0000-0000000000b9', '192.0.2.1');

-- More threats of one kind than a three-digit code can number.
INSERT INTO threat_model (scope_target_id, category, url)
	SELECT '00000000-0000-0000-0000-0000000000a4', 'spoofing', 'https://example.com/' || n FROM generate_series(1, 1100) n;

-- One finding stored twice, and one address under two methods.
INSERT INTO parameter_enumeration_results (scan_id, scan_type, scope_target_id, endpoint_url, parameter_name, parameter_type)
	SELECT '00000000-0000-0000-0000-0000000000c1', 'arjun', '00000000-0000-0000-0000-0000000000a4', 'https://example.com/', 'q', 'query' FROM generate_series(1, 2);
INSERT INTO consolidated_url_endpoints (scope_target_id, url, normalized_url, domain, path, method)
	SELECT '00000000-0000-0000-0000-0000000000a4', 'https://example.com/', '/', 'example.com', '/', m FROM unnest(ARRAY['GET', 'POST']) m;`

func TestUpgradeFromTheOldPublicVersion(t *testing.T) {
	ctx, pool := upgradeTestDB(t)
	if _, err := pool.Exec(ctx, schemaBeta007); err != nil {
		t.Fatalf("build the old database: %v", err)
	}
	if _, err := Apply(ctx, pool); err != nil {
		t.Fatalf("upgrade: %v", err)
	}

	for _, c := range []struct{ what, query, want string }{
		{"Auto scans still open", `SELECT count(*)::text FROM auto_scan_sessions WHERE status IN ('pending','running')`, "0"},
		{"Auto scans closed with a time and a reason", `SELECT count(*)::text FROM auto_scan_sessions
			WHERE status = 'interrupted' AND ended_at IS NOT NULL AND error_message <> ''`, "2"},
		{"finished Auto scans left alone", `SELECT count(*)::text FROM auto_scan_sessions WHERE status = 'completed' AND error_message IS NULL`, "1"},
		{"rows of the scan that is still there", `SELECT (SELECT count(*) FROM dns_records) || ' ' || (SELECT count(*) FROM ips) || ' ' ||
			(SELECT count(*) FROM subdomains) || ' ' || (SELECT count(*) FROM asns) || ' ' || (SELECT count(*) FROM subnets)`, "1 1 1 1 1"},
		{"threats with their own code", `SELECT count(DISTINCT threat_code)::text FROM threat_model`, "1100"},
		{"code of threat 1100", `SELECT max(threat_code) FROM threat_model WHERE length(threat_code) = 5`, "S1100"},
		{"parameter results", `SELECT count(*)::text FROM parameter_enumeration_results`, "1"},
		{"endpoints", `SELECT count(*)::text FROM consolidated_url_endpoints`, "2"},
		{"the value of an AI key", `SELECT key_values::jsonb->>'api_key' FROM ai_api_keys`, "sk-old"},
		{"target names", `SELECT string_agg(scope_target, ' ' ORDER BY id) FROM scope_targets`,
			"*.shop.example.com *.Api.Example.com *.api.example.com https://Example.com/Case"},
	} {
		var got string
		if err := pool.QueryRow(ctx, c.query).Scan(&got); err != nil {
			t.Errorf("%s: %v", c.what, err)
		} else if got != c.want {
			t.Errorf("%s = %q, want %q", c.what, got, c.want)
		}
	}
}

// Deleting a parent row searches every child table for it. Without an index that search reads the
// whole child table, so deleting a large target took minutes.
func TestEveryForeignKeyHasAnIndex(t *testing.T) {
	ctx, pool := upgradeTestDB(t)
	if _, err := Apply(ctx, pool); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rows, err := pool.Query(ctx, `
		SELECT c.conrelid::regclass::text || ' ' || pg_get_constraintdef(c.oid)
		  FROM pg_constraint c
		 WHERE c.contype = 'f' AND c.connamespace = 'public'::regnamespace
		   AND NOT EXISTS (
		       SELECT 1 FROM pg_index i
		        WHERE i.indrelid = c.conrelid
		          AND (i.indkey::int2[])[0:cardinality(c.conkey) - 1] @> c.conkey
		          AND (i.indpred IS NULL
		               OR pg_get_expr(i.indpred, i.indrelid) = (SELECT '(' || quote_ident(a.attname) || ' IS NOT NULL)'
		                    FROM pg_attribute a WHERE a.attrelid = c.conrelid AND a.attnum = c.conkey[1])))
		 ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var missing string
		if err := rows.Scan(&missing); err != nil {
			t.Fatal(err)
		}
		t.Errorf("no index for %s", missing)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
