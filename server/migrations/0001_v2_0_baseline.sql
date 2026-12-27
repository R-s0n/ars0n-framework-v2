-- 0001_v2_0_baseline.sql
-- Consolidated v2.0 baseline schema for Ars0n Framework v2.
-- Idempotent across both fresh PostgreSQL 18 databases and upgrades from beta-0.1.x.
-- Includes all 188 framework tables (including previously lazy-only and feature-boot tables).

-- ============================================================================
-- Core schema (server/database.go)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DROP TABLE IF EXISTS requests CASCADE;

CREATE TABLE IF NOT EXISTS scope_targets (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			type VARCHAR(50) NOT NULL CHECK (type IN ('Company', 'Wildcard', 'URL')),
			mode VARCHAR(50) NOT NULL CHECK (mode IN ('Passive', 'Active')),
			scope_target TEXT NOT NULL,
			active BOOLEAN DEFAULT false,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS auto_scan_sessions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			config_snapshot JSONB NOT NULL,
			status VARCHAR(32) NOT NULL DEFAULT 'pending',
			started_at TIMESTAMP DEFAULT NOW(),
			ended_at TIMESTAMP,
			steps_run JSONB,
			error_message TEXT,
			final_consolidated_subdomains INTEGER,
			final_live_web_servers INTEGER
		);

-- Up to beta-0.0.7 the browser ran Auto scan, and only an open page closed its session. No scan is
-- behind such a row any more, one target can have several, and a row left open would be started again.
DO $$
BEGIN
	IF to_regclass('auto_scan_sessions_one_live_per_target') IS NULL THEN
		UPDATE auto_scan_sessions
		   SET status = 'interrupted',
		       ended_at = COALESCE(ended_at, NOW()),
		       error_message = COALESCE(error_message, 'This Auto scan was still open when the framework was upgraded. Start it again if you need it.')
		 WHERE status IN ('pending', 'running');
	END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS auto_scan_sessions_one_live_per_target
			ON auto_scan_sessions (scope_target_id)
			WHERE status IN ('pending', 'running');

CREATE TABLE IF NOT EXISTS user_settings (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			amass_rate_limit INTEGER DEFAULT 10,
			httpx_rate_limit INTEGER DEFAULT 150,
			subfinder_rate_limit INTEGER DEFAULT 20,
			gau_rate_limit INTEGER DEFAULT 10,
			sublist3r_rate_limit INTEGER DEFAULT 10,
			ctl_rate_limit INTEGER DEFAULT 10,
			shuffledns_rate_limit INTEGER DEFAULT 10000,
			cewl_rate_limit INTEGER DEFAULT 10,
			gospider_rate_limit INTEGER DEFAULT 5,
			subdomainizer_rate_limit INTEGER DEFAULT 5,
			nuclei_screenshot_rate_limit INTEGER DEFAULT 20,
			custom_user_agent TEXT,
			custom_header TEXT,
			burp_proxy_ip TEXT DEFAULT '127.0.0.1',
			burp_proxy_port INTEGER DEFAULT 8080,
			burp_api_ip TEXT DEFAULT '127.0.0.1',
			burp_api_port INTEGER DEFAULT 1337,
			burp_api_key TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

INSERT INTO user_settings (id)
		SELECT gen_random_uuid()
		WHERE NOT EXISTS (SELECT 1 FROM user_settings LIMIT 1);

CREATE TABLE IF NOT EXISTS mcp_server_config (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			enabled BOOLEAN DEFAULT TRUE,
			port INTEGER DEFAULT 3001,
			max_results INTEGER DEFAULT 50,
			result_truncation_length INTEGER DEFAULT 3000,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

INSERT INTO mcp_server_config (id)
		SELECT gen_random_uuid()
		WHERE NOT EXISTS (SELECT 1 FROM mcp_server_config LIMIT 1);

CREATE TABLE IF NOT EXISTS oob_webhook_settings (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			provider TEXT NOT NULL DEFAULT '',
			listening_url TEXT NOT NULL DEFAULT '',
			results_url TEXT NOT NULL DEFAULT '',
			auth_header TEXT NOT NULL DEFAULT '',
			api_key TEXT NOT NULL DEFAULT '',
			collector_label TEXT NOT NULL DEFAULT '',
			collector_host TEXT NOT NULL DEFAULT '',
			encryption_mode TEXT NOT NULL DEFAULT 'server',
			wildcard_dns BOOLEAN NOT NULL DEFAULT FALSE,
			poll_after_param TEXT NOT NULL DEFAULT '',
			verified_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

INSERT INTO oob_webhook_settings (id)
		SELECT gen_random_uuid()
		WHERE NOT EXISTS (SELECT 1 FROM oob_webhook_settings LIMIT 1);

CREATE TABLE IF NOT EXISTS api_keys (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tool_name VARCHAR(100) NOT NULL,
			api_key_name VARCHAR(200) NOT NULL,
			api_key_value TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(tool_name, api_key_name)
		);

CREATE TABLE IF NOT EXISTS ai_api_keys (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			provider VARCHAR(100) NOT NULL,
			api_key_name VARCHAR(200) NOT NULL,
			key_values JSONB NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(provider, api_key_name)
		);

CREATE TABLE IF NOT EXISTS auto_scan_config (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			amass BOOLEAN DEFAULT TRUE,
			sublist3r BOOLEAN DEFAULT TRUE,
			assetfinder BOOLEAN DEFAULT TRUE,
			gau BOOLEAN DEFAULT TRUE,
			ctl BOOLEAN DEFAULT TRUE,
			subfinder BOOLEAN DEFAULT TRUE,
			consolidate_httpx_round1 BOOLEAN DEFAULT TRUE,
			shuffledns BOOLEAN DEFAULT TRUE,
			cewl BOOLEAN DEFAULT TRUE,
			consolidate_httpx_round2 BOOLEAN DEFAULT TRUE,
			gospider BOOLEAN DEFAULT TRUE,
			subdomainizer BOOLEAN DEFAULT TRUE,
			consolidate_httpx_round3 BOOLEAN DEFAULT TRUE,
			nuclei_screenshot BOOLEAN DEFAULT TRUE,
			metadata BOOLEAN DEFAULT TRUE,
			nuclei BOOLEAN DEFAULT TRUE,
			max_consolidated_subdomains INTEGER DEFAULT 2500,
			max_live_web_servers INTEGER DEFAULT 500,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

INSERT INTO auto_scan_config (id)
		SELECT gen_random_uuid()
		WHERE NOT EXISTS (SELECT 1 FROM auto_scan_config LIMIT 1);

CREATE TABLE IF NOT EXISTS auto_scan_state (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			current_step TEXT NOT NULL,
			is_paused BOOLEAN DEFAULT false,
			is_cancelled BOOLEAN DEFAULT false,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id)
		);

CREATE TABLE IF NOT EXISTS amass_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS amass_intel_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			company_name TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS amass_enum_company_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			domains JSONB NOT NULL DEFAULT '[]',
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS httpx_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE, 
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS gau_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE, 
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS sublist3r_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS assetfinder_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS ctl_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS subfinder_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS shuffledns_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS cewl_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS shufflednscustom_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS gospider_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS subdomainizer_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS nuclei_screenshots (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS metadata_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			domain TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL,
			config JSONB
		);

CREATE TABLE IF NOT EXISTS company_metadata_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL,
			ip_port_scan_id UUID NOT NULL,
			status VARCHAR(50) NOT NULL,
			error_message TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id) REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS securitytrails_company_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			company_name TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS github_recon_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			company_name TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS shodan_company_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			company_name TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS censys_company_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			company_name TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS metabigor_company_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			company_name TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS cloud_enum_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			company_name TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS katana_company_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			domains JSONB NOT NULL DEFAULT '[]',
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS dnsx_company_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			domains JSONB NOT NULL DEFAULT '[]',
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS katana_url_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS gospider_url_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS linkfinder_url_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS waybackurls_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS gau_url_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS ffuf_url_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS waf_probe_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS waf_probe_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

ALTER TABLE waf_probe_scans ADD COLUMN IF NOT EXISTS config JSONB;

ALTER TABLE waf_probe_scans ADD COLUMN IF NOT EXISTS schema_version INT DEFAULT 1;

ALTER TABLE waf_probe_scans ADD COLUMN IF NOT EXISTS posture VARCHAR(32);

ALTER TABLE waf_probe_scans ADD COLUMN IF NOT EXISTS requests_sent INT DEFAULT 0;

ALTER TABLE waf_probe_scans ADD COLUMN IF NOT EXISTS trips_used INT DEFAULT 0;

ALTER TABLE waf_probe_scans ADD COLUMN IF NOT EXISTS run_id UUID;

ALTER TABLE waf_probe_scans ADD COLUMN IF NOT EXISTS endpoint_label TEXT;

CREATE INDEX IF NOT EXISTS idx_waf_probe_scans_run
			ON waf_probe_scans(run_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_waf_probe_scans_target_created
			ON waf_probe_scans(scope_target_id, created_at DESC);

CREATE TABLE IF NOT EXISTS waf_probe_egress_trips (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			egress_fingerprint TEXT NOT NULL,
			scan_id UUID NOT NULL,
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE SET NULL,
			trips INT NOT NULL DEFAULT 0,
			vendor TEXT,
			occurred_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_waf_probe_egress_trips
			ON waf_probe_egress_trips(egress_fingerprint, occurred_at DESC);

CREATE TABLE IF NOT EXISTS ffuf_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ffuf_wordlists (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			name TEXT NOT NULL,
			path TEXT NOT NULL,
			size INTEGER DEFAULT 0,
			file_size BIGINT DEFAULT 0,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ffuf_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			config_id UUID REFERENCES ffuf_configs(id) ON DELETE SET NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS application_questions_answers (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			question TEXT NOT NULL,
			answer TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS mechanisms_examples (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			mechanism TEXT NOT NULL,
			url TEXT NOT NULL,
			notes TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS notable_objects (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			object_name TEXT NOT NULL,
			object_json TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id, object_name)
		);

CREATE TABLE IF NOT EXISTS security_controls_notes (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			control_name TEXT NOT NULL,
			note TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS threat_model (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			category TEXT NOT NULL,
			url TEXT NOT NULL,
			mechanism TEXT,
			target_object TEXT,
			steps TEXT,
			security_controls TEXT,
			impact_customer_data TEXT,
			impact_attacker_scope TEXT,
			impact_company_reputation TEXT,
			test_status TEXT NOT NULL DEFAULT 'untested',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

ALTER TABLE threat_model ADD COLUMN IF NOT EXISTS test_status TEXT NOT NULL DEFAULT 'untested';

ALTER TABLE threat_model ADD COLUMN IF NOT EXISTS one_sentence TEXT NOT NULL DEFAULT '';

ALTER TABLE threat_model ADD COLUMN IF NOT EXISTS summary TEXT NOT NULL DEFAULT '';

ALTER TABLE threat_model ADD COLUMN IF NOT EXISTS severity TEXT NOT NULL DEFAULT '';

ALTER TABLE threat_model ADD COLUMN IF NOT EXISTS authenticated BOOLEAN;

ALTER TABLE threat_model ADD COLUMN IF NOT EXISTS attack_id TEXT NOT NULL DEFAULT '';

ALTER TABLE threat_model ADD COLUMN IF NOT EXISTS attack_custom_name TEXT NOT NULL DEFAULT '';

ALTER TABLE threat_model ADD COLUMN IF NOT EXISTS threat_code TEXT;

WITH existing_max AS (
		    SELECT scope_target_id,
		           LEFT(threat_code, 1) AS prefix,
		           COALESCE(MAX(NULLIF(SUBSTRING(threat_code FROM 2), '')::int), 0) AS max_num
		      FROM threat_model
		     WHERE threat_code ~ '^[STRIDEX][0-9]+$'
		     GROUP BY scope_target_id, LEFT(threat_code, 1)
		),
		pending AS (
		    SELECT id,
		           scope_target_id,
		           CASE category
		               WHEN 'spoofing' THEN 'S'
		               WHEN 'tampering' THEN 'T'
		               WHEN 'repudiation' THEN 'R'
		               WHEN 'information_disclosure' THEN 'I'
		               WHEN 'denial_of_service' THEN 'D'
		               WHEN 'elevation_of_privilege' THEN 'E'
		               ELSE 'X'
		           END AS prefix,
		           created_at
		      FROM threat_model
		     WHERE COALESCE(threat_code, '') = ''
		),
		numbered AS (
		    SELECT p.id,
		           p.prefix,
		           (COALESCE(e.max_num, 0) + ROW_NUMBER() OVER (
		               PARTITION BY p.scope_target_id, p.prefix
		               ORDER BY p.created_at, p.id
		           ))::text AS num
		      FROM pending p
		      LEFT JOIN existing_max e
		        ON e.scope_target_id = p.scope_target_id AND e.prefix = p.prefix
		)
		-- LPAD cuts a number that is longer than its width, and then two threats would share a code.
		UPDATE threat_model t SET threat_code = n.prefix || LPAD(n.num, GREATEST(3, LENGTH(n.num)), '0')
		  FROM numbered n WHERE t.id = n.id;

CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_model_scope_code
		    ON threat_model (scope_target_id, threat_code);

DO $$ BEGIN
		    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'threat_model_severity_check') THEN
		        ALTER TABLE threat_model ADD CONSTRAINT threat_model_severity_check
		            CHECK (severity IN ('', 'critical', 'high', 'moderate', 'low', 'informational'));
		    END IF;
		END $$;

DO $$
		DECLARE
			existing_def TEXT;
		BEGIN
			SELECT pg_get_constraintdef(oid) INTO existing_def
			  FROM pg_constraint
			 WHERE conname = 'threat_model_test_status_check'
			   AND conrelid = 'threat_model'::regclass;

			IF existing_def IS NULL OR position('not_enough_info' in existing_def) = 0 THEN
				ALTER TABLE threat_model DROP CONSTRAINT IF EXISTS threat_model_test_status_check;
				ALTER TABLE threat_model ADD CONSTRAINT threat_model_test_status_check
					CHECK (test_status IN ('untested', 'validated', 'rejected', 'not_enough_info'));
			END IF;
		END $$;

CREATE TABLE IF NOT EXISTS threat_notes (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			threat_id UUID NOT NULL REFERENCES threat_model(id) ON DELETE CASCADE,
			title TEXT NOT NULL,
			content TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP NOT NULL DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_threat_notes_threat
		   ON threat_notes(threat_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS nuclei_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			targets TEXT[] NOT NULL DEFAULT '{}',
			templates TEXT[] NOT NULL DEFAULT '{}',
			status VARCHAR(50) NOT NULL DEFAULT 'pending',
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS investigate_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL,
			status VARCHAR(50) NOT NULL,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id) REFERENCES scope_targets(id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS ip_port_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL,
			total_network_ranges INT DEFAULT 0,
			processed_network_ranges INT DEFAULT 0,
			total_ips_discovered INT DEFAULT 0,
			total_ports_scanned INT DEFAULT 0,
			live_web_servers_found INT DEFAULT 0,
			error_message TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
		);

CREATE TABLE IF NOT EXISTS discovered_live_ips (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID REFERENCES ip_port_scans(scan_id) ON DELETE CASCADE,
			ip_address INET NOT NULL,
			hostname TEXT,
			network_range TEXT NOT NULL,
			ping_time_ms FLOAT,
			discovered_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS live_web_servers (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID REFERENCES ip_port_scans(scan_id) ON DELETE CASCADE,
			ip_address INET NOT NULL,
			hostname TEXT,
			port INT NOT NULL,
			protocol VARCHAR(10) NOT NULL,
			url TEXT NOT NULL,
			status_code INT,
			title TEXT,
			server_header TEXT,
			content_length BIGINT,
			technologies JSONB,
			response_time_ms FLOAT,
			screenshot_path TEXT,
			ssl_info JSONB,
			http_response_headers JSONB,
			findings_json JSONB,
			last_checked TIMESTAMP DEFAULT NOW(),
			UNIQUE(scan_id, ip_address, port, protocol)
		);

CREATE TABLE IF NOT EXISTS target_urls (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			url TEXT NOT NULL,
			screenshot TEXT,
			status_code INTEGER,
			title TEXT,
			web_server TEXT,
			technologies TEXT[],
			content_length INTEGER,
			newly_discovered BOOLEAN DEFAULT false,
			no_longer_live BOOLEAN DEFAULT false,
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			has_deprecated_tls BOOLEAN DEFAULT false,
			has_expired_ssl BOOLEAN DEFAULT false,
			has_mismatched_ssl BOOLEAN DEFAULT false,
			has_revoked_ssl BOOLEAN DEFAULT false,
			has_self_signed_ssl BOOLEAN DEFAULT false,
			has_untrusted_root_ssl BOOLEAN DEFAULT false,
			has_wildcard_tls BOOLEAN DEFAULT false,
			findings_json JSONB,
			http_response TEXT,
			http_response_headers JSONB,
			dns_a_records TEXT[],
			dns_aaaa_records TEXT[],
			dns_cname_records TEXT[],
			dns_mx_records TEXT[],
			dns_txt_records TEXT[],
			dns_ns_records TEXT[],
			dns_ptr_records TEXT[],
			dns_srv_records TEXT[],
			katana_results JSONB,
			ffuf_results JSONB,
			roi_score INTEGER DEFAULT 50,
			ip_address TEXT,
			UNIQUE(url, scope_target_id)
		);

CREATE TABLE IF NOT EXISTS dns_records (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			record TEXT NOT NULL,
			record_type TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS ips (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			ip_address TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS subdomains (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			subdomain TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS cloud_domains (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			domain TEXT NOT NULL,
			type TEXT NOT NULL CHECK (type IN ('aws', 'gcp', 'azu')),
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES amass_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS asns (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			number TEXT NOT NULL,
			raw_data TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS subnets (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			cidr TEXT NOT NULL,
			raw_data TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS service_providers (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			provider TEXT NOT NULL,
			raw_data TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES amass_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS consolidated_subdomains (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			subdomain TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id, subdomain)
		);

CREATE TABLE IF NOT EXISTS intel_network_ranges (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			cidr_block TEXT NOT NULL,
			asn TEXT,
			organization TEXT,
			description TEXT,
			country TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES amass_intel_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS intel_asn_data (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			asn_number TEXT NOT NULL,
			organization TEXT,
			description TEXT,
			country TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES amass_intel_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS google_dorking_domains (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL,
			domain TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id) REFERENCES scope_targets(id) ON DELETE CASCADE,
			UNIQUE(scope_target_id, domain)
		);

CREATE TABLE IF NOT EXISTS reverse_whois_domains (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL,
			domain TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id) REFERENCES scope_targets(id) ON DELETE CASCADE,
			UNIQUE(scope_target_id, domain)
		);

CREATE TABLE IF NOT EXISTS consolidated_company_domains (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL,
			domain TEXT NOT NULL,
			source TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id) REFERENCES scope_targets(id) ON DELETE CASCADE,
			UNIQUE(scope_target_id, domain)
		);

CREATE TABLE IF NOT EXISTS consolidated_network_ranges (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL,
			cidr_block TEXT NOT NULL,
			asn TEXT,
			organization TEXT,
			description TEXT,
			country TEXT,
			source TEXT NOT NULL,
			scan_type TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id) REFERENCES scope_targets(id) ON DELETE CASCADE,
			UNIQUE(scope_target_id, cidr_block, source)
		);

CREATE TABLE IF NOT EXISTS metabigor_network_ranges (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			cidr_block TEXT NOT NULL,
			asn TEXT,
			organization TEXT,
			country TEXT,
			scan_type TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES metabigor_company_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS amass_enum_cloud_domains (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			domain TEXT NOT NULL,
			type TEXT NOT NULL CHECK (type IN ('aws', 'gcp', 'azure', 'unknown')),
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES amass_enum_company_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS amass_enum_dns_records (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			record TEXT NOT NULL,
			record_type TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES amass_enum_company_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS amass_enum_raw_results (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			domain TEXT NOT NULL,
			raw_output TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES amass_enum_company_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS amass_enum_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			selected_domains JSONB NOT NULL DEFAULT '[]',
			include_wildcard_results BOOLEAN DEFAULT FALSE,
			wildcard_domains JSONB DEFAULT '[]',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS amass_intel_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			selected_network_ranges JSONB NOT NULL DEFAULT '[]',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS dnsx_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			selected_domains JSONB NOT NULL DEFAULT '[]',
			include_wildcard_results BOOLEAN DEFAULT FALSE,
			wildcard_domains JSONB DEFAULT '[]',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS dnsx_dns_records (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			domain TEXT NOT NULL,
			record TEXT NOT NULL,
			record_type TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES dnsx_company_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS dnsx_raw_results (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			domain TEXT NOT NULL,
			raw_output TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scan_id) REFERENCES dnsx_company_scans(scan_id) ON DELETE CASCADE
		);

CREATE TABLE IF NOT EXISTS dnsx_company_domain_results (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			domain TEXT NOT NULL,
			last_scanned_at TIMESTAMP DEFAULT NOW(),
			last_scan_id UUID,
			raw_output TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id, domain)
		);

CREATE TABLE IF NOT EXISTS dnsx_company_dns_records (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			root_domain TEXT NOT NULL,
			record TEXT NOT NULL,
			record_type TEXT NOT NULL,
			last_scanned_at TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id, root_domain) REFERENCES dnsx_company_domain_results(scope_target_id, domain) ON DELETE CASCADE,
			UNIQUE(scope_target_id, root_domain, record, record_type)
		);

CREATE TABLE IF NOT EXISTS amass_enum_company_domain_results (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			domain TEXT NOT NULL,
			last_scanned_at TIMESTAMP DEFAULT NOW(),
			last_scan_id UUID,
			raw_output TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id, domain)
		);

CREATE TABLE IF NOT EXISTS amass_enum_company_cloud_domains (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			root_domain TEXT NOT NULL,
			cloud_domain TEXT NOT NULL,
			type TEXT NOT NULL CHECK (type IN ('aws', 'gcp', 'azure', 'unknown')),
			last_scanned_at TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id, root_domain) REFERENCES amass_enum_company_domain_results(scope_target_id, domain) ON DELETE CASCADE,
			UNIQUE(scope_target_id, root_domain, cloud_domain)
		);

CREATE TABLE IF NOT EXISTS amass_enum_company_dns_records (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			root_domain TEXT NOT NULL,
			record TEXT NOT NULL,
			record_type TEXT NOT NULL,
			last_scanned_at TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW(),
			FOREIGN KEY (scope_target_id, root_domain) REFERENCES amass_enum_company_domain_results(scope_target_id, domain) ON DELETE CASCADE,
			UNIQUE(scope_target_id, root_domain, record, record_type)
		);

CREATE TABLE IF NOT EXISTS katana_company_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			selected_domains JSONB NOT NULL DEFAULT '[]',
			include_wildcard_results BOOLEAN DEFAULT FALSE,
			selected_wildcard_domains JSONB DEFAULT '[]',
			selected_live_web_servers JSONB DEFAULT '[]',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS katana_url_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL DEFAULT '{}',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS gospider_url_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL DEFAULT '{}',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS waybackurls_url_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL DEFAULT '{}',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS gau_url_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL DEFAULT '{}',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

ALTER TABLE waybackurls_scans ADD COLUMN IF NOT EXISTS target_results JSONB;

ALTER TABLE gau_url_scans ADD COLUMN IF NOT EXISTS target_results JSONB;

ALTER TABLE katana_url_scans ADD COLUMN IF NOT EXISTS target_results JSONB;

ALTER TABLE gospider_url_scans ADD COLUMN IF NOT EXISTS target_results JSONB;

CREATE TABLE IF NOT EXISTS linkfinder_url_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL DEFAULT '{}',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS cloud_enum_configs (
			id SERIAL PRIMARY KEY,
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			keywords TEXT[],
			threads INTEGER DEFAULT 5,
			enabled_platforms JSONB DEFAULT '{"aws": true, "azure": true, "gcp": true}',
			custom_dns_server TEXT DEFAULT '',
			dns_resolver_mode TEXT DEFAULT 'multiple',
			resolver_config TEXT DEFAULT 'default',
			additional_resolvers TEXT DEFAULT '',
			mutations_file_path TEXT DEFAULT '',
			brute_file_path TEXT DEFAULT '',
			resolver_file_path TEXT DEFAULT '',
			selected_services JSONB DEFAULT '{"aws": ["s3"], "azure": ["storage-accounts"], "gcp": ["gcp-buckets"]}',
			selected_regions JSONB DEFAULT '{"aws": ["us-east-1"], "azure": ["eastus"], "gcp": ["us-central1"]}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		);

CREATE TABLE IF NOT EXISTS katana_company_cloud_assets (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			root_domain TEXT NOT NULL,
			asset_domain TEXT NOT NULL,
			asset_url TEXT NOT NULL,
			asset_type TEXT NOT NULL,
			service TEXT NOT NULL,
			description TEXT,
			source_url TEXT,
			region TEXT,
			last_scanned_at TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id, root_domain, asset_url, asset_type)
		);

CREATE TABLE IF NOT EXISTS nuclei_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			targets TEXT[] NOT NULL DEFAULT '{}',
			templates TEXT[] NOT NULL DEFAULT '{cves,vulnerabilities,exposures,misconfiguration,takeovers}',
			severities TEXT[] DEFAULT '{critical,high,medium,low}',
			uploaded_templates JSONB DEFAULT '[]',
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id)
		);

ALTER TABLE nuclei_configs ALTER COLUMN templates SET DEFAULT '{cves,vulnerabilities,exposures,misconfiguration,takeovers}';

ALTER TABLE nuclei_configs ALTER COLUMN severities SET DEFAULT '{critical,high,medium,low}';

ALTER TABLE nuclei_configs ADD COLUMN IF NOT EXISTS target_mode VARCHAR(50) DEFAULT 'attack_surface';

ALTER TABLE nuclei_configs ADD COLUMN IF NOT EXISTS template_ids TEXT[] DEFAULT '{}';

ALTER TABLE nuclei_configs ADD COLUMN IF NOT EXISTS exclude_ids TEXT[] DEFAULT '{}';

ALTER TABLE nuclei_configs ADD COLUMN IF NOT EXISTS exclude_tags TEXT[] DEFAULT '{}';

ALTER TABLE nuclei_configs ADD COLUMN IF NOT EXISTS advanced_config JSONB DEFAULT '{}';

ALTER TABLE auto_scan_config ADD COLUMN IF NOT EXISTS nuclei BOOLEAN DEFAULT TRUE;

CREATE TABLE IF NOT EXISTS httpx_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL DEFAULT '{}',
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id)
		);

DROP TABLE IF EXISTS katana_company_cloud_findings CASCADE;

DROP TABLE IF EXISTS katana_company_domain_results CASCADE;

CREATE TABLE IF NOT EXISTS consolidated_attack_surface_assets (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			asset_type VARCHAR(50) NOT NULL CHECK (asset_type IN ('asn', 'network_range', 'ip_address', 'live_web_server', 'cloud_asset', 'fqdn')),
			asset_identifier TEXT NOT NULL,
			asset_subtype VARCHAR(50),
			
			-- ASN specific fields
			asn_number TEXT,
			asn_organization TEXT,
			asn_description TEXT,
			asn_country TEXT,
			
			-- Network range specific fields
			cidr_block TEXT,
			subnet_size INTEGER,
			responsive_ip_count INTEGER,
			responsive_port_count INTEGER,
			
			-- IP address specific fields
			ip_address TEXT,
			ip_type TEXT,
			dnsx_a_records TEXT[],
			amass_a_records TEXT[],
			httpx_sources TEXT[],
			
			-- Live web server specific fields
			url TEXT,
			domain TEXT,
			port INTEGER,
			protocol TEXT,
			status_code INTEGER,
			title TEXT,
			web_server TEXT,
			technologies TEXT[],
			content_length INTEGER,
			response_time_ms FLOAT,
			screenshot_path TEXT,
			ssl_info JSONB,
			http_response_headers JSONB,
			findings_json JSONB,
			
			-- Cloud asset specific fields
			cloud_provider VARCHAR(50),
			cloud_service_type VARCHAR(100),
			cloud_region TEXT,
			
			-- FQDN specific fields
			fqdn TEXT,
			root_domain TEXT,
			subdomain TEXT,
			registrar TEXT,
			creation_date DATE,
			expiration_date DATE,
			updated_date DATE,
			name_servers TEXT[],
			status TEXT[],
			whois_info JSONB,
			ssl_certificate JSONB,
			ssl_expiry_date DATE,
			ssl_issuer TEXT,
			ssl_subject TEXT,
			ssl_version TEXT,
			ssl_cipher_suite TEXT,
			ssl_protocols TEXT[],
			resolved_ips TEXT[],
			mail_servers TEXT[],
			spf_record TEXT,
			dkim_record TEXT,
			dmarc_record TEXT,
			caa_records TEXT[],
			txt_records TEXT[],
			mx_records TEXT[],
			ns_records TEXT[],
			a_records TEXT[],
			aaaa_records TEXT[],
			cname_records TEXT[],
			ptr_records TEXT[],
			srv_records TEXT[],
			soa_record JSONB,
			last_dns_scan TIMESTAMP,
			last_ssl_scan TIMESTAMP,
			last_whois_scan TIMESTAMP,
			
			-- Common fields
			last_updated TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW(),
			
			UNIQUE(scope_target_id, asset_type, asset_identifier)
		);

CREATE TABLE IF NOT EXISTS consolidated_attack_surface_relationships (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			parent_asset_id UUID NOT NULL REFERENCES consolidated_attack_surface_assets(id) ON DELETE CASCADE,
			child_asset_id UUID NOT NULL REFERENCES consolidated_attack_surface_assets(id) ON DELETE CASCADE,
			relationship_type VARCHAR(50) NOT NULL,
			relationship_data JSONB,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(parent_asset_id, child_asset_id, relationship_type)
		);

CREATE TABLE IF NOT EXISTS consolidated_attack_surface_dns_records (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			asset_id UUID NOT NULL REFERENCES consolidated_attack_surface_assets(id) ON DELETE CASCADE,
			record_type VARCHAR(10) NOT NULL,
			record_value TEXT NOT NULL,
			ttl INTEGER,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(asset_id, record_type, record_value)
		);

CREATE TABLE IF NOT EXISTS consolidated_attack_surface_metadata (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			asset_id UUID NOT NULL REFERENCES consolidated_attack_surface_assets(id) ON DELETE CASCADE,
			metadata_type VARCHAR(50) NOT NULL,
			metadata_key TEXT NOT NULL,
			metadata_value TEXT,
			metadata_json JSONB,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(asset_id, metadata_type, metadata_key)
		);

ALTER TABLE user_settings ADD COLUMN IF NOT EXISTS burp_proxy_ip TEXT DEFAULT '127.0.0.1';

ALTER TABLE user_settings ADD COLUMN IF NOT EXISTS burp_proxy_port INTEGER DEFAULT 8080;

ALTER TABLE user_settings ADD COLUMN IF NOT EXISTS burp_api_ip TEXT DEFAULT '127.0.0.1';

ALTER TABLE user_settings ADD COLUMN IF NOT EXISTS burp_api_port INTEGER DEFAULT 1337;

ALTER TABLE user_settings ADD COLUMN IF NOT EXISTS burp_api_key TEXT DEFAULT '';

ALTER TABLE metadata_scans ADD COLUMN IF NOT EXISTS config JSONB;

ALTER TABLE metadata_scans ADD COLUMN IF NOT EXISTS cancel_requested BOOLEAN DEFAULT false;

ALTER TABLE metadata_scans ADD COLUMN IF NOT EXISTS current_step VARCHAR(100);

ALTER TABLE metadata_scans ADD COLUMN IF NOT EXISTS total_urls INTEGER DEFAULT 0;

ALTER TABLE metadata_scans ADD COLUMN IF NOT EXISTS processed_urls INTEGER DEFAULT 0;

ALTER TABLE metadata_scans ADD COLUMN IF NOT EXISTS current_url TEXT;

ALTER TABLE katana_url_scans ADD COLUMN IF NOT EXISTS status_code JSONB;

ALTER TABLE linkfinder_url_scans ADD COLUMN IF NOT EXISTS status_code JSONB;

ALTER TABLE waybackurls_scans ADD COLUMN IF NOT EXISTS status_code JSONB;

ALTER TABLE gau_url_scans ADD COLUMN IF NOT EXISTS status_code JSONB;

CREATE TABLE IF NOT EXISTS discovered_endpoints (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			scan_type VARCHAR(50) NOT NULL,
			scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
			url TEXT NOT NULL,
			domain TEXT NOT NULL,
			path TEXT NOT NULL,
			normalized_path TEXT NOT NULL,
			status_code INTEGER,
			is_direct BOOLEAN DEFAULT true,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scan_id, url)
		);

CREATE INDEX IF NOT EXISTS idx_endpoints_scan_id ON discovered_endpoints(scan_id);

CREATE INDEX IF NOT EXISTS idx_endpoints_scope_target_id ON discovered_endpoints(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_endpoints_is_direct ON discovered_endpoints(is_direct);

CREATE INDEX IF NOT EXISTS idx_endpoints_normalized_path ON discovered_endpoints(normalized_path);

CREATE TABLE IF NOT EXISTS endpoint_parameters (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			endpoint_id UUID NOT NULL REFERENCES discovered_endpoints(id) ON DELETE CASCADE,
			param_type VARCHAR(20) NOT NULL,
			param_name TEXT NOT NULL,
			example_value TEXT,
			position INTEGER,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(endpoint_id, param_type, param_name, position)
		);

CREATE INDEX IF NOT EXISTS idx_parameters_endpoint_id ON endpoint_parameters(endpoint_id);

CREATE INDEX IF NOT EXISTS idx_parameters_type ON endpoint_parameters(param_type);

CREATE TABLE IF NOT EXISTS manual_crawl_sessions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			target_url TEXT NOT NULL,
			status VARCHAR(50) NOT NULL,
			started_at TIMESTAMP DEFAULT NOW(),
			ended_at TIMESTAMP,
			request_count INTEGER DEFAULT 0,
			endpoint_count INTEGER DEFAULT 0,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS manual_crawl_captures (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			session_id UUID NOT NULL REFERENCES manual_crawl_sessions(id) ON DELETE CASCADE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			url TEXT NOT NULL,
			endpoint TEXT NOT NULL,
			method VARCHAR(10) NOT NULL,
			status_code INTEGER,
			headers JSONB,
			response_headers JSONB,
			post_data TEXT,
			response_body TEXT,
			get_params JSONB,
			post_params JSONB,
			body_type TEXT,
			timestamp TIMESTAMP DEFAULT NOW(),
			mime_type TEXT,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_manual_crawl_sessions_scope_target ON manual_crawl_sessions(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_manual_crawl_sessions_status ON manual_crawl_sessions(status);

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_session ON manual_crawl_captures(session_id);

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_scope_target ON manual_crawl_captures(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_endpoint ON manual_crawl_captures(endpoint);

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_method ON manual_crawl_captures(method);

CREATE TABLE IF NOT EXISTS consolidated_url_endpoints (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			url TEXT NOT NULL,
			normalized_url TEXT NOT NULL,
			domain TEXT NOT NULL,
			path TEXT NOT NULL,
			method VARCHAR(10) DEFAULT 'GET',
			is_direct BOOLEAN DEFAULT true,
			origin_url TEXT,
			status_codes JSONB DEFAULT '[]',
			headers JSONB DEFAULT '{}',
			response_headers JSONB DEFAULT '{}',
			request_count INTEGER DEFAULT 1,
			first_seen TIMESTAMP DEFAULT NOW(),
			last_seen TIMESTAMP DEFAULT NOW(),
			sources TEXT[] DEFAULT '{}',
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(scope_target_id, url, method)
		);

CREATE TABLE IF NOT EXISTS consolidated_url_parameters (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			endpoint_id UUID NOT NULL REFERENCES consolidated_url_endpoints(id) ON DELETE CASCADE,
			param_type VARCHAR(20) NOT NULL,
			param_name TEXT NOT NULL,
			example_values JSONB DEFAULT '[]',
			frequency INTEGER DEFAULT 1,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(endpoint_id, param_type, param_name)
		);

CREATE TABLE IF NOT EXISTS endpoint_investigation_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL,
			total_endpoints INTEGER DEFAULT 0,
			processed_endpoints INTEGER DEFAULT 0,
			result TEXT,
			error TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_consolidated_endpoints_scope_target ON consolidated_url_endpoints(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_consolidated_endpoints_domain ON consolidated_url_endpoints(domain);

CREATE INDEX IF NOT EXISTS idx_consolidated_endpoints_is_direct ON consolidated_url_endpoints(is_direct);

CREATE INDEX IF NOT EXISTS idx_consolidated_endpoints_normalized ON consolidated_url_endpoints(normalized_url);

CREATE INDEX IF NOT EXISTS idx_consolidated_parameters_endpoint ON consolidated_url_parameters(endpoint_id);

DO $$ 
		BEGIN 
			IF EXISTS (
				SELECT 1 FROM information_schema.columns 
				WHERE table_name='consolidated_url_parameters' 
				AND column_name='example_values' 
				AND data_type='ARRAY'
			) THEN
				ALTER TABLE consolidated_url_parameters ALTER COLUMN example_values TYPE JSONB USING COALESCE(to_jsonb(example_values), '[]'::jsonb);
			END IF;
		END $$;

DO $$ 
		BEGIN 
			IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='manual_crawl_captures' AND column_name='get_params') THEN
				ALTER TABLE manual_crawl_captures ADD COLUMN get_params JSONB;
			END IF;
			IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='manual_crawl_captures' AND column_name='post_params') THEN
				ALTER TABLE manual_crawl_captures ADD COLUMN post_params JSONB;
			END IF;
			IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='manual_crawl_captures' AND column_name='body_type') THEN
				ALTER TABLE manual_crawl_captures ADD COLUMN body_type TEXT;
			END IF;
			IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='manual_crawl_captures' AND column_name='response_body') THEN
				ALTER TABLE manual_crawl_captures ADD COLUMN response_body TEXT;
			END IF;
		END $$;

ALTER TABLE manual_crawl_sessions ADD COLUMN IF NOT EXISTS last_heartbeat_at TIMESTAMP;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS tab_id INTEGER;

CREATE OR REPLACE FUNCTION capture_host(u TEXT) RETURNS TEXT AS $func$
		   SELECT lower(COALESCE(substring(u from '^[a-zA-Z][a-zA-Z0-9+.-]*://([^/:?#]+)'), ''));
		 $func$ LANGUAGE SQL IMMUTABLE;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS is_direct BOOLEAN;

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_is_direct ON manual_crawl_captures(scope_target_id, is_direct);

UPDATE manual_crawl_captures c
		 SET is_direct = (
		   lower(substring(c.url from '^[a-zA-Z][a-zA-Z0-9+.-]*://([^/:?#]+)')) =
		   lower(COALESCE(
		     substring(st.scope_target from '^[a-zA-Z][a-zA-Z0-9+.-]*://([^/:?#]+)'),
		     st.scope_target
		   ))
		 )
		 FROM scope_targets st
		 WHERE st.id = c.scope_target_id AND c.is_direct IS NULL;

ALTER TABLE manual_crawl_sessions ADD COLUMN IF NOT EXISTS observed_out_of_scope JSONB DEFAULT '{}'::jsonb;

UPDATE manual_crawl_sessions SET last_heartbeat_at = started_at WHERE last_heartbeat_at IS NULL;

CREATE TABLE IF NOT EXISTS scope_target_scope_hosts (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    host TEXT NOT NULL,
		    in_scope BOOLEAN NOT NULL DEFAULT TRUE,
		    source TEXT NOT NULL DEFAULT 'manual_crawl',
		    note TEXT,
		    created_at TIMESTAMP DEFAULT NOW(),
		    UNIQUE (scope_target_id, host)
		);

CREATE INDEX IF NOT EXISTS idx_scope_target_scope_hosts_target
		   ON scope_target_scope_hosts(scope_target_id);

ALTER TABLE scope_target_scope_hosts ADD COLUMN IF NOT EXISTS auth_host BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE scope_target_scope_hosts ADD COLUMN IF NOT EXISTS auth_reason TEXT;

CREATE TABLE IF NOT EXISTS scope_rules (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    effect TEXT NOT NULL CHECK (effect IN ('allow','deny','auth')),
		    kind TEXT NOT NULL CHECK (kind IN ('host','subtree','subdomains','contains','regex')),
		    value TEXT NOT NULL,
		    port INTEGER CHECK (port IS NULL OR (port > 0 AND port < 65536)),
		    within TEXT,
		    is_ip BOOLEAN NOT NULL DEFAULT FALSE,
		    blast TEXT NOT NULL CHECK (blast IN ('narrow','bounded','wide')),
		    enabled BOOLEAN NOT NULL DEFAULT TRUE,
		    canonical TEXT NOT NULL,
		    source TEXT NOT NULL DEFAULT 'operator',
		    note TEXT,
		    created_at TIMESTAMP NOT NULL DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_scope_rules_target
		   ON scope_rules(scope_target_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_scope_rules_canonical
		   ON scope_rules(scope_target_id, canonical);

DO $$
BEGIN
	IF EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'scope_rules_effect_check'
		  AND conrelid = 'scope_rules'::regclass
	) THEN
		IF NOT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conname = 'scope_rules_effect_check'
			  AND conrelid = 'scope_rules'::regclass
			  AND pg_get_constraintdef(oid) LIKE '%''auth''%'
		) THEN
			ALTER TABLE scope_rules DROP CONSTRAINT scope_rules_effect_check;
			ALTER TABLE scope_rules ADD CONSTRAINT scope_rules_effect_check CHECK (effect IN ('allow','deny','auth'));
		END IF;
	ELSE
		ALTER TABLE scope_rules ADD CONSTRAINT scope_rules_effect_check CHECK (effect IN ('allow','deny','auth'));
	END IF;
END $$;

CREATE TABLE IF NOT EXISTS scope_target_notes (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    title TEXT NOT NULL,
		    content TEXT NOT NULL DEFAULT '',
		    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
		    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_scope_target_notes_target
		   ON scope_target_notes(scope_target_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS target_goals (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    title TEXT NOT NULL,
		    description TEXT NOT NULL DEFAULT '',
		    vuln_class TEXT NOT NULL DEFAULT '',
		    asset_scope TEXT NOT NULL DEFAULT '',
		    success_criteria TEXT NOT NULL DEFAULT '',
		    requires_poc BOOLEAN NOT NULL DEFAULT TRUE,
		    min_severity TEXT NOT NULL DEFAULT '',
		    status TEXT NOT NULL DEFAULT 'draft'
		        CHECK (status IN ('draft','active','candidate','verified','met','rejected','abandoned')),
		    is_active BOOLEAN NOT NULL DEFAULT FALSE,
		    candidate_evidence TEXT NOT NULL DEFAULT '',
		    verifier_verdict TEXT NOT NULL DEFAULT '',
		    verifier_notes TEXT NOT NULL DEFAULT '',
		    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
		    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_target_goals_target
		   ON target_goals(scope_target_id, updated_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_target_goals_one_active
		   ON target_goals(scope_target_id) WHERE is_active;

CREATE TABLE IF NOT EXISTS role_assignments (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    role_id TEXT NOT NULL,
		    agent_label TEXT NOT NULL,
		    status TEXT NOT NULL DEFAULT 'active'
		        CHECK (status IN ('active','handed_off','done','released')),
		    handoff_to_role TEXT NOT NULL DEFAULT '',
		    note TEXT NOT NULL DEFAULT '',
		    claimed_at TIMESTAMP NOT NULL DEFAULT NOW(),
		    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_role_assignments_target
		   ON role_assignments(scope_target_id, updated_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_role_assignments_one_active
		   ON role_assignments(scope_target_id, role_id) WHERE status = 'active';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS sources TEXT[] DEFAULT '{}';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS graphql_operation TEXT DEFAULT '';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS resource_type TEXT DEFAULT '';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS initiator TEXT DEFAULT '';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS redirect_chain JSONB DEFAULT '[]'::jsonb;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS error TEXT DEFAULT '';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS duration_ms INTEGER DEFAULT 0;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS request_body_truncated BOOLEAN DEFAULT FALSE;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS response_body_truncated BOOLEAN DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_graphql ON manual_crawl_captures(graphql_operation) WHERE graphql_operation <> '';

CREATE INDEX IF NOT EXISTS target_urls_url_idx ON target_urls (url);

CREATE INDEX IF NOT EXISTS target_urls_scope_target_id_idx ON target_urls (scope_target_id);

CREATE INDEX IF NOT EXISTS target_urls_scope_roi_idx ON target_urls (scope_target_id, roi_score DESC, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_discovered_live_ips_scan_id ON discovered_live_ips(scan_id);

CREATE INDEX IF NOT EXISTS idx_live_web_servers_scan_id ON live_web_servers(scan_id);

CREATE INDEX IF NOT EXISTS idx_live_web_servers_ip_port ON live_web_servers(ip_address, port);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_scope_target ON consolidated_attack_surface_assets(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_asset_type ON consolidated_attack_surface_assets(asset_type);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_asset_identifier ON consolidated_attack_surface_assets(asset_identifier);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_ip_address ON consolidated_attack_surface_assets(ip_address);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_domain ON consolidated_attack_surface_assets(domain);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_fqdn ON consolidated_attack_surface_assets(fqdn);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_root_domain ON consolidated_attack_surface_assets(root_domain);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_subdomain ON consolidated_attack_surface_assets(subdomain);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_registrar ON consolidated_attack_surface_assets(registrar);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_assets_ssl_expiry_date ON consolidated_attack_surface_assets(ssl_expiry_date);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_relationships_parent ON consolidated_attack_surface_relationships(parent_asset_id);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_relationships_child ON consolidated_attack_surface_relationships(child_asset_id);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_dns_records_asset_id ON consolidated_attack_surface_dns_records(asset_id);

CREATE INDEX IF NOT EXISTS idx_consolidated_attack_surface_metadata_asset_id ON consolidated_attack_surface_metadata(asset_id);

CREATE TABLE IF NOT EXISTS arjun_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS arjun_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL,
			total_endpoints INT DEFAULT 0,
			processed_endpoints INT DEFAULT 0,
			parameters_found INT DEFAULT 0,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW()
		);

DROP TABLE IF EXISTS parameth_scans;

DROP TABLE IF EXISTS parameth_configs;

CREATE TABLE IF NOT EXISTS x8_configs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
			config JSONB NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS x8_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL,
			total_endpoints INT DEFAULT 0,
			processed_endpoints INT DEFAULT 0,
			parameters_found INT DEFAULT 0,
			result TEXT,
			error TEXT,
			stdout TEXT,
			stderr TEXT,
			command TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS parameter_enumeration_results (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			scan_type VARCHAR(50) NOT NULL,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			endpoint_url TEXT NOT NULL,
			parameter_name TEXT NOT NULL,
			parameter_type VARCHAR(50) NOT NULL,
			example_value TEXT,
			confidence VARCHAR(50),
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_parameter_enumeration_results_scan_id ON parameter_enumeration_results(scan_id);

CREATE INDEX IF NOT EXISTS idx_parameter_enumeration_results_scope_target ON parameter_enumeration_results(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_parameter_enumeration_results_endpoint ON parameter_enumeration_results(endpoint_url);

ALTER TABLE parameter_enumeration_results ADD COLUMN IF NOT EXISTS http_method VARCHAR(10) NOT NULL DEFAULT 'GET';

ALTER TABLE parameter_enumeration_results ADD COLUMN IF NOT EXISTS verb_group TEXT;

DELETE FROM parameter_enumeration_results a USING parameter_enumeration_results b
		 WHERE a.ctid < b.ctid AND a.scan_id = b.scan_id AND a.endpoint_url = b.endpoint_url
		   AND a.http_method = b.http_method AND a.parameter_name = b.parameter_name
		   AND COALESCE(a.parameter_type, '') = COALESCE(b.parameter_type, '');

ALTER TABLE parameter_enumeration_results ADD COLUMN IF NOT EXISTS detection_reason TEXT;

DROP INDEX IF EXISTS idx_parameter_enumeration_results_unique;

CREATE UNIQUE INDEX IF NOT EXISTS idx_parameter_enumeration_results_uniq_place
		   ON parameter_enumeration_results(scan_id, endpoint_url, http_method, parameter_name,
		                                    parameter_type);

CREATE TABLE IF NOT EXISTS param_enum_endpoint_selection (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    tool VARCHAR(20) NOT NULL,
		    endpoint_id UUID NOT NULL REFERENCES consolidated_url_endpoints(id) ON DELETE CASCADE,
		    enabled BOOLEAN NOT NULL DEFAULT TRUE,
		    updated_at TIMESTAMP DEFAULT NOW(),
		    UNIQUE (scope_target_id, tool, endpoint_id)
		);

CREATE INDEX IF NOT EXISTS idx_param_enum_selection_lookup
		   ON param_enum_endpoint_selection(scope_target_id, tool);

CREATE TABLE IF NOT EXISTS vector_scan_selection (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    tool VARCHAR(40) NOT NULL,
		    vector_id TEXT NOT NULL,
		    enabled BOOLEAN NOT NULL DEFAULT TRUE,
		    updated_at TIMESTAMP DEFAULT NOW(),
		    UNIQUE (scope_target_id, tool, vector_id)
		);

CREATE INDEX IF NOT EXISTS idx_vector_scan_selection_lookup
		   ON vector_scan_selection(scope_target_id, tool);

ALTER TABLE mechanisms_examples ADD COLUMN IF NOT EXISTS flow_id TEXT NOT NULL DEFAULT '';

ALTER TABLE param_enum_endpoint_selection ADD COLUMN IF NOT EXISTS mode VARCHAR(10);

DELETE FROM parameter_enumeration_results WHERE scan_type = 'parameth';

DELETE FROM param_enum_endpoint_selection WHERE tool = 'parameth';

CREATE TABLE IF NOT EXISTS fuzz_flows (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL UNIQUE REFERENCES scope_targets(id) ON DELETE CASCADE,
		    created_at TIMESTAMP DEFAULT NOW(),
		    updated_at TIMESTAMP DEFAULT NOW()
		);

ALTER TABLE fuzz_flows ADD COLUMN IF NOT EXISTS default_options JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS fuzz_steps (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    flow_id UUID NOT NULL REFERENCES fuzz_flows(id) ON DELETE CASCADE,
		    ordinal INT NOT NULL,
		    tool VARCHAR(10) NOT NULL CHECK (tool IN ('ffuf','x8')),
		    name TEXT,
		    enabled BOOLEAN NOT NULL DEFAULT TRUE,
		    seed_endpoint_id UUID REFERENCES consolidated_url_endpoints(id) ON DELETE SET NULL,
		    raw_request TEXT NOT NULL,
		    scheme TEXT NOT NULL DEFAULT 'https',
		    port INT,
		    target_host TEXT NOT NULL,
		    ffuf_mode VARCHAR(20),
		    x8_place VARCHAR(10),
		    options JSONB NOT NULL DEFAULT '{}'::jsonb,
		    created_at TIMESTAMP DEFAULT NOW(),
		    updated_at TIMESTAMP DEFAULT NOW(),
		    UNIQUE (flow_id, ordinal)
		);

CREATE INDEX IF NOT EXISTS idx_fuzz_steps_flow ON fuzz_steps(flow_id, ordinal);

CREATE TABLE IF NOT EXISTS fuzz_positions (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    step_id UUID NOT NULL REFERENCES fuzz_steps(id) ON DELETE CASCADE,
		    token TEXT NOT NULL,
		    ordinal INT NOT NULL,
		    role TEXT,
		    resting_value TEXT NOT NULL DEFAULT '',
		    wordlist TEXT,
		    encoder TEXT,
		    created_at TIMESTAMP DEFAULT NOW(),
		    UNIQUE (step_id, token)
		);

CREATE INDEX IF NOT EXISTS idx_fuzz_positions_step ON fuzz_positions(step_id, ordinal);

CREATE TABLE IF NOT EXISTS fuzz_runs (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    flow_id UUID NOT NULL REFERENCES fuzz_flows(id) ON DELETE CASCADE,
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    tool VARCHAR(10),
		    status VARCHAR(20) NOT NULL DEFAULT 'pending',
		    steps_total INT DEFAULT 0,
		    steps_done INT DEFAULT 0,
		    findings_new INT DEFAULT 0,
		    error TEXT,
		    execution_time TEXT,
		    created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_fuzz_runs_flow ON fuzz_runs(flow_id, created_at DESC);

CREATE TABLE IF NOT EXISTS fuzz_step_runs (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    run_id UUID NOT NULL REFERENCES fuzz_runs(id) ON DELETE CASCADE,
		    step_id UUID REFERENCES fuzz_steps(id) ON DELETE SET NULL,
		    ordinal INT,
		    status VARCHAR(30) NOT NULL DEFAULT 'pending',
		    command TEXT,
		    requests_estimated BIGINT,
		    findings_new INT DEFAULT 0,
		    detail TEXT,
		    stdout TEXT,
		    created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_fuzz_step_runs_run ON fuzz_step_runs(run_id, ordinal);

CREATE TABLE IF NOT EXISTS fuzz_findings (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    flow_id UUID REFERENCES fuzz_flows(id) ON DELETE CASCADE,
		    step_id UUID REFERENCES fuzz_steps(id) ON DELETE SET NULL,
		    tool VARCHAR(10) NOT NULL,
		    finding_key TEXT NOT NULL,
		    url TEXT,
		    method VARCHAR(10),
		    position_token TEXT,
		    payload TEXT,
		    param_name TEXT,
		    http_status INT,
		    response_size BIGINT,
		    response_words INT,
		    response_lines INT,
		    content_type TEXT,
		    redirect_location TEXT,
		    reason TEXT,
		    triage VARCHAR(20) NOT NULL DEFAULT 'new',
		    notes TEXT,
		    first_seen_run_id UUID REFERENCES fuzz_runs(id) ON DELETE SET NULL,
		    last_seen_run_id UUID REFERENCES fuzz_runs(id) ON DELETE SET NULL,
		    first_seen TIMESTAMP DEFAULT NOW(),
		    last_seen TIMESTAMP DEFAULT NOW(),
		    times_seen INT NOT NULL DEFAULT 1,
		    UNIQUE (scope_target_id, tool, finding_key)
		);

CREATE INDEX IF NOT EXISTS idx_fuzz_findings_target ON fuzz_findings(scope_target_id, tool);

CREATE INDEX IF NOT EXISTS idx_fuzz_findings_run ON fuzz_findings(last_seen_run_id);

ALTER TABLE fuzz_findings ADD COLUMN IF NOT EXISTS previous_http_status INT;

ALTER TABLE fuzz_findings ADD COLUMN IF NOT EXISTS previous_response_size BIGINT;

ALTER TABLE fuzz_findings ADD COLUMN IF NOT EXISTS changed_at TIMESTAMP;

ALTER TABLE fuzz_findings ADD COLUMN IF NOT EXISTS changed_in_run_id UUID;

CREATE TABLE IF NOT EXISTS fuzz_finding_evidence (
		    finding_id UUID PRIMARY KEY REFERENCES fuzz_findings(id) ON DELETE CASCADE,
		    run_id UUID REFERENCES fuzz_runs(id) ON DELETE SET NULL,
		    request_bytes TEXT NOT NULL DEFAULT '',
		    response_bytes TEXT NOT NULL DEFAULT '',
		    response_total_bytes BIGINT DEFAULT 0,
		    truncated BOOLEAN NOT NULL DEFAULT FALSE,
		    captured_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS attack_vectors (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    vector_key TEXT NOT NULL,
		    method TEXT NOT NULL,
		    method_confidence TEXT NOT NULL DEFAULT 'observed',
		    scheme TEXT NOT NULL DEFAULT 'https',
		    domain TEXT NOT NULL,
		    port INT,
		    path TEXT NOT NULL DEFAULT '/',
		    insertion_point TEXT NOT NULL,
		    insertion_confidence TEXT NOT NULL DEFAULT 'observed',
		    parameters TEXT[] NOT NULL DEFAULT '{}',
		    parameters_origin TEXT NOT NULL DEFAULT 'observed',
		    sources TEXT[] NOT NULL DEFAULT '{}',
		    evidence_url TEXT,
		    raw_request TEXT,
		    notes TEXT,
		    manual_added BOOLEAN NOT NULL DEFAULT FALSE,
		    edited_at TIMESTAMP,
		    deleted_at TIMESTAMP,
		    first_seen TIMESTAMP DEFAULT NOW(),
		    last_seen TIMESTAMP DEFAULT NOW(),
		    times_seen INT NOT NULL DEFAULT 1,
		    UNIQUE (scope_target_id, vector_key)
		);

CREATE INDEX IF NOT EXISTS idx_attack_vectors_target ON attack_vectors(scope_target_id)
		    WHERE deleted_at IS NULL;

ALTER TABLE attack_vectors ADD COLUMN IF NOT EXISTS superseded_keys TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE attack_vectors ADD COLUMN IF NOT EXISTS signals TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE attack_vectors ADD COLUMN IF NOT EXISTS fragment TEXT NOT NULL DEFAULT '';

ALTER TABLE attack_vectors ADD COLUMN IF NOT EXISTS reflection_status TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_attack_vectors_reflection ON attack_vectors(scope_target_id, reflection_status)
		    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS vector_reflection_probes (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    vector_id UUID NOT NULL REFERENCES attack_vectors(id) ON DELETE CASCADE,
		    parameter TEXT NOT NULL DEFAULT '',
		    insertion_point TEXT NOT NULL DEFAULT '',
		    status TEXT NOT NULL DEFAULT 'not_probed',
		    survived TEXT[] NOT NULL DEFAULT '{}',
		    content_type TEXT NOT NULL DEFAULT '',
		    http_status INT NOT NULL DEFAULT 0,
		    evidence TEXT NOT NULL DEFAULT '',
		    detail TEXT NOT NULL DEFAULT '',
		    probe_url TEXT NOT NULL DEFAULT '',
		    canary TEXT NOT NULL DEFAULT '',
		    auth_applied BOOLEAN NOT NULL DEFAULT FALSE,
		    probed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		    UNIQUE (vector_id, parameter)
		);

CREATE INDEX IF NOT EXISTS idx_vector_reflection_probes_target
		    ON vector_reflection_probes(scope_target_id, status);

CREATE TABLE IF NOT EXISTS vector_reflection_runs (
		    id UUID PRIMARY KEY,
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    status TEXT NOT NULL DEFAULT 'running',
		    total_probes INT NOT NULL DEFAULT 0,
		    completed_probes INT NOT NULL DEFAULT 0,
		    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
		    skipped_points JSONB NOT NULL DEFAULT '{}',
		    error TEXT,
		    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		    completed_at TIMESTAMPTZ
		);

CREATE INDEX IF NOT EXISTS idx_vector_reflection_runs_target
		    ON vector_reflection_runs(scope_target_id, created_at DESC);

ALTER TABLE vector_reflection_runs
		    ADD COLUMN IF NOT EXISTS include_mutating_body BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE vector_reflection_runs
		    ADD COLUMN IF NOT EXISTS phase TEXT NOT NULL DEFAULT '';

ALTER TABLE vector_reflection_runs
		    ADD COLUMN IF NOT EXISTS passive_reflections INT NOT NULL DEFAULT 0;

ALTER TABLE vector_reflection_probes
		    ADD COLUMN IF NOT EXISTS evidence_source TEXT NOT NULL DEFAULT 'active';

CREATE TABLE IF NOT EXISTS vector_tool_settings (
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    tool TEXT NOT NULL,
		    settings JSONB NOT NULL DEFAULT '{}',
		    updated_at TIMESTAMP DEFAULT NOW(),
		    PRIMARY KEY (scope_target_id, tool)
		);

CREATE TABLE IF NOT EXISTS vector_scans (
		    id UUID PRIMARY KEY,
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    category TEXT NOT NULL DEFAULT '',
		    tool TEXT NOT NULL,
		    status TEXT NOT NULL DEFAULT 'running',
		    total_vectors INT NOT NULL DEFAULT 0,
		    eligible_vectors INT NOT NULL DEFAULT 0,
		    completed_vectors INT NOT NULL DEFAULT 0,
		    finding_count INT NOT NULL DEFAULT 0,
		    current_host TEXT NOT NULL DEFAULT '',
		    skipped_reasons JSONB NOT NULL DEFAULT '{}',
		    settings_snapshot JSONB NOT NULL DEFAULT '{}',
		    error TEXT,
		    created_at TIMESTAMP DEFAULT NOW(),
		    completed_at TIMESTAMP
		);

CREATE INDEX IF NOT EXISTS idx_vector_scans_target ON vector_scans(scope_target_id, tool, created_at DESC);

CREATE TABLE IF NOT EXISTS vector_scan_traces (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scan_id UUID NOT NULL REFERENCES vector_scans(id) ON DELETE CASCADE,
		    vector_id TEXT NOT NULL DEFAULT '',
		    target_url TEXT NOT NULL DEFAULT '',
		    run_label TEXT NOT NULL DEFAULT '',
		    attempt INT NOT NULL DEFAULT 1,
		    command TEXT NOT NULL DEFAULT '',
		    stdout TEXT NOT NULL DEFAULT '',
		    stdout_bytes INT NOT NULL DEFAULT 0,
		    stdout_truncated BOOLEAN NOT NULL DEFAULT FALSE,
		    exit_detail TEXT NOT NULL DEFAULT '',
		    timed_out BOOLEAN NOT NULL DEFAULT FALSE,
		    duration_ms BIGINT NOT NULL DEFAULT 0,
		    created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_vector_scan_traces_scan ON vector_scan_traces(scan_id, created_at);

ALTER TABLE vector_scan_traces ADD COLUMN IF NOT EXISTS stdout_pruned BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE vector_scan_traces ADD COLUMN IF NOT EXISTS pruned_at TIMESTAMP;

CREATE INDEX IF NOT EXISTS idx_vector_scan_traces_pruning
			ON vector_scan_traces(scan_id, created_at DESC);

CREATE TABLE IF NOT EXISTS vector_rate_observations (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scan_id UUID NOT NULL REFERENCES vector_scans(id) ON DELETE CASCADE,
		    vector_id TEXT NOT NULL DEFAULT '',
		    host TEXT NOT NULL DEFAULT '',
		    target_url TEXT NOT NULL DEFAULT '',
		    phase TEXT NOT NULL DEFAULT '',
		    status INT NOT NULL DEFAULT 0,
		    observed_headers BOOLEAN NOT NULL DEFAULT FALSE,
		    header_family TEXT NOT NULL DEFAULT '',
		    limit_value INT NOT NULL DEFAULT -1,
		    remaining_value INT NOT NULL DEFAULT -1,
		    reset_seconds INT NOT NULL DEFAULT -1,
		    retry_after_seconds INT NOT NULL DEFAULT -1,
		    window_seconds INT NOT NULL DEFAULT -1,
		    recommended_rps DOUBLE PRECISION NOT NULL DEFAULT 0,
		    verdict TEXT NOT NULL DEFAULT '',
		    detail TEXT NOT NULL DEFAULT '',
		    created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_vector_rate_observations_scan
			ON vector_rate_observations(scan_id, created_at);

CREATE INDEX IF NOT EXISTS idx_vector_rate_observations_vector
			ON vector_rate_observations(vector_id, created_at DESC);

ALTER TABLE vector_scans ADD COLUMN IF NOT EXISTS rate_advice TEXT;

ALTER TABLE vector_scans ADD COLUMN IF NOT EXISTS cancel_requested BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS vector_scan_vectors (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scan_id UUID NOT NULL REFERENCES vector_scans(id) ON DELETE CASCADE,
		    vector_id UUID REFERENCES attack_vectors(id) ON DELETE CASCADE,
		    status TEXT NOT NULL,
		    reason TEXT NOT NULL DEFAULT '',
		    finding_count INT NOT NULL DEFAULT 0,
		    created_at TIMESTAMP DEFAULT NOW(),
		    UNIQUE (scan_id, vector_id)
		);

CREATE TABLE IF NOT EXISTS vector_findings (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scan_id UUID NOT NULL REFERENCES vector_scans(id) ON DELETE CASCADE,
		    vector_id UUID REFERENCES attack_vectors(id) ON DELETE CASCADE,
		    tool TEXT NOT NULL,
		    kind TEXT NOT NULL DEFAULT '',
		    severity TEXT NOT NULL DEFAULT '',
		    confidence TEXT NOT NULL DEFAULT '',
		    insertion_point TEXT NOT NULL DEFAULT '',
		    param TEXT NOT NULL DEFAULT '',
		    payload TEXT NOT NULL DEFAULT '',
		    method TEXT NOT NULL DEFAULT '',
		    url TEXT NOT NULL DEFAULT '',
		    evidence TEXT NOT NULL DEFAULT '',
		    detection_method TEXT NOT NULL DEFAULT '',
		    inject_type TEXT NOT NULL DEFAULT '',
		    raw_request TEXT NOT NULL DEFAULT '',
		    raw_response TEXT NOT NULL DEFAULT '',
		    triage TEXT NOT NULL DEFAULT 'new',
		    created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_vector_findings_scan ON vector_findings(scan_id);

CREATE INDEX IF NOT EXISTS idx_vector_findings_vector ON vector_findings(vector_id);

CREATE TABLE IF NOT EXISTS access_bypass_targets (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    url TEXT NOT NULL,
		    status_code INT NOT NULL,
		    sources TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
		    notes TEXT NOT NULL DEFAULT '',
		    deleted_at TIMESTAMP,
		    first_seen TIMESTAMP DEFAULT NOW(),
		    last_seen TIMESTAMP DEFAULT NOW(),
		    UNIQUE (scope_target_id, url)
		);

CREATE INDEX IF NOT EXISTS idx_access_bypass_targets_target ON access_bypass_targets(scope_target_id) WHERE deleted_at IS NULL;

ALTER TABLE access_bypass_targets ADD COLUMN IF NOT EXISTS in_scope_override BOOLEAN;

ALTER TABLE vector_scan_vectors ADD COLUMN IF NOT EXISTS bypass_target_id UUID REFERENCES access_bypass_targets(id) ON DELETE CASCADE;

ALTER TABLE vector_findings ADD COLUMN IF NOT EXISTS bypass_target_id UUID REFERENCES access_bypass_targets(id) ON DELETE CASCADE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_vector_scan_vectors_bypass ON vector_scan_vectors(scan_id, bypass_target_id) WHERE bypass_target_id IS NOT NULL;

ALTER TABLE vector_scan_vectors ADD COLUMN IF NOT EXISTS target_url TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_vector_scan_vectors_url ON vector_scan_vectors(scan_id, target_url) WHERE target_url IS NOT NULL;

CREATE TABLE IF NOT EXISTS leak_targets (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    url TEXT NOT NULL,
		    depth INT NOT NULL DEFAULT 0,
		    sources TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
		    notes TEXT NOT NULL DEFAULT '',
		    deleted_at TIMESTAMP,
		    first_seen TIMESTAMP DEFAULT NOW(),
		    last_seen TIMESTAMP DEFAULT NOW(),
		    UNIQUE (scope_target_id, url)
		);

CREATE INDEX IF NOT EXISTS idx_leak_targets_target ON leak_targets(scope_target_id) WHERE deleted_at IS NULL;

ALTER TABLE vector_scan_vectors ADD COLUMN IF NOT EXISTS leak_target_id UUID REFERENCES leak_targets(id) ON DELETE CASCADE;

ALTER TABLE vector_findings ADD COLUMN IF NOT EXISTS leak_target_id UUID REFERENCES leak_targets(id) ON DELETE CASCADE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_vector_scan_vectors_leak ON vector_scan_vectors(scan_id, leak_target_id) WHERE leak_target_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS vector_section_settings (
		    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		    category TEXT NOT NULL,
		    settings JSONB NOT NULL DEFAULT '{}',
		    updated_at TIMESTAMP DEFAULT NOW(),
		    PRIMARY KEY (scope_target_id, category)
		);

DROP TABLE IF EXISTS xss_findings;

DROP TABLE IF EXISTS xss_scan_vectors;

DROP TABLE IF EXISTS xss_scans;

DROP TABLE IF EXISTS xss_tool_settings;

CREATE TABLE IF NOT EXISTS fuzz_baselines (
		    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    step_id UUID REFERENCES fuzz_steps(id) ON DELETE CASCADE,
		    run_id UUID REFERENCES fuzz_runs(id) ON DELETE SET NULL,
		    position_token TEXT NOT NULL DEFAULT '',
		    request_key TEXT NOT NULL,
		    http_status INT,
		    response_size BIGINT,
		    response_words INT,
		    response_lines INT,
		    content_type TEXT,
		    request_bytes TEXT NOT NULL DEFAULT '',
		    response_bytes TEXT NOT NULL DEFAULT '',
		    response_total_bytes BIGINT DEFAULT 0,
		    truncated BOOLEAN NOT NULL DEFAULT FALSE,
		    captured_at TIMESTAMP DEFAULT NOW(),
		    UNIQUE (step_id, request_key)
		);

ALTER TABLE fuzz_findings ADD COLUMN IF NOT EXISTS baseline_id UUID
		    REFERENCES fuzz_baselines(id) ON DELETE SET NULL;

ALTER TABLE fuzz_finding_evidence ADD COLUMN IF NOT EXISTS request_total_bytes BIGINT DEFAULT 0;

ALTER TABLE fuzz_finding_evidence ADD COLUMN IF NOT EXISTS request_truncated BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE fuzz_runs ADD COLUMN IF NOT EXISTS cancel_requested BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE fuzz_flows ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT 'Default flow';

ALTER TABLE fuzz_flows ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';

ALTER TABLE fuzz_flows ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT 'custom';

ALTER TABLE fuzz_flows ADD COLUMN IF NOT EXISTS is_default BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE fuzz_flows DROP CONSTRAINT IF EXISTS fuzz_flows_scope_target_id_key;

CREATE UNIQUE INDEX IF NOT EXISTS idx_fuzz_flows_target_name ON fuzz_flows(scope_target_id, name);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fuzz_flows_one_default ON fuzz_flows(scope_target_id)
		    WHERE is_default;

UPDATE fuzz_flows SET is_default = TRUE
		 WHERE NOT is_default
		   AND id = (SELECT f2.id FROM fuzz_flows f2
		             WHERE f2.scope_target_id = fuzz_flows.scope_target_id
		             ORDER BY f2.created_at LIMIT 1)
		   AND NOT EXISTS (SELECT 1 FROM fuzz_flows f3
		                   WHERE f3.scope_target_id = fuzz_flows.scope_target_id
		                     AND f3.is_default);

ALTER TABLE fuzz_runs ADD COLUMN IF NOT EXISTS steps_blocked INT NOT NULL DEFAULT 0;

ALTER TABLE fuzz_runs ADD COLUMN IF NOT EXISTS blocked_detail TEXT;

CREATE TABLE IF NOT EXISTS auth_flows (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			category VARCHAR(50) NOT NULL CHECK (category IN ('register','login','mfa_otp','reset')),
			name TEXT NOT NULL,
			description TEXT DEFAULT '',
			auth_type VARCHAR(50) DEFAULT '',
			base_url TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS auth_flow_steps (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			auth_flow_id UUID NOT NULL REFERENCES auth_flows(id) ON DELETE CASCADE,
			step_order INTEGER NOT NULL,
			name TEXT DEFAULT '',
			raw_request TEXT NOT NULL,
			response_status INTEGER,
			response_headers JSONB,
			response_body TEXT,
			response_time_ms FLOAT,
			error TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS auth_recordings (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			category VARCHAR(50) NOT NULL
			  CHECK (category IN ('register','login','mfa_otp','magic_link','reset')),
			status VARCHAR(24) NOT NULL DEFAULT 'recording',
			base_url TEXT DEFAULT '',
			notes TEXT DEFAULT '',
			request_count INTEGER DEFAULT 0,
			auth_flow_id UUID,
			started_at TIMESTAMP DEFAULT NOW(),
			stopped_at TIMESTAMP,
			last_seen_at TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS auth_recorded_requests (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			recording_id UUID NOT NULL REFERENCES auth_recordings(id) ON DELETE CASCADE,
			seq INTEGER NOT NULL,
			method VARCHAR(16) NOT NULL DEFAULT 'GET',
			url TEXT NOT NULL,
			host TEXT DEFAULT '',
			raw_request TEXT NOT NULL,
			request_headers JSONB DEFAULT '{}'::jsonb,
			request_body TEXT DEFAULT '',
			response_status INTEGER,
			response_headers JSONB DEFAULT '{}'::jsonb,
			response_body TEXT DEFAULT '',
			set_cookies JSONB DEFAULT '[]'::jsonb,
			resource_type VARCHAR(32) DEFAULT '',
			duration_ms INTEGER DEFAULT 0,
			-- Excluded requests stay in the recording and are skipped on import. Deleting them would
			-- destroy the sequence, and the sequence is what makes a replay reproduce the flow.
			included BOOLEAN DEFAULT TRUE,
			occurred_at TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_recorded_seq
		   ON auth_recorded_requests(recording_id, seq);

CREATE INDEX IF NOT EXISTS idx_auth_recordings_target
		   ON auth_recordings(scope_target_id, created_at DESC);

CREATE TABLE IF NOT EXISTS session_tokens (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			auth_flow_id UUID REFERENCES auth_flows(id) ON DELETE SET NULL,
			name TEXT NOT NULL,
			token_type VARCHAR(24) NOT NULL DEFAULT 'header'
			  CHECK (token_type IN ('header','cookie','api_key','bearer','query')),
			-- Exactly how it goes on the wire. header_name for a header, cookie_name for a cookie,
			-- param_name for a query parameter, and value_prefix for the "Bearer " style prefix.
			header_name TEXT DEFAULT '',
			cookie_name TEXT DEFAULT '',
			param_name TEXT DEFAULT '',
			value_prefix TEXT DEFAULT '',
			token_value TEXT NOT NULL DEFAULT '',
			-- Host scoping. Empty means the scope target's own registrable domain.
			scope_domains TEXT[] DEFAULT '{}',
			cookie_path TEXT DEFAULT '/',
			cookie_domain TEXT DEFAULT '',
			cookie_secure BOOLEAN DEFAULT FALSE,
			cookie_httponly BOOLEAN DEFAULT FALSE,
			cookie_samesite VARCHAR(16) DEFAULT '',
			expires_at TIMESTAMP,
			is_active BOOLEAN DEFAULT FALSE,
			notes TEXT DEFAULT '',
			last_validated_at TIMESTAMP,
			last_validation_status VARCHAR(24) DEFAULT '',
			last_validation_detail TEXT DEFAULT '',
			last_refreshed_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS session_token_events (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			session_token_id UUID NOT NULL REFERENCES session_tokens(id) ON DELETE CASCADE,
			kind VARCHAR(24) NOT NULL,
			status VARCHAR(24) NOT NULL DEFAULT '',
			detail TEXT DEFAULT '',
			evidence JSONB DEFAULT '{}'::jsonb,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_session_token_events
		   ON session_token_events(session_token_id, created_at DESC);

CREATE TABLE IF NOT EXISTS authz_client_identifiers (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			endpoint_url TEXT NOT NULL,
			method VARCHAR(10) DEFAULT 'GET',
			value TEXT NOT NULL,
			source VARCHAR(20) DEFAULT 'request',
			label TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_authz_client_identifiers_target ON authz_client_identifiers(scope_target_id);

DELETE FROM authz_client_identifiers a
		 USING authz_client_identifiers b
		 WHERE a.ctid > b.ctid
		   AND a.scope_target_id = b.scope_target_id
		   AND a.endpoint_url = b.endpoint_url
		   AND a.method = b.method
		   AND a.value = b.value;

CREATE UNIQUE INDEX IF NOT EXISTS authz_client_identifiers_unique
		 ON authz_client_identifiers (scope_target_id, endpoint_url, method, value);

CREATE TABLE IF NOT EXISTS authz_identity_patterns (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			category VARCHAR(32) NOT NULL
			  CHECK (category IN ('user_context_object','signed_token','parameter')),
			description TEXT DEFAULT '',
			raw_request TEXT NOT NULL DEFAULT '',
			response_status INTEGER,
			response_headers JSONB DEFAULT '{}'::jsonb,
			response_body TEXT DEFAULT '',
			response_time_ms DOUBLE PRECISION,
			-- Where the identifier sits and what it is called, so a test can move it.
			identifier_location VARCHAR(24) DEFAULT ''
			  CHECK (identifier_location IN ('','query','path','body','header','cookie','token_claim','server_side')),
			identifier_name TEXT DEFAULT '',
			identifier_value TEXT DEFAULT '',
			notes TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_authz_identity_patterns
		   ON authz_identity_patterns(scope_target_id, category);

CREATE TABLE IF NOT EXISTS authz_policy_entities (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			description TEXT DEFAULT '',
			notes TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS authz_policy_permissions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			entity_id UUID NOT NULL REFERENCES authz_policy_entities(id) ON DELETE CASCADE,
			key TEXT NOT NULL,
			name TEXT DEFAULT '',
			description TEXT DEFAULT '',
			sort_order INTEGER DEFAULT 0,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE UNIQUE INDEX IF NOT EXISTS uq_authz_policy_permission
		   ON authz_policy_permissions(entity_id, key);

CREATE TABLE IF NOT EXISTS authz_policy_instances (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			entity_id UUID NOT NULL REFERENCES authz_policy_entities(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			subject TEXT DEFAULT '',
			description TEXT DEFAULT '',
			notes TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS authz_policy_instance_settings (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			instance_id UUID NOT NULL REFERENCES authz_policy_instances(id) ON DELETE CASCADE,
			permission_id UUID NOT NULL REFERENCES authz_policy_permissions(id) ON DELETE CASCADE,
			value VARCHAR(16) NOT NULL DEFAULT 'unset'
			  CHECK (value IN ('allow','deny','unset')),
			notes TEXT DEFAULT '',
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE UNIQUE INDEX IF NOT EXISTS uq_authz_policy_setting
		   ON authz_policy_instance_settings(instance_id, permission_id);

CREATE INDEX IF NOT EXISTS idx_authz_policy_entities
		   ON authz_policy_entities(scope_target_id);

CREATE TABLE IF NOT EXISTS authz_roles (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			description TEXT DEFAULT '',
			sort_order INTEGER DEFAULT 0,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS authz_actions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			description TEXT DEFAULT '',
			sort_order INTEGER DEFAULT 0,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS authz_role_action_matrix (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			role_id UUID NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
			action_id UUID NOT NULL REFERENCES authz_actions(id) ON DELETE CASCADE,
			value VARCHAR(20) NOT NULL DEFAULT 'cannot_do'
			  CHECK (value IN ('can_do','cannot_do','forbidden_to_do')),
			notes TEXT DEFAULT '',
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE UNIQUE INDEX IF NOT EXISTS uq_authz_role_action
		   ON authz_role_action_matrix(role_id, action_id);

CREATE INDEX IF NOT EXISTS idx_authz_roles ON authz_roles(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_authz_actions ON authz_actions(scope_target_id);

CREATE TABLE IF NOT EXISTS authz_dac_objects (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			description TEXT DEFAULT '',
			notes TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE TABLE IF NOT EXISTS authz_dac_levels (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			object_id UUID NOT NULL REFERENCES authz_dac_objects(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			rank INTEGER NOT NULL DEFAULT 0,
			grant_ceiling_rank INTEGER,
			can_grant BOOLEAN DEFAULT TRUE,
			description TEXT DEFAULT '',
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE UNIQUE INDEX IF NOT EXISTS uq_authz_dac_level
		   ON authz_dac_levels(object_id, name);

CREATE INDEX IF NOT EXISTS idx_authz_dac_objects
		   ON authz_dac_objects(scope_target_id);

ALTER TABLE consolidated_url_endpoints ADD COLUMN IF NOT EXISTS request_body TEXT DEFAULT '';

ALTER TABLE consolidated_url_endpoints ADD COLUMN IF NOT EXISTS content_type TEXT DEFAULT '';

ALTER TABLE consolidated_url_endpoints
		   ADD COLUMN IF NOT EXISTS endpoint_key TEXT,
		   ADD COLUMN IF NOT EXISTS scheme TEXT DEFAULT 'https',
		   ADD COLUMN IF NOT EXISTS schemes TEXT[] DEFAULT '{}',
		   ADD COLUMN IF NOT EXISTS port INTEGER,
		   ADD COLUMN IF NOT EXISTS canonical_path TEXT,
		   ADD COLUMN IF NOT EXISTS identity_query TEXT DEFAULT '',
		   ADD COLUMN IF NOT EXISTS client_route TEXT DEFAULT '',
		   ADD COLUMN IF NOT EXISTS templated_path TEXT,
		   ADD COLUMN IF NOT EXISTS template_key TEXT,
		   ADD COLUMN IF NOT EXISTS template_group_size INTEGER DEFAULT 1,
		   ADD COLUMN IF NOT EXISTS is_template_exemplar BOOLEAN DEFAULT TRUE,
		   ADD COLUMN IF NOT EXISTS case_group_key TEXT,
		   ADD COLUMN IF NOT EXISTS method_confidence TEXT DEFAULT 'implied',
		   ADD COLUMN IF NOT EXISTS observed_methods TEXT[] DEFAULT '{}',
		   ADD COLUMN IF NOT EXISTS graphql_operation TEXT DEFAULT '',
		   ADD COLUMN IF NOT EXISTS content_class TEXT DEFAULT 'unknown',
		   ADD COLUMN IF NOT EXISTS source_counts JSONB DEFAULT '{}'::jsonb,
		   ADD COLUMN IF NOT EXISTS capture_count INTEGER DEFAULT 0,
		   ADD COLUMN IF NOT EXISTS normalization_flags JSONB DEFAULT '{}'::jsonb,
		   ADD COLUMN IF NOT EXISTS dropped_params JSONB DEFAULT '{}'::jsonb,
		   ADD COLUMN IF NOT EXISTS manual_added BOOLEAN NOT NULL DEFAULT FALSE,
		   ADD COLUMN IF NOT EXISTS pinned BOOLEAN NOT NULL DEFAULT FALSE,
		   ADD COLUMN IF NOT EXISTS notes TEXT DEFAULT '',
		   ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP,
		   ADD COLUMN IF NOT EXISTS deleted_reason TEXT,
		   ADD COLUMN IF NOT EXISTS last_run_id UUID,
		   ADD COLUMN IF NOT EXISTS last_consolidated_at TIMESTAMP,
		   ADD COLUMN IF NOT EXISTS unseen_since TIMESTAMP,
		   ADD COLUMN IF NOT EXISTS validation_status TEXT NOT NULL DEFAULT 'not_validated',
		   ADD COLUMN IF NOT EXISTS validation_reason_code TEXT,
		   ADD COLUMN IF NOT EXISTS validation_reason TEXT,
		   ADD COLUMN IF NOT EXISTS validation_confidence TEXT,
		   ADD COLUMN IF NOT EXISTS validation_testable BOOLEAN,
		   ADD COLUMN IF NOT EXISTS validation_scan_id UUID,
		   ADD COLUMN IF NOT EXISTS validated_at TIMESTAMP,
		   ADD COLUMN IF NOT EXISTS override_status TEXT,
		   ADD COLUMN IF NOT EXISTS override_note TEXT,
		   ADD COLUMN IF NOT EXISTS investigated_at TIMESTAMP,
		   ADD COLUMN IF NOT EXISTS interest_score INTEGER DEFAULT 0;

ALTER TABLE consolidated_url_endpoints
		   DROP CONSTRAINT IF EXISTS consolidated_url_endpoints_scope_target_id_url_method_key;

CREATE UNIQUE INDEX IF NOT EXISTS uq_cue_endpoint_key
		   ON consolidated_url_endpoints(scope_target_id, endpoint_key);

CREATE INDEX IF NOT EXISTS idx_cue_template ON consolidated_url_endpoints(scope_target_id, template_key);

CREATE INDEX IF NOT EXISTS idx_cue_verdict ON consolidated_url_endpoints(scope_target_id, validation_status) WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_cue_deleted ON consolidated_url_endpoints(scope_target_id, deleted_at);

CREATE INDEX IF NOT EXISTS idx_endpoints_scope_scantype ON discovered_endpoints(scope_target_id, scan_type);

CREATE TABLE IF NOT EXISTS endpoint_consolidation_runs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL DEFAULT 'pending',
			endpoint_count INTEGER DEFAULT 0,
			rows_read INTEGER DEFAULT 0,
			skipped JSONB DEFAULT '{}'::jsonb,
			result TEXT,
			error TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_consolidation_runs_target
		   ON endpoint_consolidation_runs(scope_target_id, created_at DESC);

CREATE TABLE IF NOT EXISTS endpoint_validation_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL DEFAULT 'pending',
			total_endpoints INTEGER DEFAULT 0,
			processed_endpoints INTEGER DEFAULT 0,
			requests_sent INTEGER DEFAULT 0,
			calibration JSONB DEFAULT '{}'::jsonb,
			probe_inputs JSONB DEFAULT '{}'::jsonb,
			assumptions JSONB DEFAULT '[]'::jsonb,
			counts JSONB DEFAULT '{}'::jsonb,
			abort_reason TEXT,
			result TEXT,
			error TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_validation_scans_target
		   ON endpoint_validation_scans(scope_target_id, created_at DESC);

CREATE TABLE IF NOT EXISTS endpoint_validation_results (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			endpoint_id UUID,
			endpoint_key TEXT NOT NULL,
			url TEXT NOT NULL,
			method VARCHAR(16) NOT NULL DEFAULT 'GET',
			status TEXT NOT NULL,
			reason_code TEXT NOT NULL,
			reason TEXT,
			confidence TEXT NOT NULL DEFAULT 'measured',
			testable BOOLEAN,
			rule_fired TEXT,
			falsifier TEXT,
			http_status INTEGER,
			response_size INTEGER,
			response_ms INTEGER,
			content_type TEXT,
			location TEXT,
			title TEXT,
			structure_hash TEXT,
			simhash TEXT,
			control_url TEXT,
			flags TEXT[] DEFAULT '{}',
			evidence JSONB DEFAULT '{}'::jsonb,
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE UNIQUE INDEX IF NOT EXISTS uq_validation_result
		   ON endpoint_validation_results(scan_id, endpoint_key);

CREATE INDEX IF NOT EXISTS idx_validation_result_target
		   ON endpoint_validation_results(scope_target_id, scan_id);

CREATE TABLE IF NOT EXISTS endpoint_validation_queue (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL,
			endpoint_id UUID NOT NULL,
			endpoint_key TEXT NOT NULL,
			ordinal INTEGER NOT NULL,
			group_key TEXT,
			state VARCHAR(24) NOT NULL DEFAULT 'queued',
			created_at TIMESTAMP DEFAULT NOW()
		);

CREATE UNIQUE INDEX IF NOT EXISTS uq_validation_queue ON endpoint_validation_queue(scan_id, endpoint_key);

CREATE INDEX IF NOT EXISTS idx_validation_queue_state ON endpoint_validation_queue(scan_id, state, ordinal);

CREATE TABLE IF NOT EXISTS endpoint_scan_runs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			run_id UUID NOT NULL UNIQUE,
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			status VARCHAR(32) NOT NULL DEFAULT 'pending',
			phase VARCHAR(32) NOT NULL DEFAULT 'pending',
			total_endpoints INTEGER DEFAULT 0,
			eligible_endpoints INTEGER DEFAULT 0,
			eligible_breakdown JSONB DEFAULT '{}'::jsonb,
			validation_scan_id UUID,
			investigation_scan_id UUID,
			note TEXT,
			error TEXT,
			execution_time TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_endpoint_scan_runs_target
		 ON endpoint_scan_runs(scope_target_id, created_at DESC);

CREATE TABLE IF NOT EXISTS wildcard_tool_settings (
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			tool TEXT NOT NULL,
			settings JSONB NOT NULL DEFAULT '{}',
			updated_at TIMESTAMP DEFAULT NOW(),
			PRIMARY KEY (scope_target_id, tool)
		);

CREATE TABLE IF NOT EXISTS company_tool_settings (
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			tool TEXT NOT NULL,
			settings JSONB NOT NULL DEFAULT '{}',
			updated_at TIMESTAMP DEFAULT NOW(),
			PRIMARY KEY (scope_target_id, tool)
		);

CREATE TABLE IF NOT EXISTS flow_detection_exclusions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			pattern TEXT NOT NULL,
			reason TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE (scope_target_id, pattern)
		);

CREATE INDEX IF NOT EXISTS idx_flow_detection_exclusions_target
		   ON flow_detection_exclusions(scope_target_id, created_at);

CREATE TABLE IF NOT EXISTS flow_detection_runs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			session_id UUID REFERENCES manual_crawl_sessions(id) ON DELETE SET NULL,
			status VARCHAR(20) NOT NULL DEFAULT 'pending',
			config JSONB NOT NULL DEFAULT '{}'::jsonb,
			planned_count INTEGER NOT NULL DEFAULT 0,
			sent_count INTEGER NOT NULL DEFAULT 0,
			error_count INTEGER NOT NULL DEFAULT 0,
			redirect_count INTEGER NOT NULL DEFAULT 0,
			excluded_count INTEGER NOT NULL DEFAULT 0,
			abort_reason TEXT,
			last_error TEXT,
			started_at TIMESTAMP,
			completed_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW()
		);

CREATE INDEX IF NOT EXISTS idx_flow_detection_runs_target
		   ON flow_detection_runs(scope_target_id, created_at DESC);

ALTER TABLE manual_crawl_captures
		   ADD COLUMN IF NOT EXISTS capture_source TEXT NOT NULL DEFAULT 'passive';

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_source
		   ON manual_crawl_captures(scope_target_id, capture_source);

CREATE TABLE IF NOT EXISTS manual_crawl_body_blobs (
		    sha256 TEXT PRIMARY KEY,
		    byte_size BIGINT NOT NULL DEFAULT 0,
		    stored_bytes BIGINT NOT NULL DEFAULT 0,
		    capped BOOLEAN NOT NULL DEFAULT FALSE,
		    mime_type TEXT NOT NULL DEFAULT '',
		    content BYTEA NOT NULL,
		    first_seen_at TIMESTAMP DEFAULT NOW()
		 );

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS response_body_sha256 TEXT DEFAULT '';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS response_body_bytes BIGINT DEFAULT 0;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS response_body_capped BOOLEAN DEFAULT FALSE;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS response_body_blob_missing BOOLEAN DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_body_sha
		   ON manual_crawl_captures(response_body_sha256)
		   WHERE response_body_sha256 <> '';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS storage_altered BOOLEAN DEFAULT FALSE;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS storage_altered_fields TEXT[] DEFAULT '{}';

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS storage_altered_bytes BIGINT DEFAULT 0;

ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS storage_originals JSONB DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_altered
		   ON manual_crawl_captures(scope_target_id)
		   WHERE storage_altered;

UPDATE flow_detection_runs
		    SET status = 'aborted',
		        abort_reason = COALESCE(abort_reason, 'the framework restarted while this run was in flight'),
		        completed_at = COALESCE(completed_at, NOW())
		  WHERE status IN ('pending','running','cancelling');

CREATE TABLE IF NOT EXISTS flow_endpoint_deselections (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
			endpoint_key TEXT NOT NULL,
			created_at TIMESTAMP DEFAULT NOW(),
			UNIQUE (scope_target_id, endpoint_key)
		);

CREATE INDEX IF NOT EXISTS idx_flow_endpoint_deselections_target
		   ON flow_endpoint_deselections(scope_target_id);

CREATE TABLE IF NOT EXISTS scope_target_engagement_config (
			scope_target_id UUID PRIMARY KEY REFERENCES scope_targets(id) ON DELETE CASCADE,
			custom_header_name TEXT,
			custom_header_value TEXT,
			custom_user_agent TEXT,
			user_agent_mode TEXT,
			max_rps NUMERIC,
			max_requests_per_run INTEGER,
			request_timeout_s INTEGER,
			max_redirects INTEGER,
			follow_redirects BOOLEAN,
			send_cookies BOOLEAN NOT NULL DEFAULT FALSE,
			programme_notes TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			CONSTRAINT scope_target_engagement_user_agent_mode
				CHECK (user_agent_mode IS NULL OR user_agent_mode IN ('replace','append'))
		);

-- ============================================================================
-- Triage schema (server/utils/triageSchema.go)
-- ============================================================================

CREATE TABLE IF NOT EXISTS triage_runs (
	    id UUID PRIMARY KEY,
	    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
	    run_id TEXT NOT NULL,
	    status TEXT NOT NULL DEFAULT 'running',
	    phase TEXT NOT NULL DEFAULT '',
	    tier TEXT NOT NULL DEFAULT '',
	    planned_pairs INT NOT NULL DEFAULT 0,
	    completed_pairs INT NOT NULL DEFAULT 0,
	    probes_sent INT NOT NULL DEFAULT 0,
	    oob_mode TEXT NOT NULL DEFAULT '',
	    oob_base TEXT NOT NULL DEFAULT '',
	    budget JSONB NOT NULL DEFAULT '{}',
	    settings_snapshot JSONB NOT NULL DEFAULT '{}',
	    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
	    error TEXT,
	    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	    completed_at TIMESTAMPTZ,
	    UNIQUE (run_id)
	);

CREATE INDEX IF NOT EXISTS idx_triage_runs_target
	    ON triage_runs(scope_target_id, created_at DESC);

CREATE TABLE IF NOT EXISTS triage_slots (
	    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	    run_id UUID NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
	    vector_id TEXT NOT NULL DEFAULT '',
	    unit_kind TEXT NOT NULL DEFAULT 'slot',
	    slot_key TEXT NOT NULL,
	    kind TEXT NOT NULL DEFAULT '',
	    name TEXT NOT NULL DEFAULT '',
	    field_path TEXT NOT NULL DEFAULT '',
	    segment_index INT NOT NULL DEFAULT -1,
	    observed_value TEXT NOT NULL DEFAULT '',
	    value_origin TEXT NOT NULL DEFAULT '',
	    value_kind TEXT NOT NULL DEFAULT '',
	    wrapper TEXT NOT NULL DEFAULT '',
	    encoder TEXT NOT NULL DEFAULT '',
	    method TEXT NOT NULL DEFAULT '',
	    body_media TEXT NOT NULL DEFAULT '',
	    origin TEXT NOT NULL DEFAULT '',
	    server_reachable BOOLEAN NOT NULL DEFAULT TRUE,
	    impossible_bytes BYTEA NOT NULL DEFAULT ''::BYTEA,
	    decode_depth INT NOT NULL DEFAULT -1,
	    pct_rejected BOOLEAN NOT NULL DEFAULT FALSE,
	    field_limit INT NOT NULL DEFAULT 0,
	    is_credential BOOLEAN NOT NULL DEFAULT FALSE,
	    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	    UNIQUE (run_id, vector_id, slot_key)
	);

CREATE INDEX IF NOT EXISTS idx_triage_slots_run ON triage_slots(run_id, kind);

CREATE INDEX IF NOT EXISTS idx_triage_slots_vector ON triage_slots(vector_id);

CREATE TABLE IF NOT EXISTS triage_coverage (
	    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	    run_id UUID NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
	    vector_id TEXT NOT NULL DEFAULT '',
	    slot_key TEXT NOT NULL,
	    class_id SMALLINT NOT NULL,
	    class_name TEXT NOT NULL DEFAULT '',
	    reach TEXT NOT NULL DEFAULT '',
	    reach_reason TEXT NOT NULL DEFAULT '',
	    planned_probes INT NOT NULL DEFAULT 0,
	    sent_probes INT NOT NULL DEFAULT 0,
	    skipped_probes JSONB NOT NULL DEFAULT '[]',
	    ran BOOLEAN NOT NULL DEFAULT FALSE,
	    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	    UNIQUE (run_id, vector_id, slot_key, class_id),
	    CONSTRAINT triage_coverage_ran_needs_a_probe
	        CHECK (ran = FALSE OR sent_probes > 0),
	    CONSTRAINT triage_coverage_never_needs_a_reason
	        CHECK (reach <> 'never' OR btrim(reach_reason) <> '')
	);

CREATE INDEX IF NOT EXISTS idx_triage_coverage_run ON triage_coverage(run_id, ran, class_id);

CREATE INDEX IF NOT EXISTS idx_triage_coverage_unit ON triage_coverage(run_id, vector_id, slot_key);

CREATE TABLE IF NOT EXISTS triage_verdicts (
	    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	    run_id UUID NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
	    vector_id TEXT NOT NULL DEFAULT '',
	    slot_key TEXT NOT NULL,
	    class_id SMALLINT NOT NULL,
	    class_name TEXT NOT NULL DEFAULT '',
	    arm TEXT NOT NULL DEFAULT '',
	    state TEXT NOT NULL,
	    state_kind TEXT NOT NULL,
	    is_unknown BOOLEAN NOT NULL,
	    reason TEXT NOT NULL DEFAULT '',
	    grade TEXT NOT NULL DEFAULT '',
	    oracle TEXT NOT NULL DEFAULT '',
	    ordinals BIGINT[] NOT NULL DEFAULT '{}',
	    untested JSONB NOT NULL DEFAULT '[]',
	    annotations JSONB NOT NULL DEFAULT '{}',
	    label JSONB NOT NULL DEFAULT '{}',
	    provenance TEXT NOT NULL DEFAULT '',
	    provenance_detail TEXT NOT NULL DEFAULT '',
	    delta_checked BOOLEAN NOT NULL DEFAULT FALSE,
	    evidence_ordinal BIGINT NOT NULL DEFAULT 0,
	    evidence_obs_id TEXT NOT NULL DEFAULT '',
	    evidence_matched BYTEA NOT NULL DEFAULT ''::BYTEA,
	    evidence_offset INT NOT NULL DEFAULT -1,
	    evidence_length INT NOT NULL DEFAULT 0,
	    evidence_phrase TEXT NOT NULL DEFAULT '',
	    evidence_marker_form TEXT NOT NULL DEFAULT '',
	    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	    UNIQUE (run_id, vector_id, slot_key, class_id, arm),
	    CONSTRAINT triage_verdicts_clean_needs_a_probe_record
	        CHECK (state <> 'clean' OR COALESCE(array_length(ordinals, 1), 0) > 0),
	    CONSTRAINT triage_verdicts_unknown_needs_a_reason
	        CHECK (is_unknown = FALSE OR btrim(reason) <> ''),
	    CONSTRAINT triage_verdicts_unknown_carries_no_grade
	        CHECK (is_unknown = FALSE OR grade = ''),
	    CONSTRAINT triage_verdicts_unknown_matches_its_kind
	        CHECK (is_unknown = (state_kind IN ('unknown', 'structural'))),
	    CONSTRAINT triage_verdicts_positive_names_its_source
	        CHECK (state_kind <> 'positive' OR btrim(provenance) <> '')
	);

CREATE INDEX IF NOT EXISTS idx_triage_verdicts_run ON triage_verdicts(run_id, is_unknown, state);

CREATE INDEX IF NOT EXISTS idx_triage_verdicts_class ON triage_verdicts(run_id, class_id, state);

CREATE INDEX IF NOT EXISTS idx_triage_verdicts_vector ON triage_verdicts(vector_id, class_id);

CREATE TABLE IF NOT EXISTS triage_fidelity (
	    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	    run_id UUID NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
	    ordinal BIGINT NOT NULL,
	    attempt INT NOT NULL DEFAULT 1,
	    class_id SMALLINT NOT NULL,
	    class_name TEXT NOT NULL DEFAULT '',
	    probe_id TEXT NOT NULL DEFAULT '',
	    vector_id TEXT NOT NULL DEFAULT '',
	    slot_key TEXT NOT NULL DEFAULT '',
	    obs_id TEXT NOT NULL DEFAULT '',
	    obs_kind TEXT NOT NULL DEFAULT '',
	    marker TEXT NOT NULL DEFAULT '',
	    marker_integrity TEXT NOT NULL DEFAULT '',
	    container_name TEXT NOT NULL DEFAULT '',
	    encoder_chain TEXT[] NOT NULL DEFAULT '{}',
	    encoder_version TEXT NOT NULL DEFAULT '',
	    logical BYTEA NOT NULL DEFAULT ''::BYTEA,
	    wire BYTEA NOT NULL DEFAULT ''::BYTEA,
	    container BYTEA NOT NULL DEFAULT ''::BYTEA,
	    logical_len INT NOT NULL DEFAULT 0,
	    wire_len INT NOT NULL DEFAULT 0,
	    container_len INT NOT NULL DEFAULT 0,
	    survived TEXT NOT NULL DEFAULT '',
	    altered_by TEXT NOT NULL DEFAULT '',
	    transport_err TEXT NOT NULL DEFAULT '',
	    transport_msg TEXT NOT NULL DEFAULT '',
	    http_status INT NOT NULL DEFAULT -1,
	    delivered BOOLEAN NOT NULL DEFAULT FALSE,
	    sent_at TIMESTAMPTZ,
	    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	    UNIQUE (run_id, ordinal, attempt),
	    CONSTRAINT triage_fidelity_ordinal_is_in_its_own_stripe
	        CHECK ((class_id = 0 AND ordinal = 0) OR (ordinal % 64) = class_id),
	    CONSTRAINT triage_fidelity_delivered_has_no_transport_error
	        CHECK (delivered = FALSE OR transport_err = '')
	);

CREATE INDEX IF NOT EXISTS idx_triage_fidelity_run ON triage_fidelity(run_id, ordinal);

CREATE INDEX IF NOT EXISTS idx_triage_fidelity_unit ON triage_fidelity(run_id, vector_id, slot_key);

CREATE INDEX IF NOT EXISTS idx_triage_fidelity_not_proven
	    ON triage_fidelity(run_id, class_id)
	    WHERE survived NOT IN ('intact', 'encoded');

CREATE TABLE IF NOT EXISTS triage_bodies (
	    run_id UUID NOT NULL REFERENCES triage_runs(id) ON DELETE CASCADE,
	    body_sha256 BYTEA NOT NULL,
	    body BYTEA NOT NULL,
	    body_len INT NOT NULL,
	    truncated BOOLEAN NOT NULL DEFAULT FALSE,
	    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	    PRIMARY KEY (run_id, body_sha256),
	    CONSTRAINT triage_bodies_len_is_the_stored_length
	        CHECK (body_len = octet_length(body)),
	    CONSTRAINT triage_bodies_key_is_a_sha256
	        CHECK (octet_length(body_sha256) = 32)
	);

ALTER TABLE triage_fidelity ADD COLUMN IF NOT EXISTS body_sha256 BYTEA NOT NULL DEFAULT ''::BYTEA;

ALTER TABLE triage_fidelity ADD COLUMN IF NOT EXISTS body_state TEXT NOT NULL DEFAULT '';

ALTER TABLE triage_fidelity ADD COLUMN IF NOT EXISTS body_len INT NOT NULL DEFAULT -1;

ALTER TABLE triage_fidelity ADD COLUMN IF NOT EXISTS resp_content_type TEXT NOT NULL DEFAULT '';

ALTER TABLE triage_fidelity ADD COLUMN IF NOT EXISTS resp_headers JSONB NOT NULL DEFAULT '[]';

DO $$
	BEGIN
	    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'triage_fidelity_stored_body_names_its_key') THEN
	        ALTER TABLE triage_fidelity ADD CONSTRAINT triage_fidelity_stored_body_names_its_key
	            CHECK (body_state <> 'stored' OR octet_length(body_sha256) = 32);
	    END IF;
	END $$;

CREATE INDEX IF NOT EXISTS idx_triage_fidelity_body
	    ON triage_fidelity(run_id, body_sha256)
	    WHERE body_state = 'stored';

ALTER TABLE triage_coverage ADD COLUMN IF NOT EXISTS eligible BOOLEAN NOT NULL DEFAULT TRUE;

-- ============================================================================
-- Auth & session additive schema (server/utils/authSessionSchema.go)
-- ============================================================================

ALTER TABLE auth_flow_steps ADD COLUMN IF NOT EXISTS extractions JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE auth_flow_steps ADD COLUMN IF NOT EXISTS interaction JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_auth_flows_scope_target ON auth_flows(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_auth_flow_steps_flow ON auth_flow_steps(auth_flow_id);

DO $$
	 BEGIN
	   IF NOT EXISTS (
	     SELECT 1 FROM auth_flow_steps a
	     JOIN auth_flow_steps b ON a.auth_flow_id = b.auth_flow_id
	       AND a.step_order = b.step_order AND a.id <> b.id
	   ) THEN
	     CREATE UNIQUE INDEX IF NOT EXISTS idx_auth_flow_steps_order
	       ON auth_flow_steps(auth_flow_id, step_order);
	   END IF;
	 END $$;

DO $$
BEGIN
	IF EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'auth_flows_category_check'
		  AND conrelid = 'auth_flows'::regclass
	) THEN
		IF NOT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conname = 'auth_flows_category_check'
			  AND conrelid = 'auth_flows'::regclass
			  AND pg_get_constraintdef(oid) LIKE '%''magic_link''%'
		) THEN
			ALTER TABLE auth_flows DROP CONSTRAINT auth_flows_category_check;
			ALTER TABLE auth_flows ADD CONSTRAINT auth_flows_category_check CHECK (category IN ('register','login','mfa_otp','magic_link','reset'));
		END IF;
	ELSE
		ALTER TABLE auth_flows ADD CONSTRAINT auth_flows_category_check CHECK (category IN ('register','login','mfa_otp','magic_link','reset'));
	END IF;
END $$;

ALTER TABLE auth_flows
	   ADD COLUMN IF NOT EXISTS source VARCHAR(16) NOT NULL DEFAULT 'manual',
	   ADD COLUMN IF NOT EXISTS recording_id UUID;

ALTER TABLE auth_flows ADD COLUMN IF NOT EXISTS flow_purpose VARCHAR(16) NOT NULL DEFAULT 'creation';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS token_role VARCHAR(16)
	   NOT NULL DEFAULT 'credential';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS auto_refresh BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS keeper_name VARCHAR(128) NOT NULL DEFAULT '';

DO $$
BEGIN
	IF EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'session_tokens_token_role_check'
		  AND conrelid = 'session_tokens'::regclass
	) THEN
		IF NOT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conname = 'session_tokens_token_role_check'
			  AND conrelid = 'session_tokens'::regclass
			  AND pg_get_constraintdef(oid) LIKE '%''refresh''%'
		) THEN
			ALTER TABLE session_tokens DROP CONSTRAINT session_tokens_token_role_check;
			ALTER TABLE session_tokens ADD CONSTRAINT session_tokens_token_role_check CHECK (token_role IN ('credential','companion','refresh'));
		END IF;
	ELSE
		ALTER TABLE session_tokens ADD CONSTRAINT session_tokens_token_role_check CHECK (token_role IN ('credential','companion','refresh'));
	END IF;
END $$;

ALTER TABLE session_tokens
	   ADD COLUMN IF NOT EXISTS refresh_token_id UUID REFERENCES session_tokens(id) ON DELETE SET NULL,
	   ADD COLUMN IF NOT EXISTS refresh_flow_id UUID REFERENCES auth_flows(id) ON DELETE SET NULL,
	   ADD COLUMN IF NOT EXISTS refresh_strategy VARCHAR(24) NOT NULL DEFAULT '',
	   ADD COLUMN IF NOT EXISTS refresh_transport VARCHAR(16) NOT NULL DEFAULT '',
	   ADD COLUMN IF NOT EXISTS refresh_material_key VARCHAR(64) NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_session_tokens_refresh_token
	   ON session_tokens(refresh_token_id) WHERE refresh_token_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_session_tokens_target
	   ON session_tokens(scope_target_id, is_active);

CREATE INDEX IF NOT EXISTS idx_session_token_events
	   ON session_token_events(session_token_id, created_at DESC);

CREATE TABLE IF NOT EXISTS session_keepers (
	    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	    scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
	    name TEXT NOT NULL,
	    target_url TEXT NOT NULL DEFAULT '',
	    enabled BOOLEAN NOT NULL DEFAULT TRUE,
	    status VARCHAR(24) NOT NULL DEFAULT 'pending'
	      CHECK (status IN ('pending','seeding','live','logging_in','needs_recapture','stopped','error')),
	    cadence_seconds INTEGER NOT NULL DEFAULT 600,
	    last_reload_at TIMESTAMP,
	    last_harvest_at TIMESTAMP,
	    consecutive_failures INTEGER NOT NULL DEFAULT 0,
	    last_error TEXT NOT NULL DEFAULT '',
	    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
	    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
	    UNIQUE (scope_target_id, name)
	);

CREATE INDEX IF NOT EXISTS idx_session_keepers_target ON session_keepers(scope_target_id);

CREATE TABLE IF NOT EXISTS framework_secrets (
	    key_name TEXT PRIMARY KEY,
	    key_material BYTEA NOT NULL,
	    created_at TIMESTAMP NOT NULL DEFAULT NOW()
	);

ALTER TABLE session_keepers
	   ADD COLUMN IF NOT EXISTS auto_login_enabled BOOLEAN NOT NULL DEFAULT FALSE,
	   ADD COLUMN IF NOT EXISTS login_url TEXT NOT NULL DEFAULT '',
	   ADD COLUMN IF NOT EXISTS login_config JSONB NOT NULL DEFAULT '{}'::jsonb,
	   ADD COLUMN IF NOT EXISTS login_username TEXT NOT NULL DEFAULT '',
	   ADD COLUMN IF NOT EXISTS login_password_enc BYTEA,
	   ADD COLUMN IF NOT EXISTS consecutive_login_failures INTEGER NOT NULL DEFAULT 0,
	   ADD COLUMN IF NOT EXISTS last_login_attempt_at TIMESTAMP;

DO $$
BEGIN
	IF EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'session_keepers_status_check'
		  AND conrelid = 'session_keepers'::regclass
	) THEN
		IF NOT EXISTS (
			SELECT 1 FROM pg_constraint
			WHERE conname = 'session_keepers_status_check'
			  AND conrelid = 'session_keepers'::regclass
			  AND pg_get_constraintdef(oid) LIKE '%''needs_recapture''%'
		) THEN
			ALTER TABLE session_keepers DROP CONSTRAINT session_keepers_status_check;
			ALTER TABLE session_keepers ADD CONSTRAINT session_keepers_status_check CHECK (status IN ('pending','seeding','live','logging_in','needs_recapture','stopped','error'));
		END IF;
	ELSE
		ALTER TABLE session_keepers ADD CONSTRAINT session_keepers_status_check CHECK (status IN ('pending','seeding','live','logging_in','needs_recapture','stopped','error'));
	END IF;
END $$;

-- ============================================================================
-- Session token profile schema (server/utils/sessionTokenProfile.go)
-- ============================================================================

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS credential_kind VARCHAR(32) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS kind_evidence TEXT DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS ttl_seconds BIGINT;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS ttl_provenance VARCHAR(16) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS ttl_evidence TEXT DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS ttl_floor_seconds BIGINT;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS ttl_floor_provenance VARCHAR(16) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS ttl_floor_evidence TEXT DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS observed_samples INTEGER;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS observed_requests INTEGER;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS observed_evidence TEXT DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS rotation_interval_seconds BIGINT;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS measured_expires_at TIMESTAMP;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS expiry_provenance VARCHAR(16) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS expiry_style VARCHAR(16) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS expiry_evidence TEXT DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS issued_at TIMESTAMP;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS issued_at_source VARCHAR(32) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS refresh_status VARCHAR(24) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS refresh_mechanism VARCHAR(32) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS refresh_mint_host TEXT DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS refresh_mint_in_scope BOOLEAN;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS refresh_detail TEXT DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS refresh_proven_at TIMESTAMP;

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS value_fingerprint VARCHAR(16) DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS profile_warnings TEXT DEFAULT '';

ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS profiled_at TIMESTAMP;

-- ============================================================================
-- Request flow builder schema (server/utils/requestFlowBuilder.go)
-- ============================================================================

CREATE TABLE IF NOT EXISTS request_flows (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		name TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		-- Fallback origin for a step with no Host header. resolveBaseURL treats a step's own Host
		-- header as authoritative, so this is not an override: a flow that crosses hosts still works.
		base_url TEXT NOT NULL DEFAULT '',
		-- How the flow was made: blank, detected_flow, or captures. Kept because "why does this flow
		-- have eleven steps I do not recognise" is a question the operator will ask.
		source VARCHAR(24) NOT NULL DEFAULT 'blank',
		-- The derived flow id this was seeded from. TEXT and not a foreign key on purpose: a detected
		-- flow is computed on every request and has no row to point at, and re-segmentation can retire
		-- the id entirely (see the flow_not_found path in replayRequestFlows.go). It is provenance,
		-- not a join.
		seeded_from_flow_id TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);

CREATE TABLE IF NOT EXISTS request_flow_steps (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		request_flow_id UUID NOT NULL REFERENCES request_flows(id) ON DELETE CASCADE,
		step_order INTEGER NOT NULL,
		name TEXT NOT NULL DEFAULT '',
		-- The full request, byte for byte, as the operator may edit it.
		raw_request TEXT NOT NULL,
		-- Which capture these bytes came from, NULL when typed by hand. Provenance again: an edited
		-- step and the recording it started as are different things and the operator should be able
		-- to tell them apart.
		source_capture_id UUID,
		-- A disabled step keeps its place and is skipped on replay. Deleting to prune, as with
		-- auth_recorded_requests.included, would destroy the sequence, and the sequence is the flow.
		-- This is the operator's own switch and nothing derives it from the verb.
		enabled BOOLEAN NOT NULL DEFAULT TRUE,
		-- Same shape and same code path as auth_flow_steps.extractions: {{af:NAME}} carried forward.
		extractions JSONB NOT NULL DEFAULT '[]'::jsonb,
		-- An ORDERED list of {when, then, target, message}, evaluated against the response this step
		-- produced. See flowConditions.go. JSONB and not its own table for the same reason extractions
		-- is: the list is only ever read and written whole, with the step, and its ORDER is part of its
		-- meaning (first match wins), which a row set would have to re-impose with another order column.
		conditions JSONB NOT NULL DEFAULT '[]'::jsonb,
		response_status INTEGER,
		response_headers JSONB,
		response_body TEXT,
		response_time_ms FLOAT,
		error TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);

CREATE UNIQUE INDEX IF NOT EXISTS uq_request_flow_steps_order
	   ON request_flow_steps(request_flow_id, step_order);

CREATE INDEX IF NOT EXISTS idx_request_flows_target
	   ON request_flows(scope_target_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_request_flow_steps_flow
	   ON request_flow_steps(request_flow_id, step_order);

ALTER TABLE request_flow_steps
	   ADD COLUMN IF NOT EXISTS conditions JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE TABLE IF NOT EXISTS request_flow_runs (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		request_flow_id UUID NOT NULL REFERENCES request_flows(id) ON DELETE CASCADE,
		started_at TIMESTAMP NOT NULL DEFAULT NOW(),
		finished_at TIMESTAMP,
		-- completed | stopped | failed | capped
		outcome VARCHAR(16) NOT NULL DEFAULT 'completed',
		-- Which cap or condition ended it, machine readable; see the FlowStop constants.
		stop_reason VARCHAR(40) NOT NULL DEFAULT '',
		-- The same thing in the operator's words. Never empty on a capped run: "flow ended" with no
		-- reason is how somebody concludes the target is broken when it was their own flow.
		stop_detail TEXT NOT NULL DEFAULT '',
		-- Executions, not steps. A 4-step flow that looped is 4 definitions and this many executions.
		executions INTEGER NOT NULL DEFAULT 0,
		requests_sent INTEGER NOT NULL DEFAULT 0,
		caps JSONB NOT NULL DEFAULT '{}'::jsonb,
		warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
		trace JSONB NOT NULL DEFAULT '[]'::jsonb
	);

CREATE INDEX IF NOT EXISTS idx_request_flow_runs_flow
	   ON request_flow_runs(request_flow_id, started_at DESC);

-- ============================================================================
-- Detected flow names schema (server/utils/detectedFlowNames.go)
-- ============================================================================

CREATE TABLE IF NOT EXISTS detected_flow_names (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		-- <session>~<tab>~<root capture>, as produced by EncodeFlowID. Not a foreign key: a detected
		-- flow is computed per request and has no row to point at.
		flow_id TEXT NOT NULL UNIQUE,
		name TEXT NOT NULL,
		-- Rendered in the detail column beside the graph and the editor, so it has room to be prose.
		-- A name answers "which flow is this", a description answers "and what does it do", and
		-- cramming the second into the first produces names nobody can scan.
		description TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);

CREATE INDEX IF NOT EXISTS idx_detected_flow_names_target
		ON detected_flow_names(scope_target_id);

-- ============================================================================
-- Replay request versions schema (server/utils/replayRequestVersions.go)
-- ============================================================================

CREATE TABLE IF NOT EXISTS replay_request_versions (
		id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		capture_id UUID REFERENCES manual_crawl_captures(id) ON DELETE SET NULL,
		parent_version_id UUID REFERENCES replay_request_versions(id) ON DELETE SET NULL,
		label TEXT NOT NULL DEFAULT '',
		raw_request TEXT NOT NULL,
		base_url TEXT NOT NULL DEFAULT '',
		is_original BOOLEAN NOT NULL DEFAULT FALSE,
		created_at TIMESTAMP NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMP NOT NULL DEFAULT NOW()
	);

ALTER TABLE replay_request_versions
	   ADD COLUMN IF NOT EXISTS label_auto BOOLEAN NOT NULL DEFAULT TRUE;

CREATE INDEX IF NOT EXISTS idx_replay_request_versions_target
	   ON replay_request_versions(scope_target_id);

CREATE INDEX IF NOT EXISTS idx_replay_request_versions_capture
	   ON replay_request_versions(scope_target_id, capture_id);

CREATE INDEX IF NOT EXISTS idx_replay_request_versions_parent
	   ON replay_request_versions(parent_version_id);

CREATE UNIQUE INDEX IF NOT EXISTS idx_replay_request_versions_one_original
	   ON replay_request_versions(scope_target_id, capture_id) WHERE is_original;

-- ============================================================================
-- Replay variant metadata schema (server/utils/replayVariantMeta.go)
-- ============================================================================

CREATE TABLE IF NOT EXISTS replay_variant_meta (
		scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
		method TEXT NOT NULL,
		host TEXT NOT NULL,
		path TEXT NOT NULL,
		request_sig TEXT NOT NULL,
		response_sig TEXT NOT NULL,
		name TEXT NOT NULL DEFAULT '',
		is_primary BOOLEAN NOT NULL DEFAULT FALSE,
		updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
		PRIMARY KEY (scope_target_id, method, host, path, request_sig, response_sig)
	);

CREATE INDEX IF NOT EXISTS idx_replay_variant_meta_endpoint
	   ON replay_variant_meta (scope_target_id, method, host, path);

CREATE UNIQUE INDEX IF NOT EXISTS idx_replay_variant_meta_one_primary
	   ON replay_variant_meta (scope_target_id, method, host, path) WHERE is_primary;

ALTER TABLE replay_variant_meta ADD COLUMN IF NOT EXISTS hidden BOOLEAN NOT NULL DEFAULT FALSE;

-- ============================================================================
-- Feature tables previously created via sync.Once (session_refresh_runs, flow_detection_config)
-- and the 4 previously lazy-only tables (ctl_company_scans, flow_threat_links,
-- metabigor_asn_data, metabigor_ip_intelligence)
-- ============================================================================

CREATE TABLE IF NOT EXISTS session_refresh_runs (
	id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	token_id UUID NOT NULL REFERENCES session_tokens(id) ON DELETE CASCADE,
	scope_target_id UUID NOT NULL,
	auth_flow_id UUID,
	status VARCHAR(24) NOT NULL DEFAULT 'running',
	completed_steps INTEGER NOT NULL DEFAULT 0,
	input_request JSONB,
	provided JSONB NOT NULL DEFAULT '{}'::jsonb,
	outcome_status VARCHAR(32) NOT NULL DEFAULT '',
	outcome_detail TEXT NOT NULL DEFAULT '',
	new_value_set BOOLEAN NOT NULL DEFAULT FALSE,
	captured JSONB NOT NULL DEFAULT '{}'::jsonb,
	set_cookies JSONB NOT NULL DEFAULT '[]'::jsonb,
	bodies JSONB NOT NULL DEFAULT '[]'::jsonb,
	created_at TIMESTAMP NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

ALTER TABLE session_refresh_runs ADD COLUMN IF NOT EXISTS captured JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE session_refresh_runs ADD COLUMN IF NOT EXISTS set_cookies JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE session_refresh_runs ADD COLUMN IF NOT EXISTS bodies JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX IF NOT EXISTS idx_session_refresh_runs_token
	ON session_refresh_runs(token_id, created_at DESC);

CREATE TABLE IF NOT EXISTS flow_detection_config (
	scope_target_id UUID PRIMARY KEY REFERENCES scope_targets(id) ON DELETE CASCADE,
	config JSONB NOT NULL,
	updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ctl_company_scans (
	id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	scan_id UUID NOT NULL UNIQUE,
	company_name TEXT NOT NULL,
	status VARCHAR(50) NOT NULL,
	result TEXT,
	error TEXT,
	stdout TEXT,
	stderr TEXT,
	command TEXT,
	execution_time TEXT,
	created_at TIMESTAMP DEFAULT NOW(),
	scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
	auto_scan_session_id UUID REFERENCES auto_scan_sessions(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS flow_threat_links (
	id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
	threat_id UUID NOT NULL REFERENCES threat_model(id) ON DELETE CASCADE,
	flow_id TEXT NOT NULL,
	flow_kind VARCHAR(16) NOT NULL DEFAULT 'detected',
	note TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMP DEFAULT NOW(),
	UNIQUE (threat_id, flow_id)
);

CREATE INDEX IF NOT EXISTS idx_flow_threat_links_threat
	ON flow_threat_links(threat_id);

CREATE INDEX IF NOT EXISTS idx_flow_threat_links_flow
	ON flow_threat_links(scope_target_id, flow_id);

CREATE TABLE IF NOT EXISTS metabigor_asn_data (
	id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	scan_id UUID NOT NULL,
	asn_number VARCHAR(20),
	organization TEXT,
	country VARCHAR(10),
	scan_type VARCHAR(20),
	created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS metabigor_ip_intelligence (
	id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	scan_id UUID NOT NULL,
	ip_address INET,
	asn VARCHAR(20),
	organization TEXT,
	country VARCHAR(10),
	city VARCHAR(100),
	open_ports INTEGER[],
	services TEXT[],
	created_at TIMESTAMP DEFAULT NOW()
);
