-- 0006_least_privilege_grants.sql
-- Enforces fail-closed PostgreSQL table grants for the read-only MCP role (ars0n_mcp_ro).
--
-- On fresh volumes, db-init runs before migrations 0001..0005 create application tables, so this
-- migration applies the exact 60-table SELECT allowlist once tables exist. On standalone test DBs
-- where ars0n_mcp_ro has not been created, this block is a clean no-op.
--
-- Zero grants are given on auth, secret, session-credential, or operator configuration tables:
-- users, auth_sessions, webauthn_credentials, invite_tokens, api_tokens, extension_pair_codes,
-- user_preferences, security_audit_log, api_keys, ai_api_keys, oob_webhook_settings,
-- framework_secrets, user_settings, session_tokens, session_keepers, session_refresh_runs, etc.

DO $$
DECLARE
    tbl TEXT;
    allowed_tables TEXT[] := ARRAY[
        -- Core / asset / RBAC read-only tables (17)
        'scope_targets',
        'scope_target_members',
        'auto_scan_sessions',
        'target_urls',
        'target_url_screenshots',
        'live_web_servers',
        'discovered_live_ips',
        'dns_records',
        'consolidated_subdomains',
        'consolidated_company_domains',
        'consolidated_network_ranges',
        'consolidated_attack_surface_assets',
        'discovered_endpoints',
        'consolidated_url_endpoints',
        'consolidated_url_parameters',
        'parameter_enumeration_results',
        'attack_vectors',
        -- Wildcard workflow scan tables (16)
        'amass_scans',
        'subfinder_scans',
        'sublist3r_scans',
        'assetfinder_scans',
        'gau_scans',
        'ctl_scans',
        'gospider_scans',
        'subdomainizer_scans',
        'shuffledns_scans',
        'shufflednscustom_scans',
        'cewl_scans',
        'httpx_scans',
        'metadata_scans',
        'nuclei_screenshots',
        'nuclei_scans',
        'investigate_scans',
        -- Company workflow scan tables (13)
        'amass_intel_scans',
        'metabigor_company_scans',
        'securitytrails_company_scans',
        'censys_company_scans',
        'shodan_company_scans',
        'github_recon_scans',
        'cloud_enum_scans',
        'ctl_company_scans',
        'amass_enum_company_scans',
        'dnsx_company_scans',
        'katana_company_scans',
        'ip_port_scans',
        'company_metadata_scans',
        -- URL workflow scan tables (14)
        'katana_url_scans',
        'linkfinder_url_scans',
        'waybackurls_scans',
        'gau_url_scans',
        'gospider_url_scans',
        'ffuf_url_scans',
        'endpoint_consolidation_runs',
        'endpoint_validation_scans',
        'endpoint_investigation_scans',
        'fuzz_runs',
        'arjun_scans',
        'x8_scans',
        'waf_probe_scans',
        'vector_scans'
    ];
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ars0n_mcp_ro') THEN
        RETURN;
    END IF;

    EXECUTE 'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ars0n_mcp_ro';
    EXECUTE 'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM ars0n_mcp_ro';
    EXECUTE 'GRANT USAGE ON SCHEMA public TO ars0n_mcp_ro';

    FOREACH tbl IN ARRAY allowed_tables LOOP
        IF to_regclass('public.' || quote_ident(tbl)) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT ON TABLE public.%I TO ars0n_mcp_ro', tbl);
        END IF;
    END LOOP;
END
$$;
