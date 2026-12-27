#!/bin/sh
# Idempotent least-privilege PostgreSQL role provisioner for Ars0n Framework v2.
#
# Runs on EVERY stack boot (fresh volume OR existing beta-0.1.2/v2 volume) inside the short-lived
# db-init service using the same digest-pinned postgres:18.6-trixie image as db.
#
# Roles provisioned:
#   - ars0n_app    : Non-superuser owner of database ars0n, schema public, and all non-extension
#                    application objects. Used exclusively by the Go API (server/).
#   - ars0n_mcp_ro : Non-superuser read-only role (default_transaction_read_only = on) with
#                    SELECT granted ONLY on the 60 allowlisted recon/scan/RBAC tables. Has ZERO
#                    access to users, api_tokens, api_keys, ai_api_keys, framework_secrets,
#                    oob_webhook_settings, user_settings, or session credential tables.
set -eu

: "${PGHOST:=db}"
: "${PGPORT:=5432}"
: "${PGUSER:=postgres}"
: "${PGDATABASE:=ars0n}"
: "${DB_APP_PASSWORD:?DB_APP_PASSWORD must be set}"
: "${DB_MCP_RO_PASSWORD:?DB_MCP_RO_PASSWORD must be set}"

echo "[db-init] Provisioning least-privilege PostgreSQL roles (ars0n_app, ars0n_mcp_ro)..."

psql --set=ON_ERROR_STOP=1 \
     -v db_name="$PGDATABASE" \
     -v app_pass="$DB_APP_PASSWORD" \
     -v mcp_pass="$DB_MCP_RO_PASSWORD" <<'SQL'
SELECT CASE
    WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ars0n_app') THEN
        format('ALTER ROLE ars0n_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L', :'app_pass')
    ELSE
        format('CREATE ROLE ars0n_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L', :'app_pass')
END \gexec

SELECT CASE
    WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ars0n_mcp_ro') THEN
        format('ALTER ROLE ars0n_mcp_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L', :'mcp_pass')
    ELSE
        format('CREATE ROLE ars0n_mcp_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L', :'mcp_pass')
END \gexec

ALTER ROLE ars0n_mcp_ro SET default_transaction_read_only = on;
ALTER ROLE ars0n_mcp_ro SET statement_timeout = '30s';

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

SELECT format('ALTER DATABASE %I OWNER TO ars0n_app', :'db_name') \gexec
ALTER SCHEMA public OWNER TO ars0n_app;

SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'db_name') \gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

SELECT format('GRANT ALL PRIVILEGES ON DATABASE %I TO ars0n_app', :'db_name') \gexec
GRANT ALL PRIVILEGES ON SCHEMA public TO ars0n_app;

-- Transfer ownership of any pre-existing non-extension objects owned by postgres to ars0n_app
-- (PostgreSQL forbids REASSIGN OWNED BY postgres on the bootstrap superuser).
-- Tables/views run first so SERIAL/IDENTITY sequences linked to tables move automatically;
-- standalone sequences still owned by postgres are transferred in the second loop.
DO $$
DECLARE
    obj RECORD;
BEGIN
    FOR obj IN
        SELECT c.relname, c.relkind
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_roles r ON r.oid = c.relowner
         WHERE n.nspname = 'public'
           AND r.rolname = 'postgres'
           AND c.relkind IN ('r', 'p', 'v', 'm')
           AND NOT EXISTS (
               SELECT 1 FROM pg_depend d
                WHERE d.objid = c.oid AND d.deptype = 'e'
           )
    LOOP
        IF obj.relkind IN ('r', 'p') THEN
            EXECUTE format('ALTER TABLE public.%I OWNER TO ars0n_app', obj.relname);
        ELSIF obj.relkind = 'v' THEN
            EXECUTE format('ALTER VIEW public.%I OWNER TO ars0n_app', obj.relname);
        ELSIF obj.relkind = 'm' THEN
            EXECUTE format('ALTER MATERIALIZED VIEW public.%I OWNER TO ars0n_app', obj.relname);
        END IF;
    END LOOP;

    FOR obj IN
        SELECT c.relname
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_roles r ON r.oid = c.relowner
         WHERE n.nspname = 'public'
           AND r.rolname = 'postgres'
           AND c.relkind = 'S'
           AND NOT EXISTS (
               SELECT 1 FROM pg_depend d
                WHERE d.objid = c.oid AND d.deptype IN ('e', 'a', 'i')
           )
    LOOP
        EXECUTE format('ALTER SEQUENCE public.%I OWNER TO ars0n_app', obj.relname);
    END LOOP;

    FOR obj IN
        SELECT p.oid::regprocedure AS sig
          FROM pg_proc p
          JOIN pg_namespace n ON n.oid = p.pronamespace
          JOIN pg_roles r ON r.oid = p.proowner
         WHERE n.nspname = 'public'
           AND r.rolname = 'postgres'
           AND NOT EXISTS (
               SELECT 1 FROM pg_depend d
                WHERE d.objid = p.oid AND d.deptype = 'e'
           )
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO ars0n_app', obj.sig);
    END LOOP;
END
$$;

SELECT format('GRANT CONNECT ON DATABASE %I TO ars0n_mcp_ro', :'db_name') \gexec
GRANT USAGE ON SCHEMA public TO ars0n_mcp_ro;
REVOKE CREATE ON SCHEMA public FROM ars0n_mcp_ro;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ars0n_mcp_ro;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM ars0n_mcp_ro;

DO $$
DECLARE
    tbl TEXT;
    allowed_tables TEXT[] := ARRAY[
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
        'vector_scans',
        'endpoint_scan_runs',
        'mcp_server_config'
    ];
BEGIN
    FOREACH tbl IN ARRAY allowed_tables LOOP
        IF to_regclass('public.' || quote_ident(tbl)) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT ON TABLE public.%I TO ars0n_mcp_ro', tbl);
        END IF;
    END LOOP;
END
$$;
SQL

echo "[db-init] Least-privilege roles provisioned successfully."
