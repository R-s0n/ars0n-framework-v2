-- 0018_mcp_reads_its_settings.sql
-- Lets the read-only MCP role read its own settings and the endpoint scan runs. Neither table holds a
-- secret. docker/db/provision-roles.sh grants the same two on every start after this one.

DO $$
DECLARE
    tbl TEXT;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ars0n_mcp_ro') THEN
        RETURN;
    END IF;

    FOREACH tbl IN ARRAY ARRAY['mcp_server_config', 'endpoint_scan_runs'] LOOP
        IF to_regclass('public.' || quote_ident(tbl)) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT ON TABLE public.%I TO ars0n_mcp_ro', tbl);
        END IF;
    END LOOP;
END
$$;
