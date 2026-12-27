-- 0027_mask_stored_commands.sql
-- Takes headers, cookies and tokens out of the commands that earlier scans stored. New scans mask them
-- before the row is written. A stored command is one line of text, so a value is taken to end at the next
-- flag, at a web address or at the end of the line.

CREATE FUNCTION pg_temp.mask_command(txt TEXT) RETURNS TEXT LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    words CONSTANT TEXT := '[a-z0-9_-]*(?:auth|cookie|token|secret|api-?key|session|csrf|xsrf|passw)[a-z0-9_-]*';
    value CONSTANT TEXT := '(?:(?!\s--?[a-z]|\shttps?://|\s;\s).)+';
BEGIN
    txt := regexp_replace(txt, '(\s(?:-H|--headers?)\s+["'']?' || words || '["'']?\s*[:=]\s*)' || value, '\1[REDACTED]', 'gin');
    txt := regexp_replace(txt, '(^\s*' || words || '\s*:\s*)' || value, '\1[REDACTED]', 'gin');
    txt := regexp_replace(txt, '(\s--?(?:cookies?|auth-cred|token|api-key)\s+)(?!-)' || value, '\1[REDACTED]', 'gin');
    txt := regexp_replace(txt, '(\s-[bc]\s+)(?=[a-z0-9_.-]+=)' || value, '\1[REDACTED]', 'gin');
    txt := regexp_replace(txt, '(\mBearer\s+)[a-z0-9._~+/=-]{12,}', '\1[REDACTED]', 'gin');
    RETURN regexp_replace(txt, '\meyJ[a-z0-9_-]{8,}\.eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}', '[REDACTED]', 'gin');
END
$$;

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOR tbl IN
        SELECT c.table_name FROM information_schema.columns c
        JOIN information_schema.tables t USING (table_schema, table_name)
        WHERE c.table_schema = 'public' AND c.column_name = 'command' AND c.data_type = 'text'
          AND t.table_type = 'BASE TABLE'
    LOOP
        EXECUTE format('UPDATE public.%I SET command = pg_temp.mask_command(command)
            WHERE command IS DISTINCT FROM pg_temp.mask_command(command)', tbl);
    END LOOP;

    -- The crawlers also keep the command of each host.
    FOREACH tbl IN ARRAY ARRAY['katana_url_scans', 'gospider_url_scans'] LOOP
        EXECUTE format('UPDATE public.%I s SET target_results = (
                SELECT jsonb_agg(CASE WHEN r ? ''command''
                    THEN jsonb_set(r, ''{command}'', to_jsonb(pg_temp.mask_command(r->>''command''))) ELSE r END ORDER BY n)
                FROM jsonb_array_elements(s.target_results) WITH ORDINALITY AS e(r, n))
            WHERE jsonb_typeof(s.target_results) = ''array'' AND s.target_results::text LIKE ''%%"command"%%''', tbl);
    END LOOP;

    -- LinkFinder's output starts each input with the command that read it.
    UPDATE linkfinder_url_scans SET stdout = regexp_replace(stdout,
        '^(\$ .*\s-c\s+)(?=[A-Za-z0-9_.-]+=)(?:(?!\s--?[A-Za-z]|\shttps?://).)+', '\1[REDACTED]', 'gn')
    WHERE stdout ~ '^\$ .*\s-c\s+[A-Za-z0-9_.-]+=' OR stdout ~ '\n\$ .*\s-c\s+[A-Za-z0-9_.-]+=';
END
$$;

DROP FUNCTION pg_temp.mask_command(TEXT);
