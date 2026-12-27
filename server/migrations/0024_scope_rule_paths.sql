-- 0024_scope_rule_paths.sql

-- A scope rule can be limited to one path and what is below it. The kind 'any' stands for every host of
-- the target, for rules such as !/logout.
ALTER TABLE scope_rules ADD COLUMN IF NOT EXISTS path TEXT NOT NULL DEFAULT '';
ALTER TABLE scope_rules DROP CONSTRAINT IF EXISTS scope_rules_kind_check;
ALTER TABLE scope_rules ADD CONSTRAINT scope_rules_kind_check
    CHECK (kind IN ('host','subtree','subdomains','contains','regex','any'));

-- Active flow detection stored the whole address where every other capture has the path.
UPDATE manual_crawl_captures
SET endpoint = COALESCE(NULLIF(regexp_replace(endpoint, '^[a-z]+://[^/?#]*([^?#]*).*$', '\1', 'i'), ''), '/')
WHERE capture_source = 'active' AND endpoint ~* '^[a-z]+://';
