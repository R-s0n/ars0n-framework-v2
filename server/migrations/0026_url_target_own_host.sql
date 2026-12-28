-- 0026_url_target_own_host.sql

-- A URL target covers its own host, the hosts the user opened while recording and the hosts they allowed.
-- Before, it covered its whole domain. whole_domain brings that back for one target.
ALTER TABLE scope_targets ADD COLUMN IF NOT EXISTS whole_domain BOOLEAN NOT NULL DEFAULT FALSE;

-- A page the user opened, as opposed to an image, a script, a frame or a request that a page made.
ALTER TABLE manual_crawl_captures ADD COLUMN IF NOT EXISTS page_opened BOOLEAN NOT NULL DEFAULT FALSE;

-- The same test the server applies to a new recording (isOpenedPage).
UPDATE manual_crawl_captures
SET page_opened = TRUE
WHERE capture_source <> 'active'
  AND status_code >= 200 AND status_code NOT IN (301, 302, 303, 307, 308)
  AND COALESCE(headers ->> 'sec-purpose', '') = ''
  AND (resource_type = 'main_frame'
       OR (resource_type = 'document' AND lower(headers ->> 'sec-fetch-dest') = 'document'));

-- Every request a tool sends asks which hosts were opened.
CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_opened_hosts
    ON manual_crawl_captures (scope_target_id, capture_host(url)) WHERE page_opened;
