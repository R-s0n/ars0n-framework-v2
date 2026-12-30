-- Who a found server is, what makes it worth testing, and the other addresses of a URL target.

ALTER TABLE target_urls ADD COLUMN IF NOT EXISTS identity JSONB;
ALTER TABLE target_urls ADD COLUMN IF NOT EXISTS clues JSONB;

ALTER TABLE scope_targets ADD COLUMN IF NOT EXISTS other_hosts TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE scope_targets ADD COLUMN IF NOT EXISTS ask_for_host TEXT NOT NULL DEFAULT '';
ALTER TABLE scope_targets ADD COLUMN IF NOT EXISTS sign_in_host TEXT NOT NULL DEFAULT '';
