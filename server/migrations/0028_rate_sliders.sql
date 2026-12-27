-- 0028_rate_sliders.sql
-- Sliders for Nuclei, Katana and FFUF in Settings > Rate limits.
ALTER TABLE user_settings
    ADD COLUMN IF NOT EXISTS nuclei_rate_limit INTEGER NOT NULL DEFAULT 150,
    ADD COLUMN IF NOT EXISTS katana_rate_limit INTEGER NOT NULL DEFAULT 150,
    ADD COLUMN IF NOT EXISTS ffuf_rate_limit INTEGER NOT NULL DEFAULT 0;

-- The first values of these two were shown but never used. 0 leaves Subfinder to its own limits, and 5 is how
-- many pages a screenshot run opens at once.
ALTER TABLE user_settings
    ALTER COLUMN subfinder_rate_limit SET DEFAULT 0,
    ALTER COLUMN nuclei_screenshot_rate_limit SET DEFAULT 5;
UPDATE user_settings SET subfinder_rate_limit = 0 WHERE subfinder_rate_limit = 20;
UPDATE user_settings SET nuclei_screenshot_rate_limit = 5 WHERE nuclei_screenshot_rate_limit = 20;

-- The windows of httpx and Nuclei stored their default rate of 150 with every other change. A stored rate now
-- wins over the rate of the target, so a rate that nobody chose has to go.
UPDATE httpx_configs SET config = config - 'rateLimit' WHERE config->>'rateLimit' = '150';
UPDATE nuclei_configs SET advanced_config = advanced_config - 'rate_limit' WHERE advanced_config->>'rate_limit' = '150';
