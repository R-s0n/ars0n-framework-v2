-- Migration 0004: Move target_urls base64 screenshots into a dedicated BYTEA table
-- and replace raw base64 copies in consolidated_attack_surface_assets.screenshot_path with API URLs.

CREATE TABLE IF NOT EXISTS target_url_screenshots (
	target_url_id UUID PRIMARY KEY REFERENCES target_urls(id) ON DELETE CASCADE,
	content_type TEXT NOT NULL DEFAULT 'image/png',
	data BYTEA NOT NULL,
	byte_size INTEGER NOT NULL DEFAULT 0,
	updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

-- Backfill any existing inline base64 screenshots from target_urls.screenshot row-by-row so a single
-- malformed legacy value never aborts the migration. Cleared from target_urls.screenshot after copy.
DO $$
DECLARE
	r RECORD;
	raw_b64 TEXT;
	ctype TEXT;
	decoded BYTEA;
BEGIN
	FOR r IN
		SELECT id, screenshot
		  FROM target_urls
		 WHERE screenshot IS NOT NULL AND screenshot <> ''
	LOOP
		BEGIN
			ctype := 'image/png';
			raw_b64 := r.screenshot;
			IF position('base64,' IN raw_b64) > 0 THEN
				IF raw_b64 ~ '^data:[^;]+;base64,' THEN
					ctype := substring(raw_b64 FROM '^data:([^;]+);base64,');
				END IF;
				raw_b64 := substring(raw_b64 FROM position('base64,' IN raw_b64) + 7);
			END IF;
			decoded := decode(regexp_replace(raw_b64, '\s+', '', 'g'), 'base64');
			IF length(decoded) > 0 THEN
				INSERT INTO target_url_screenshots (target_url_id, content_type, data, byte_size, updated_at)
				VALUES (r.id, ctype, decoded, octet_length(decoded), NOW())
				ON CONFLICT (target_url_id) DO NOTHING;
				UPDATE target_urls SET screenshot = NULL WHERE id = r.id;
			END IF;
		EXCEPTION WHEN OTHERS THEN
			-- Keep malformed legacy row untouched so no data is silently lost.
			NULL;
		END;
	END LOOP;
END $$;

-- Replace duplicated raw base64 blobs in consolidated_attack_surface_assets.screenshot_path
-- with the lazy-load screenshot endpoint URL (or NULL if no matching target_url exists).
UPDATE consolidated_attack_surface_assets casa
   SET screenshot_path = (
       SELECT '/api/target-urls/' || tu.id::text || '/screenshot'
         FROM target_urls tu
        WHERE tu.scope_target_id = casa.scope_target_id
          AND tu.url = casa.url
        LIMIT 1
   )
 WHERE casa.screenshot_path IS NOT NULL
   AND casa.screenshot_path <> ''
   AND casa.screenshot_path NOT LIKE '/%'
   AND casa.screenshot_path NOT LIKE 'http://%'
   AND casa.screenshot_path NOT LIKE 'https://%'
   AND length(casa.screenshot_path) > 256;
