-- The start of the newest Metadata run that a server did not answer. NULL when it answered.
ALTER TABLE target_urls ADD COLUMN IF NOT EXISTS metadata_missed_at TIMESTAMPTZ;

-- Runs before this version did not say so. A server that the newest run touched and whose identity is older
-- than that run did not answer it. The run counts only when another server did answer, because the step that
-- reads identities can be switched off.
WITH newest AS (
    SELECT DISTINCT ON (scope_target_id) scan_id, scope_target_id, created_at, config, total_urls
      FROM metadata_scans WHERE status = 'success' ORDER BY scope_target_id, created_at DESC
), seen AS (
    SELECT n.scan_id, n.created_at::timestamptz AS started, n.total_urls, u.id,
           CASE WHEN u.identity->>'checked_at' ~ '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d' THEN (u.identity->>'checked_at')::timestamptz END AS checked
      FROM newest n JOIN target_urls u ON u.scope_target_id = n.scope_target_id AND u.updated_at >= n.created_at
     WHERE n.config IS NULL
), missed AS (
    UPDATE target_urls SET metadata_missed_at = s.started
      FROM seen s
     WHERE target_urls.id = s.id AND s.checked < s.started
       AND EXISTS (SELECT 1 FROM seen o WHERE o.scan_id = s.scan_id AND o.checked >= o.started)
    RETURNING s.scan_id, s.total_urls
)
UPDATE metadata_scans SET error = m.text
  FROM (SELECT scan_id, count(*) || ' of ' || max(total_urls) || ' web servers did not answer. What you see for them is from before.' AS text
          FROM missed GROUP BY scan_id) m
 WHERE metadata_scans.scan_id = m.scan_id AND COALESCE(metadata_scans.error, '') = '';
