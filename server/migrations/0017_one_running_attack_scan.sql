-- 0017_one_running_attack_scan.sql: one run of an attack tool at a time on each target.
-- The index decides which of two starts wins. No scan survives a restart of the api, so an older
-- duplicate that is still marked running has nothing behind it and is closed first.

UPDATE vector_scans old
SET status = 'error',
    completed_at = COALESCE(old.completed_at, NOW()),
    error = COALESCE(NULLIF(old.error, ''), 'UNTESTED: this scan was interrupted by a server restart, so '
        || 'the vectors it had not reached were never sent. Their results are unknown, not clean. Re-run it.')
WHERE old.status = 'running'
  AND EXISTS (
    SELECT 1 FROM vector_scans newer
    WHERE newer.scope_target_id = old.scope_target_id AND newer.tool = old.tool AND newer.status = 'running'
      AND (newer.created_at, newer.id) > (old.created_at, old.id)
  );

CREATE UNIQUE INDEX IF NOT EXISTS idx_vector_scans_one_running
  ON vector_scans (scope_target_id, tool) WHERE status = 'running';
