-- 0026_session_checks.sql

-- The last address where a check saw the target answer this session differently from no session. When
-- that same address stops telling them apart, the session is over.
ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS accepted_probe_url TEXT NOT NULL DEFAULT '';

UPDATE session_tokens t
SET accepted_probe_url = COALESCE(
  (SELECT e.evidence->>'probe_url' FROM session_token_events e
   WHERE e.session_token_id = t.id AND e.kind = 'validate' AND e.status = 'active'
     AND COALESCE(e.evidence->>'probe_url', '') <> ''
   ORDER BY e.created_at DESC LIMIT 1), '')
WHERE t.accepted_probe_url = '';

-- Why auto-refresh switched itself off, shown until somebody sets it again.
ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS auto_refresh_stopped TEXT NOT NULL DEFAULT '';
