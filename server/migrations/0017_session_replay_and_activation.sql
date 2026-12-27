-- 0017_session_replay_and_activation.sql

-- Where each auth flow step was recorded, for example http://app.example.com:8080. A raw request names
-- a host and port but not http or https, so a replay had to guess. Empty means it was typed by hand.

ALTER TABLE auth_flow_steps ADD COLUMN IF NOT EXISTS recorded_origin TEXT NOT NULL DEFAULT '';

UPDATE auth_flow_steps s
SET recorded_origin = substring(r.url from '^(https?://[^/?#]+)')
FROM auth_flows f, auth_recorded_requests r
WHERE f.id = s.auth_flow_id
  AND r.recording_id = f.recording_id
  AND r.raw_request = s.raw_request
  AND s.recorded_origin = ''
  AND r.url ~ '^https?://[^/?#]+';

-- When a token was last switched on. Two accounts can fill the same header or cookie, and scans use the
-- one switched on last. updated_at cannot say that, because validating a token moves it.
ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS activated_at TIMESTAMP NOT NULL DEFAULT NOW();

UPDATE session_tokens t
SET activated_at = COALESCE(
  (SELECT MAX(e.created_at) FROM session_token_events e
   WHERE e.session_token_id = t.id AND e.kind = 'activate' AND e.status = 'activated'),
  t.created_at, NOW());

-- TRUE when the session keeper put the stored value there itself. A value the keeper harvested must not
-- make the same keeper start over.
ALTER TABLE session_tokens ADD COLUMN IF NOT EXISTS keeper_harvested BOOLEAN NOT NULL DEFAULT FALSE;
