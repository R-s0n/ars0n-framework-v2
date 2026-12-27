-- 0017_auth_flow_step_origin.sql: where each auth flow step was recorded, for example
-- http://app.example.com:8080. A raw request names a host and port but not http or https, so a replay
-- had to guess. Empty means the step was typed by hand.

ALTER TABLE auth_flow_steps ADD COLUMN IF NOT EXISTS recorded_origin TEXT NOT NULL DEFAULT '';

UPDATE auth_flow_steps s
SET recorded_origin = substring(r.url from '^(https?://[^/?#]+)')
FROM auth_flows f, auth_recorded_requests r
WHERE f.id = s.auth_flow_id
  AND r.recording_id = f.recording_id
  AND r.raw_request = s.raw_request
  AND s.recorded_origin = ''
  AND r.url ~ '^https?://[^/?#]+';
