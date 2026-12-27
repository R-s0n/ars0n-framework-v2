-- 0019_replay_version_responses.sql: the last response a saved request version got, so opening the
-- version again shows what the target answered.

ALTER TABLE replay_request_versions
  ADD COLUMN IF NOT EXISTS response_status     INTEGER,
  ADD COLUMN IF NOT EXISTS response_headers    JSONB,
  ADD COLUMN IF NOT EXISTS response_body       TEXT,
  ADD COLUMN IF NOT EXISTS response_size_bytes INTEGER,
  ADD COLUMN IF NOT EXISTS response_time_ms    DOUBLE PRECISION,
  ADD COLUMN IF NOT EXISTS response_note       TEXT,
  ADD COLUMN IF NOT EXISTS response_at         TIMESTAMPTZ;
