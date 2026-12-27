-- 0012_auto_scan_failed_steps.sql: which steps of an Auto scan failed or were refused, and why.
-- An object from step key to a short reason, beside skipped_steps.

ALTER TABLE auto_scan_sessions
  ADD COLUMN IF NOT EXISTS failed_steps JSONB NOT NULL DEFAULT '{}'::jsonb;
