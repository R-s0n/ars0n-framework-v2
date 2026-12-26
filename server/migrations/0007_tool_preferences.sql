-- 0007_tool_preferences.sql: per-target and global Turn off preferences for tools,
-- plus skipped_steps recording on auto_scan_sessions so Auto scan records steps skipped
-- because their tool is turned off ("Skipped: turned off").

CREATE TABLE IF NOT EXISTS tool_preferences (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
  tool_key TEXT NOT NULL,
  turned_off BOOLEAN NOT NULL DEFAULT TRUE,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_preferences_target_key
  ON tool_preferences (scope_target_id, tool_key)
  WHERE scope_target_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_preferences_global_key
  ON tool_preferences (tool_key)
  WHERE scope_target_id IS NULL;

ALTER TABLE auto_scan_sessions
  ADD COLUMN IF NOT EXISTS skipped_steps JSONB NOT NULL DEFAULT '[]'::jsonb;
