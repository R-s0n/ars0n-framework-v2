-- 0019_selected_api_key.sql: which of the saved keys of a tool its scans use.
-- Until now that choice lived in each browser and the scans used the newest key.

ALTER TABLE api_keys
  ADD COLUMN IF NOT EXISTS is_selected BOOLEAN NOT NULL DEFAULT FALSE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_api_keys_one_selected_per_tool
  ON api_keys (tool_name) WHERE is_selected;
