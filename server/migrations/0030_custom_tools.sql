-- Custom tools, library step templates, runs, and parsed items.

CREATE TABLE IF NOT EXISTS custom_tools (
  id UUID PRIMARY KEY,
  slug VARCHAR(64) NOT NULL UNIQUE,
  spec JSONB NOT NULL,
  argv JSONB NOT NULL,
  image TEXT NOT NULL,
  version INT NOT NULL DEFAULT 1,
  created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS custom_steps (
  id UUID PRIMARY KEY,
  title VARCHAR(36) NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  tools JSONB NOT NULL,
  created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS custom_tool_runs (
  scan_id UUID PRIMARY KEY,
  scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
  tool_id UUID NULL REFERENCES custom_tools(id) ON DELETE SET NULL,
  tool_slug VARCHAR(64) NOT NULL,
  tool_name VARCHAR(40) NOT NULL,
  tool_version INT NOT NULL,
  step_key VARCHAR(160) NOT NULL,
  image TEXT NOT NULL,
  command JSONB NOT NULL,
  gives VARCHAR(32) NOT NULL,
  status VARCHAR(20) NOT NULL,
  error TEXT,
  stdout TEXT,
  stderr TEXT,
  execution_time TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  finished_at TIMESTAMPTZ,
  cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
  progress_done INT,
  progress_total INT,
  progress_label TEXT,
  progress_item TEXT
);

CREATE TABLE IF NOT EXISTS custom_tool_items (
  id BIGSERIAL PRIMARY KEY,
  scan_id UUID NOT NULL REFERENCES custom_tool_runs(scan_id) ON DELETE CASCADE,
  scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
  value TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_custom_tool_items_scan_val
  ON custom_tool_items (scan_id, md5(value));

CREATE INDEX IF NOT EXISTS idx_custom_tool_items_scope_target_id
  ON custom_tool_items (scope_target_id);

CREATE INDEX IF NOT EXISTS idx_custom_tools_created_by
  ON custom_tools (created_by)
  WHERE created_by IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_custom_steps_created_by
  ON custom_steps (created_by)
  WHERE created_by IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_custom_tool_runs_tool_id
  ON custom_tool_runs (tool_id)
  WHERE tool_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_custom_tool_runs_target_step
  ON custom_tool_runs (scope_target_id, step_key, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_custom_tool_runs_target_gives
  ON custom_tool_runs (scope_target_id, gives, tool_slug, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_custom_tool_runs_live
  ON custom_tool_runs (status)
  WHERE status IN ('pending', 'queued', 'running', 'scanning', 'processing', 'in_progress', 'cancelling', 'pausing', 'paused', 'resuming');

CREATE INDEX IF NOT EXISTS idx_custom_tool_runs_finished
  ON custom_tool_runs (finished_at DESC)
  WHERE finished_at IS NOT NULL;

DROP TRIGGER IF EXISTS trg_custom_tool_runs_finished ON custom_tool_runs;
CREATE TRIGGER trg_custom_tool_runs_finished
  BEFORE INSERT OR UPDATE OF status ON custom_tool_runs
  FOR EACH ROW
  EXECUTE FUNCTION ars0n_stamp_scan_finished();
