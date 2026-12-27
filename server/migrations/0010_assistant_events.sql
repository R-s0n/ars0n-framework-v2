-- 0010_assistant_events.sql: one row per tool call an AI assistant makes through the MCP server, so
-- Activity can show what it is doing and what it did. The row holds the tool name and a short, safe
-- summary. It never holds tool arguments or results in full.

CREATE TABLE IF NOT EXISTS assistant_events (
  id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  call_id         UUID NOT NULL UNIQUE,
  user_id         UUID REFERENCES users(id) ON DELETE CASCADE,
  token_id        UUID,
  client          TEXT NOT NULL DEFAULT '',
  tool            TEXT NOT NULL,
  action          TEXT NOT NULL DEFAULT '',
  detail          TEXT NOT NULL DEFAULT '',
  scope_target_id UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
  status          TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','ok','error')),
  error           TEXT NOT NULL DEFAULT '',
  duration_ms     INTEGER,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  finished_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_assistant_events_user ON assistant_events (user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_assistant_events_target ON assistant_events (scope_target_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_assistant_events_created ON assistant_events (created_at);
