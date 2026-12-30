CREATE TABLE IF NOT EXISTS workflow_step_marks (
  scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
  step_key   VARCHAR(160) NOT NULL,
  item_hash  VARCHAR(64) NOT NULL DEFAULT '',
  item       VARCHAR(2048) NOT NULL DEFAULT '',
  state      VARCHAR(12) NOT NULL CHECK (state IN ('done', 'skipped', 'nothing')),
  set_by     UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (scope_target_id, step_key, item_hash)
);

CREATE INDEX IF NOT EXISTS idx_workflow_step_marks_target
  ON workflow_step_marks (scope_target_id);

CREATE INDEX IF NOT EXISTS idx_workflow_step_marks_set_by
  ON workflow_step_marks (set_by)
  WHERE set_by IS NOT NULL;
