-- 0009_nested_and_custom_workflows.sql:
-- 1. Parent-child links between scope targets (deleting a parent keeps its children).
-- 2. Custom workflows table and per-target workflow assignment.
-- 3. Source marker on consolidated_attack_surface_assets so Consolidate preserves manually added assets.

ALTER TABLE scope_targets
  ADD COLUMN IF NOT EXISTS parent_id UUID NULL REFERENCES scope_targets(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_scope_targets_parent_id
  ON scope_targets (parent_id)
  WHERE parent_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS custom_workflows (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name       VARCHAR(60) NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 60),
  base       VARCHAR(20) NOT NULL CHECK (base IN ('company', 'wildcard', 'url')),
  steps      JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_custom_workflows_base
  ON custom_workflows (base);

ALTER TABLE scope_targets
  ADD COLUMN IF NOT EXISTS workflow_id UUID NULL REFERENCES custom_workflows(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_scope_targets_workflow_id
  ON scope_targets (workflow_id)
  WHERE workflow_id IS NOT NULL;

ALTER TABLE consolidated_attack_surface_assets
  ADD COLUMN IF NOT EXISTS source VARCHAR(32) NOT NULL DEFAULT 'consolidate';
