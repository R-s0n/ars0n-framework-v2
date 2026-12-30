CREATE TABLE IF NOT EXISTS asset_snapshots (
  scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
  kind     TEXT NOT NULL CHECK (kind IN ('network_ranges', 'root_domains', 'subdomains', 'web_servers')),
  number   INTEGER NOT NULL CHECK (number >= 1),
  taken_at TIMESTAMPTZ NOT NULL,
  total    INTEGER NOT NULL,
  PRIMARY KEY (scope_target_id, kind, number)
);

CREATE TABLE IF NOT EXISTS asset_history (
  scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL,
  item        TEXT NOT NULL,
  label       TEXT NOT NULL,
  from_number INTEGER NOT NULL,
  to_number   INTEGER NULL,
  found_by    TEXT[] NOT NULL DEFAULT '{}',
  removed_at  TIMESTAMPTZ NULL,
  PRIMARY KEY (scope_target_id, kind, item, from_number)
);

CREATE INDEX IF NOT EXISTS asset_history_now
  ON asset_history (scope_target_id, kind)
  WHERE to_number IS NULL;

CREATE INDEX IF NOT EXISTS asset_history_gone
  ON asset_history (scope_target_id, kind, to_number DESC)
  WHERE to_number IS NOT NULL AND removed_at IS NULL;
