-- 0020_large_data.sql: the indexes that keep deleting and consolidating fast on large targets, and
-- Wildcard names in lower case.

-- PostgreSQL makes no index for a foreign key. Without one, deleting a parent row reads the whole
-- child table, once per deleted row. The Go test TestEveryForeignKeyHasAnIndex finds missing ones.
DO $$
DECLARE
  child TEXT;
  tbl TEXT;
  col TEXT;
  -- table.column, every one of them the single column of a foreign key
  children TEXT[] := ARRAY[
    'user_preferences.active_scope_target_id',
    'amass_scans.auto_scan_session_id','amass_intel_scans.auto_scan_session_id',
    'httpx_scans.auto_scan_session_id','gau_scans.auto_scan_session_id',
    'sublist3r_scans.auto_scan_session_id','assetfinder_scans.auto_scan_session_id',
    'ctl_scans.auto_scan_session_id','subfinder_scans.auto_scan_session_id',
    'shuffledns_scans.auto_scan_session_id','cewl_scans.auto_scan_session_id',
    'shufflednscustom_scans.auto_scan_session_id','gospider_scans.auto_scan_session_id',
    'subdomainizer_scans.auto_scan_session_id','nuclei_screenshots.auto_scan_session_id',
    'metadata_scans.auto_scan_session_id','securitytrails_company_scans.auto_scan_session_id',
    'github_recon_scans.auto_scan_session_id','shodan_company_scans.auto_scan_session_id',
    'censys_company_scans.auto_scan_session_id','metabigor_company_scans.auto_scan_session_id',
    'cloud_enum_scans.auto_scan_session_id','katana_company_scans.auto_scan_session_id',
    'nuclei_scans.auto_scan_session_id','ip_port_scans.auto_scan_session_id',
    'ctl_company_scans.auto_scan_session_id',
    'ffuf_scans.config_id','flow_detection_runs.session_id','replay_request_versions.capture_id',
    'param_enum_endpoint_selection.endpoint_id','fuzz_steps.seed_endpoint_id',
    'fuzz_findings.flow_id','fuzz_findings.step_id','fuzz_findings.first_seen_run_id',
    'fuzz_findings.baseline_id','fuzz_step_runs.step_id','fuzz_finding_evidence.run_id',
    'fuzz_baselines.run_id',
    'vector_scan_vectors.vector_id','vector_scan_vectors.bypass_target_id',
    'vector_scan_vectors.leak_target_id','vector_findings.bypass_target_id',
    'vector_findings.leak_target_id',
    'session_tokens.refresh_flow_id','session_tokens.auth_flow_id',
    'authz_policy_instances.entity_id','authz_policy_instance_settings.permission_id',
    'authz_role_action_matrix.action_id',
    'invite_tokens.created_by','invite_tokens.used_by','scope_target_members.granted_by',
    'tool_preferences.updated_by','custom_workflows.created_by'
  ];
BEGIN
  FOREACH child IN ARRAY children LOOP
    tbl := split_part(child, '.', 1);
    col := split_part(child, '.', 2);
    -- Most of these columns are nearly always empty, so the index holds only the rows that have a value.
    EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON %I (%I) WHERE %I IS NOT NULL',
      'idx_' || tbl || '_' || col, tbl, col, col);
  END LOOP;
END $$;

-- Consolidate asks for every vector whether an edited one already replaced it. Few rows were edited.
CREATE INDEX IF NOT EXISTS idx_attack_vectors_edited ON attack_vectors (scope_target_id)
  WHERE superseded_keys <> '{}';

-- A Wildcard is saved in lower case now. One that would get the name of another target keeps its own.
UPDATE scope_targets st
   SET scope_target = LOWER(st.scope_target)
 WHERE st.type = 'Wildcard'
   AND st.scope_target <> LOWER(st.scope_target)
   AND NOT EXISTS (
       SELECT 1 FROM scope_targets other
        WHERE other.id <> st.id AND other.type = 'Wildcard'
          AND LOWER(other.scope_target) = LOWER(st.scope_target));

-- Investigate on the attack surface of a company is a tracked run now. Same columns, trigger and
-- indexes as the run tables of 0008_scan_activity.sql.
CREATE TABLE IF NOT EXISTS fqdn_investigation_runs (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id         UUID NOT NULL UNIQUE,
  scope_target_id UUID NOT NULL REFERENCES scope_targets(id) ON DELETE CASCADE,
  status          VARCHAR(50) NOT NULL DEFAULT 'pending',
  result_count    INTEGER NOT NULL DEFAULT 0,
  error           TEXT,
  execution_time  TEXT,
  created_at      TIMESTAMP DEFAULT NOW(),
  finished_at     TIMESTAMPTZ,
  progress_done   INTEGER,
  progress_total  INTEGER,
  progress_label  TEXT,
  progress_item   TEXT
);
DROP TRIGGER IF EXISTS trg_fqdn_investigation_runs_finished ON fqdn_investigation_runs;
CREATE TRIGGER trg_fqdn_investigation_runs_finished BEFORE INSERT OR UPDATE OF status
  ON fqdn_investigation_runs FOR EACH ROW EXECUTE FUNCTION ars0n_stamp_scan_finished();
CREATE INDEX IF NOT EXISTS idx_fqdn_investigation_runs_target ON fqdn_investigation_runs (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fqdn_investigation_runs_live ON fqdn_investigation_runs (status)
  WHERE status IN ('pending','queued','starting','running','processing','cancelling','awaiting_input','paused');
CREATE INDEX IF NOT EXISTS idx_fqdn_investigation_runs_finished ON fqdn_investigation_runs (finished_at DESC)
  WHERE finished_at IS NOT NULL;
