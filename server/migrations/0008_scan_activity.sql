-- 0008_scan_activity.sql: finish time and progress for the Activity drawer, on every run table,
-- and one side table for who started and who stopped a run.

CREATE OR REPLACE FUNCTION ars0n_stamp_scan_finished() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- An imported run arrives as an INSERT that is already finished. When it finished is not known, so
  -- only a status change stamps the time.
  IF TG_OP = 'INSERT' OR NEW.status IS DISTINCT FROM OLD.status THEN
    IF NEW.status IN ('pending','queued','starting','running','processing','cancelling','awaiting_input','paused') THEN
      NEW.finished_at := NULL;
    ELSIF TG_OP = 'UPDATE' AND NEW.finished_at IS NULL THEN
      NEW.finished_at := NOW();
    END IF;
  END IF;
  RETURN NEW;
END $$;

DO $$
DECLARE
  tbl TEXT;
  run_tables TEXT[] := ARRAY[
    -- every Table in ScanKinds(); the Go test in 4.5 asserts this list equals the registry
    'amass_scans','sublist3r_scans','assetfinder_scans','gau_scans','ctl_scans','subfinder_scans',
    'httpx_scans','shuffledns_scans','cewl_scans','shufflednscustom_scans','gospider_scans',
    'subdomainizer_scans','nuclei_screenshots','metadata_scans','nuclei_scans',
    'amass_intel_scans','metabigor_company_scans','ip_port_scans','company_metadata_scans',
    'ctl_company_scans','securitytrails_company_scans','github_recon_scans','shodan_company_scans',
    'censys_company_scans','investigate_scans','amass_enum_company_scans','dnsx_company_scans',
    'cloud_enum_scans','katana_company_scans',
    'waf_probe_scans','waybackurls_scans','linkfinder_url_scans','gau_url_scans','katana_url_scans',
    'gospider_url_scans','ffuf_url_scans','ffuf_scans','arjun_scans','x8_scans','fuzz_runs',
    'endpoint_scan_runs','endpoint_validation_scans','endpoint_investigation_scans',
    'endpoint_consolidation_runs','flow_detection_runs','session_refresh_runs',
    'vector_reflection_runs','triage_runs','vector_scans','auto_scan_sessions'
  ];
BEGIN
  FOREACH tbl IN ARRAY run_tables LOOP
    IF to_regclass('public.' || tbl) IS NULL THEN CONTINUE; END IF;
    EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS finished_at TIMESTAMPTZ', tbl);
    EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS progress_done INTEGER', tbl);
    EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS progress_total INTEGER', tbl);
    EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS progress_label TEXT', tbl);
    EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS progress_item TEXT', tbl);
    EXECUTE format('DROP TRIGGER IF EXISTS %I ON %I', 'trg_' || tbl || '_finished', tbl);
    EXECUTE format('CREATE TRIGGER %I BEFORE INSERT OR UPDATE OF status ON %I FOR EACH ROW EXECUTE FUNCTION ars0n_stamp_scan_finished()', 'trg_' || tbl || '_finished', tbl);
    EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON %I (status) WHERE status IN (''pending'',''queued'',''starting'',''running'',''processing'',''cancelling'',''awaiting_input'',''paused'')', 'idx_' || tbl || '_live', tbl);
    EXECUTE format('CREATE INDEX IF NOT EXISTS %I ON %I (finished_at DESC) WHERE finished_at IS NOT NULL', 'idx_' || tbl || '_finished', tbl);
  END LOOP;
END $$;

-- Who started a run, where it belongs, and who or what stopped it. One row per run, keyed by the
-- registry kind, written by RecordScanStart and RecordScanStop.
CREATE TABLE IF NOT EXISTS scan_run_meta (
  kind               TEXT NOT NULL,
  run_id             TEXT NOT NULL,
  scope_target_id    UUID REFERENCES scope_targets(id) ON DELETE CASCADE,
  placement          TEXT,
  started_via        TEXT CHECK (started_via IN ('browser','mcp','api','extension','auto_scan')),
  started_by_user_id UUID,
  stopped_by         TEXT CHECK (stopped_by IN ('user','agent','limit')),
  stopped_by_user_id UUID,
  stop_reason        TEXT,
  stop_detail        TEXT,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (kind, run_id)
);
CREATE INDEX IF NOT EXISTS idx_scan_run_meta_target ON scan_run_meta (scope_target_id);
