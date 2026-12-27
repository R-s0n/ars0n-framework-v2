-- Migration 0003: Performance indexes across hot scan, child, probe, and text-search tables.
-- Runs inside a single migration transaction.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 1. Leading non-partial scope_target_id indexes (46 tables)
CREATE INDEX IF NOT EXISTS idx_auto_scan_sessions_target_started ON auto_scan_sessions (scope_target_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_waf_probe_egress_trips_target_occurred ON waf_probe_egress_trips (scope_target_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_session_refresh_runs_target_created ON session_refresh_runs (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ctl_company_scans_target_created ON ctl_company_scans (scope_target_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_amass_scans_target_created ON amass_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_amass_intel_scans_target_created ON amass_intel_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_amass_enum_company_scans_target_created ON amass_enum_company_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_httpx_scans_target_created ON httpx_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_gau_scans_target_created ON gau_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sublist3r_scans_target_created ON sublist3r_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_assetfinder_scans_target_created ON assetfinder_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ctl_scans_target_created ON ctl_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_subfinder_scans_target_created ON subfinder_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shuffledns_scans_target_created ON shuffledns_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cewl_scans_target_created ON cewl_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shufflednscustom_scans_target_created ON shufflednscustom_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_gospider_scans_target_created ON gospider_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_subdomainizer_scans_target_created ON subdomainizer_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nuclei_screenshots_target_created ON nuclei_screenshots (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_metadata_scans_target_created ON metadata_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_company_metadata_scans_target_created ON company_metadata_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_securitytrails_company_scans_target_created ON securitytrails_company_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_github_recon_scans_target_created ON github_recon_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shodan_company_scans_target_created ON shodan_company_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_censys_company_scans_target_created ON censys_company_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_metabigor_company_scans_target_created ON metabigor_company_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cloud_enum_scans_target_created ON cloud_enum_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_katana_company_scans_target_created ON katana_company_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dnsx_company_scans_target_created ON dnsx_company_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_katana_url_scans_target_created ON katana_url_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_gospider_url_scans_target_created ON gospider_url_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_linkfinder_url_scans_target_created ON linkfinder_url_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_waybackurls_scans_target_created ON waybackurls_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_gau_url_scans_target_created ON gau_url_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ffuf_url_scans_target_created ON ffuf_url_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ffuf_scans_target_created ON ffuf_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_application_questions_answers_target_created ON application_questions_answers (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mechanisms_examples_target_created ON mechanisms_examples (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_controls_notes_target_created ON security_controls_notes (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nuclei_scans_target_created ON nuclei_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_investigate_scans_target_created ON investigate_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ip_port_scans_target_created ON ip_port_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_endpoint_investigation_scans_target_created ON endpoint_investigation_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_arjun_scans_target_created ON arjun_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_x8_scans_target_created ON x8_scans (scope_target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fuzz_runs_target_created ON fuzz_runs (scope_target_id, created_at DESC);

-- 2. Leading scan_id indexes on child / telemetry tables (18 tables)
CREATE INDEX IF NOT EXISTS idx_waf_probe_egress_trips_scan_id ON waf_probe_egress_trips (scan_id);
CREATE INDEX IF NOT EXISTS idx_dns_records_scan_id ON dns_records (scan_id);
CREATE INDEX IF NOT EXISTS idx_ips_scan_id ON ips (scan_id);
CREATE INDEX IF NOT EXISTS idx_subdomains_scan_subdomain ON subdomains (scan_id, subdomain);
CREATE INDEX IF NOT EXISTS idx_cloud_domains_scan_id ON cloud_domains (scan_id);
CREATE INDEX IF NOT EXISTS idx_asns_scan_id ON asns (scan_id);
CREATE INDEX IF NOT EXISTS idx_subnets_scan_id ON subnets (scan_id);
CREATE INDEX IF NOT EXISTS idx_service_providers_scan_id ON service_providers (scan_id);
CREATE INDEX IF NOT EXISTS idx_intel_network_ranges_scan_id ON intel_network_ranges (scan_id);
CREATE INDEX IF NOT EXISTS idx_intel_asn_data_scan_id ON intel_asn_data (scan_id);
CREATE INDEX IF NOT EXISTS idx_metabigor_network_ranges_scan_id ON metabigor_network_ranges (scan_id);
CREATE INDEX IF NOT EXISTS idx_amass_enum_cloud_domains_scan_id ON amass_enum_cloud_domains (scan_id);
CREATE INDEX IF NOT EXISTS idx_amass_enum_dns_records_scan_id ON amass_enum_dns_records (scan_id);
CREATE INDEX IF NOT EXISTS idx_amass_enum_raw_results_scan_id ON amass_enum_raw_results (scan_id);
CREATE INDEX IF NOT EXISTS idx_dnsx_dns_records_scan_id ON dnsx_dns_records (scan_id);
CREATE INDEX IF NOT EXISTS idx_dnsx_raw_results_scan_id ON dnsx_raw_results (scan_id);
CREATE INDEX IF NOT EXISTS idx_metabigor_asn_data_scan_id ON metabigor_asn_data (scan_id);
CREATE INDEX IF NOT EXISTS idx_metabigor_ip_intelligence_scan_id ON metabigor_ip_intelligence (scan_id);

-- 3. Hot lookup & trigram text search indexes
CREATE INDEX IF NOT EXISTS idx_vector_reflection_probes_vector_status_probed ON vector_reflection_probes (vector_id, status, probed_at DESC);
CREATE INDEX IF NOT EXISTS idx_manual_crawl_captures_url_trgm ON manual_crawl_captures USING gin (url gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_target_urls_url_trgm ON target_urls USING gin (url gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_consolidated_subdomains_subdomain_trgm ON consolidated_subdomains USING gin (subdomain gin_trgm_ops);
