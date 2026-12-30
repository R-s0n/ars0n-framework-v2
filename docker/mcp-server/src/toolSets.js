// Which tools a connection gets, chosen on its address: /mcp?tools=core, company, wildcard, url or all.
//
// An assistant that loads every tool definition at the start spends about 100,000 tokens on them. A
// person who works on one kind of target can leave out the tools for the other kinds. Without the
// setting a connection has every tool.

// In every set: targets, scans, results, goals, notes, the knowledge base and the docs.
const CORE = [
  'list_targets', 'get_target_summary', 'get_scope_overview', 'get_scope_stats', 'get_attack_surface',
  'add_target', 'activate_target', 'delete_target', 'manage_scope_rules', 'hackerone_scope',
  'run_scan', 'get_scan_status', 'check_scan_status', 'cancel_scan', 'delete_scan', 'get_scan_results',
  'get_scan_history', 'get_target_scans', 'compare_scans', 'get_tool_output', 'manage_tool_config',
  'query_subdomains', 'query_target_urls', 'query_technologies', 'query_by_tech_stack',
  'query_nuclei_findings', 'get_nuclei_finding_summary', 'find_high_value_targets', 'find_exposed_panels',
  'find_api_endpoints', 'find_interesting_responses', 'find_sensitive_files', 'find_unique_hosts',
  'find_subdomain_takeover', 'search_all', 'search_global',
  'manage_goals', 'manage_notes', 'whats_next', 'manage_context', 'manage_agent_roles', 'get_settings',
  'get_methodology', 'get_tool_guidance', 'get_attack_playbook', 'get_attack_vector_model',
  'list_workflows', 'get_workflow', 'manage_custom_tools', 'search_docs', 'read_docs',
  'search_knowledge_base', 'browse_knowledge_base', 'read_knowledge_file',
];

// Root domains and hosts of a Company or a Wildcard target.
const RECON = [
  'consolidate_data', 'list_nuclei_templates', 'query_amass_results', 'query_dns_records',
  'get_target_url_screenshot', 'update_roi_score', 'delete_target_url', 'populate_burp',
];

const COMPANY = [
  ...RECON,
  'run_company_workflow', 'manage_company_tools', 'manage_company_domains', 'manage_network_ranges',
  'manage_attack_surface_assets', 'enrich_company_assets', 'query_company_domains',
  'query_company_enumeration', 'query_network_ranges', 'query_by_cidr', 'query_cloud_assets',
  'query_discovered_ips', 'query_live_servers', 'query_attack_surface_assets',
];

const WILDCARD = [
  ...RECON,
  'run_wildcard_workflow', 'manage_wildcard_tools', 'start_auto_scan', 'get_auto_scan_sessions',
];

const URL_TARGET = [
  'run_url_workflow', 'capture_manual_crawl', 'manage_manual_crawl', 'get_scan_hosts',
  'get_discovered_endpoints', 'query_endpoints', 'query_parameters', 'consolidate_endpoints',
  'query_consolidated_endpoints', 'manage_endpoints', 'run_endpoint_scan', 'get_endpoint_scan_status',
  'get_endpoint_scan_results', 'manage_param_enum', 'manage_fuzz', 'manage_wordlists', 'populate_burp',
  'manage_attack_vectors', 'manage_vector_selection', 'manage_xss', 'manage_sqli', 'manage_cache',
  'manage_cmdi', 'manage_redirect', 'manage_lfi', 'manage_smuggling', 'manage_access_bypass',
  'manage_graphql', 'manage_sensitive_leak', 'manage_exposed_git', 'manage_misc', 'manage_oob_webhook',
  'list_waf_probe_targets', 'get_waf_probe_schema', 'configure_waf_probe', 'dry_run_waf_probe',
  'run_waf_probe', 'get_waf_probe_status', 'get_waf_probe_run', 'get_waf_probe_results', 'manage_waf_probe',
  'manage_auth_flows', 'list_auth_flows', 'create_auth_flow', 'update_auth_flow', 'delete_auth_flow',
  'get_auth_flow_steps', 'add_auth_flow_step', 'update_auth_flow_step', 'delete_auth_flow_step',
  'replay_auth_flow', 'replay_auth_flow_step', 'classify_auth_flow_refresh', 'list_auth_flow_candidates',
  'import_auth_flow_from_captures', 'build_refresh_flow', 'manage_auth_recording', 'manage_session_tokens',
  'check_session_tokens', 'manage_session_keeper', 'get_session_refresh_playbook',
  'replay_request', 'manage_request_versions', 'manage_request_variants', 'manage_detected_flows',
  'manage_flow_detection', 'manage_flow_config', 'manage_flow_builder', 'get_flow_metrics',
  'manage_client_identifiers', 'manage_identity_patterns', 'manage_policy_access', 'manage_role_access',
  'manage_discretionary_access', 'get_authz_summary', 'manage_threat_model', 'manage_threat_model_notes',
];

// Settings and exports of the whole install. A test names every tool that is in no set but "all".
const ALL_ONLY = [
  'update_settings', 'set_api_key', 'delete_api_key', 'set_ai_api_key', 'delete_ai_api_key',
  'manage_mcp_config', 'manage_database_bundle', 'export_scan_data',
];

const TOOL_SETS = {
  core: new Set(CORE),
  company: new Set([...CORE, ...COMPANY]),
  wildcard: new Set([...CORE, ...WILDCARD]),
  url: new Set([...CORE, ...URL_TARGET]),
};

const TOOL_SET_NAMES = [...Object.keys(TOOL_SETS), 'all'];

// The set named on the address, or an error text for a name that does not exist. A typo must not
// quietly load every tool, because the size is the reason to set it.
function toolSetFrom(req) {
  const value = req && req.query ? req.query.tools : undefined;
  if (value === undefined || value === '') return { name: 'all' };
  if (TOOL_SET_NAMES.includes(value)) return { name: value };
  return { error: `There is no tool set with that name. Use one of ${TOOL_SET_NAMES.join(', ')} after ?tools=, or leave it out.` };
}

function inToolSet(setName, toolName) {
  return setName === 'all' || TOOL_SETS[setName].has(toolName);
}

// Answers name tools of other sets, so the assistant has to know why one is missing.
function toolSetNote(setName) {
  if (setName === 'all') return undefined;
  return `This connection has only the "${setName}" tools of Ars0n Framework. When an answer or a guide names a `
    + 'tool you do not have, it exists but is left out here. To get it, the user removes ?tools= from the '
    + 'address of this connection, or names another set, and connects again.';
}

module.exports = { TOOL_SETS, TOOL_SET_NAMES, ALL_ONLY, toolSetFrom, inToolSet, toolSetNote };
