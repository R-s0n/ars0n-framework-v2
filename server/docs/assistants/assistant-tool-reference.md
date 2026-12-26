---
title: Assistant tool reference
type: reference
summary: All 163 tools with their inputs.
---

## The list

<!-- generated:mcp-tools -->
Total MCP tools registered by `createServer()`: **163**.

| Tool | Inputs | Summary |
| --- | --- | --- |
| `activate_target` | `target_id` | Set a scope target as the active target |
| `add_auth_flow_step` | `flow_id`, `raw_request`, `name`, `replay`, `extractions`, `interaction` | Add a step to an auth flow by supplying a full raw HTTP request; by default the app SENDS it to the target and records the live response (cookies/session carry over from earlier steps). |
| `add_target` | `type`, `scope_target`, `mode` | Add a new scope target (Company, Wildcard, or URL) |
| `browse_knowledge_base` | `category` | What is in the vendored bug bounty knowledge base: every file with its path, title, size and category. |
| `build_refresh_flow` | `target_id`, `capture_ids`, `anchor_token_id`, `name`, `refresh_strategy` | Adopt the app's own silent-refresh request (a capture whose oauth_role is "refresh_request" in list_auth_flow_candidates) as a headless refresh flow: it rewrites the captured refresh token to a {{token:refresh_token}} pl |
| `cancel_scan` | `scan_id`, `tool` | Cancel a running scan: a metadata scan (omit tool), or any Wildcard discovery scan (amass, subfinder, sublist3r, assetfinder, gau, ctl, httpx, shuffledns, shufflednscustom, cewl, gospider, subdomainizer) by passing its t |
| `capture_manual_crawl` | `action`, `session_id`, `capture`, `captures` | Write observed requests into a manual crawl session, one at a time or in a batch. |
| `check_scan_status` | `tool`, `scan_id` | Check the status and progress of a specific running scan |
| `check_session_tokens` | `action`, `token_id`, `target_id`, `run_id`, `value`, `step_id`, `since`, `include_inactive`, `max_results` | Test whether session tokens are still honoured by the target, and refresh the dead ones by replaying the auth flow they are tied to. |
| `classify_auth_flow_refresh` | `flow_id` | Classify how an auth flow can be refreshed before relying on it: kind "replay" (renews headlessly, safe for a token's auto_refresh), "interactive" (pauses each run for an MFA/OTP or push you supply), or "browser_only" (c |
| `compare_scans` | `target_id`, `tool`, `max_items` | Compare results between scan runs for a tool - shows new/removed items between latest and previous scan |
| `configure_waf_probe` | `target_id`, `action`, `preset`, `config`, `targets` | Read or write the saved Routing & WAF Probe configuration for a target. |
| `consolidate_data` | `target_id`, `type` | Run data consolidation for a target (subdomains, company_domains, network_ranges, endpoints, or attack_surface) |
| `consolidate_endpoints` | `target_id`, `wait`, `timeout_seconds` | Fold everything the crawlers, the archives and the manual crawl found into one list of unique endpoint and verb combinations. |
| `create_auth_flow` | `target_id`, `category`, `name`, `auth_type`, `base_url`, `description` | Create an auth flow for a target in a category (register/login/mfa_otp/magic_link/reset), optionally tagging the auth mechanism (auth_type) and a base_url the steps replay against. |
| `delete_ai_api_key` | `id`, `provider`, `api_key_name` | Delete an AI provider API key by id, or by provider + api_key_name. |
| `delete_api_key` | `id`, `tool_name`, `api_key_name` | Delete a recon-tool API key by id, or by tool_name + api_key_name. |
| `delete_auth_flow` | `flow_id` | Delete an auth flow and all of its steps. |
| `delete_auth_flow_step` | `step_id` | Delete a step from an auth flow. |
| `delete_scan` | `tool`, `scan_id` | Delete one finished Wildcard discovery scan and its stored output, so the next subdomain merge cannot pick it up. |
| `delete_target` | `target_id` | Delete a scope target and all its associated data |
| `delete_target_url` | `url_id` | Delete a target URL from the scope |
| `dry_run_waf_probe` | `target_id`, `url`, `config` | Price a probe run without sending a single request: how many requests it will make and how many deliberate blocks ("trips") it will spend against the target and this egress address. |
| `enrich_company_assets` | `action`, `target_id`, `wordlist_type` | Enrich the consolidated attack-surface FQDNs with DNS, SSL, whois and HTTP, or build a keyword wordlist from every domain discovered for the target. |
| `export_scan_data` | `scope_target_ids`, `target_id`, `curated_only`, `file_path`, `as_base64`, `redact_secrets` | Export a scope target as a ZIP of CSVs - one CSV per database table (every column), grouped by workflow (auth/ urls/ findings/ threat/ config/ recon/) with a manifest. |
| `find_api_endpoints` | `target_id`, `max_results` | Find API endpoints: Swagger/OpenAPI, GraphQL, REST APIs, documentation pages, and auth endpoints |
| `find_exposed_panels` | `target_id`, `max_results` | Find exposed admin panels, login pages, dashboards, CMS panels, and dev tools (Jenkins, Grafana, etc.) |
| `find_high_value_targets` | `target_id`, `max_results` | Find URLs with high ROI scores, SSL issues, or interesting technologies (Jenkins, Swagger, etc.) |
| `find_interesting_responses` | `target_id`, `max_results` | Find URLs with interesting HTTP responses: 403 (bypass candidates), 401 (auth testing), 5xx (info disclosure), redirects (open redirect), large responses, uncommon status codes |
| `find_sensitive_files` | `target_id`, `max_results` | Find sensitive/interesting files: .env, .git, config files, backups, debug endpoints, dependency manifests, robots.txt, security.txt |
| `find_subdomain_takeover` | `target_id`, `max_results` | Find potential subdomain takeover candidates by checking CNAME records, dead subdomains, and Nuclei takeover findings |
| `find_unique_hosts` | `target_id`, `max_results` | Find all unique hostnames across subdomains, target URLs, and company domains for a target |
| `get_attack_playbook` | `attack` | The per-attack HUNTING PLAYBOOK for a bug class: where the flaw lives, how to actually find it, the concrete tests with example payloads, the edge cases and bypass tricks, and how each STRIDE impact is weaponized. |
| `get_attack_surface` | `target_id` | Get complete attack surface overview for a target: subdomains, URLs, servers, technologies, nuclei findings, status codes |
| `get_attack_vector_model` | - | The taxonomy this entire framework is built on, and the vocabulary to think in. |
| `get_auth_flow_steps` | `flow_id`, `step_id`, `max_body_chars`, `body_match`, `body_match_window`, `detail` | List the ordered steps of an auth flow, including the raw request and the recorded response (status, headers, truncated body) for each. |
| `get_authz_summary` | `target_id` | Counts across all four authorization sections for a target: identity patterns by category, policy entities and permissions, roles and actions and forbidden cells, and discretionary objects and levels. |
| `get_auto_scan_sessions` | `max_results` | Get history of auto-scan sessions |
| `get_discovered_endpoints` | `target_id`, `tool`, `scan_id`, `reach`, `pattern`, `include_parameters`, `max_results` | The endpoints one crawler scan found, which is what the Results screen for that tool shows. |
| `get_endpoint_scan_results` | `target_id`, `section`, `status`, `reason_code`, `pattern`, `min_severity`, `detail`, `max_results` | Results of the latest endpoint scan. |
| `get_endpoint_scan_status` | `target_id`, `run_id` | Progress of an endpoint scan: which phase is running and how far through it is. |
| `get_flow_metrics` | `target_id` | The four numbers above the Request Flow Replay buttons: sendable endpoints of everything discovered, detected flows, built flows, saved repeater versions. |
| `get_methodology` | `step` | The bug bounty methodology this framework implements, as an ordered workflow with the reasoning for each step, the opening moves, and the mistakes that have actually been made on real engagements. |
| `get_nuclei_finding_summary` | `target_id` | Get a severity-grouped summary of all Nuclei findings for a target. |
| `get_scan_history` | `target_id`, `tool` | Get scan history for a specific tool and target |
| `get_scan_hosts` | `target_id`, `tool` | List the hosts a multi-host URL-workflow scan can cover: the direct host plus every in-scope adjacent host the manual crawl observed. |
| `get_scan_results` | `target_id`, `tool`, `max_results`, `max_chars` | Get raw scan results for any specific tool (amass, subfinder, nuclei, etc.) |
| `get_scan_status` | `target_id` | Get status of all scans for a target (what tools have run, their status) |
| `get_scope_overview` | - | Dashboard overview of all scope targets with global statistics |
| `get_scope_stats` | `target_id` | Get detailed statistics for a target: per-tool scan counts, success rates, execution times, technology count, status code distribution |
| `get_session_refresh_playbook` | `auth_type`, `mfa`, `mint_in_scope` | HOW TO KEEP A SESSION ALIVE for authenticated testing, per authentication type. |
| `get_settings` | - | Read all framework settings: per-tool rate limits, custom HTTP (user-agent/header), Burp Suite config, recon API keys (masked), AI provider API keys (masked), and the read-only MCP server config. |
| `get_target_scans` | `target_id` | Get all scan records for a specific scope target |
| `get_target_summary` | `target_id` | Get overview of a target: asset counts, scan counts, last activity |
| `get_target_url_screenshot` | `url_id` | Fetch the screenshot MetaData Reconnaissance captured for one target URL, as an image. |
| `get_tool_guidance` | `tool`, `kind`, `insertion_point` | What a specific scanner actually PROVES, what it explicitly does not prove, what a false positive from it looks like, and how to validate its output by hand. |
| `get_tool_output` | `action`, `target_id`, `scan_id`, `tool`, `only_problems`, `max_results`, `max_chars`, `from` | What a discovery scan actually ran and actually printed: the exact command, stdout, stderr and error for one run, or every run a target has executed with a diagnosis on each. |
| `get_waf_probe_results` | `target_id`, `scan_id`, `section`, `test`, `max_results` | Results of a probe run. |
| `get_waf_probe_run` | `run_id` | Progress and per-endpoint verdicts for a multi-endpoint probe run, one row per endpoint without the transcripts. |
| `get_waf_probe_schema` | `section` | What the Routing & WAF Probe can be configured to do: the four presets, the resolved defaults, the individual test registry, and the abort rules. |
| `get_waf_probe_status` | `target_id`, `scan_id` | Progress and outcome of a probe run, without the several-hundred-entry transcript. |
| `get_workflow` | `name`, `section` | Read one stored workflow: its preconditions, its ordered steps as do/assert/verify/looks-like units, the lessons the last run learned, and the gotchas. |
| `hackerone_scope` | `action`, `handle`, `page` | Read a HackerOne program scope by handle, list the programs the stored key can see, or test that key. |
| `import_auth_flow_from_captures` | `target_id`, `category`, `capture_ids`, `name` | Build an auth flow (register/login/mfa_otp/magic_link/reset) directly from recorded manual-crawl captures, one step per capture in timestamp order, keeping the real headers/cookies/CSRF values that were observed. |
| `list_auth_flow_candidates` | `target_id` | List the manual-crawl captures that look like part of an authentication exchange (login/register/MFA/reset), so they can be turned into a flow with import_auth_flow_from_captures instead of transcribing raw requests by h |
| `list_auth_flows` | `target_id`, `category` | List a scope target's documented authentication flows (register/login/mfa_otp/magic_link/reset), with step counts. |
| `list_nuclei_templates` | `pattern`, `directory`, `max_results` | Browse the Nuclei template catalogue to find valid template ids before selecting them. |
| `list_targets` | `type`, `active_only` | List all scope targets (Company, Wildcard, URL) with optional type filter |
| `list_waf_probe_targets` | `target_id`, `host`, `include_static`, `one_per_host`, `limit` | The endpoints eligible for probing: every endpoint the manual crawl observed returning 200 on an in-scope host. |
| `list_workflows` | `query` | The workflow book: stored campaign runbooks for the kinds of work that take hours and go wrong in ways a result cannot show. |
| `manage_access_bypass` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the 403 and access control bypass tools (nomore403, Forbidden). |
| `manage_agent_roles` | `action`, `role_id`, `section`, `query`, `target_id`, `agent_label`, `force`, `handoff_to_role`, `note`, `assignment_id` | Adopt and read AGENT ROLES: a methodology-anchored catalogue of hunt roles (recon, mapping, scanning, bypass, analysis, support), each with a mandate, advisory tool boundaries, entry/exit criteria, a measured definition |
| `manage_attack_surface_assets` | `action`, `target_id`, `asset_type`, `asset_identifier`, `asset_identifiers`, `asset_id`, `asset_ids`, `pattern`, `detail`, `max_results`, `max_blob_chars` | Read the attack surface asset counts and list, add an asset by hand, or remove one. |
| `manage_attack_vectors` | `action`, `target_id`, `vector_id`, `insertion_point`, `method`, `domain`, `source`, `search`, `deleted`, `grade`, `reflection_status`, `max_results`, `detail`, `max_body_chars`, `raw_request`, `url`, `parameters`, `scheme`, `path`, `port`, `fragment`, `notes` | Unique Attack Vectors: consolidate the list from everything the other tools found, read it, and correct it. |
| `manage_auth_flows` | `action`, `target_id`, `flow_id`, `step_id`, `category`, `name`, `description`, `auth_type`, `base_url`, `raw_request`, `extractions`, `step_name`, `replay`, `step_order`, `step_ids`, `detail`, `max_results`, `max_body_chars`, `body_match`, `body_match_window` | Create, read, update and delete authentication flows and their ordered steps, and replay a flow against the target. |
| `manage_auth_recording` | `action`, `target_id`, `recording_id`, `name`, `category`, `base_url`, `notes`, `requests`, `ids`, `seqs`, `included`, `included_only`, `method`, `host`, `resource_type`, `pattern`, `detail`, `max_results`, `max_body_chars`, `body_match`, `body_match_window` | Record an authentication flow as it happens, or inspect and import one the browser extension recorded. |
| `manage_cache` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the web cache scanners (Web Cache Vulnerability Scanner, CacheBoom) against this target. |
| `manage_client_identifiers` | `action`, `target_id`, `endpoint_url`, `method`, `value`, `source`, `label`, `id`, `ids`, `pattern`, `max_results` | The identifier values a caller might be able to change, auto-detected from stored traffic or added by hand. |
| `manage_cmdi` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the command injection and server-side template injection scanners (Commix, SSTImap, TInjA) against the unique attack vectors of this target. |
| `manage_company_domains` | `action`, `target_id`, `tool`, `domain`, `domains`, `max_results` | List, add, prune and consolidate the root domains the Company workflow discovered, per discovery tool. |
| `manage_company_tools` | `action`, `target_id`, `tool`, `group`, `provenance`, `option`, `owned_flags`, `settings`, `replace`, `detail` | Read and change how every tool in the Company workflow is configured: amass_intel, metabigor_company, ip_port_scan, ctl_company, securitytrails_company, github_recon, shodan_company, censys_company, amass_enum_company, d |
| `manage_context` | `action`, `strategy` | Read the per-session CONTEXT BUDGET (server-output chars by tier/topic/tool, a FLOOR estimate that never gates) and record a hunting-strategy change. |
| `manage_database_bundle` | `action`, `scope_target_ids`, `url`, `file_path`, `as_base64`, `redact_secrets` | List, export, import and inspect .rs0n database bundles: a whole scope target with EVERY table it touches - recon plus the full URL workflow (crawl, endpoints, replay, flows, auth, vectors, triage, fuzz, findings) and al |
| `manage_detected_flows` | `action`, `name`, `description`, `target_id`, `flow_id`, `run_id`, `query`, `show_all`, `dry_run`, `overrides`, `include_all`, `stop_on_error`, `max_steps`, `include_bodies`, `max_results`, `max_request_chars`, `max_body_chars` | Every flow on a target, of BOTH kinds: the ones reconstructed from the capture corpus (a form POST and the page its 302 produced, an OAuth dance across three hosts) and the ones an operator assembled in the flow builder. |
| `manage_discretionary_access` | `action`, `target_id`, `object_id`, `level_id`, `name`, `description`, `notes`, `rank`, `grant_ceiling_rank`, `can_grant`, `max_results` | Model access a holder can pass on, up to their own level, such as a shared document where an admin can invite admins but a user can only invite users. |
| `manage_endpoints` | `target_id`, `action`, `urls`, `notes`, `ids`, `all`, `status`, `reason` | Add endpoints by hand, delete or restore them, sweep the measured rule-outs, or override a verdict. |
| `manage_exposed_git` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the exposed git recovery tools (git-dumper, GitTools). |
| `manage_flow_builder` | `action`, `target_id`, `flow_id`, `step_id`, `name`, `description`, `base_url`, `detected_flow_id`, `capture_ids`, `include_all`, `raw_request`, `capture_id`, `enabled`, `raw_mode`, `extractions`, `conditions`, `step_ids`, `to_position`, `max_executions`, `per_step_max_executions`, `retry_cap`, `retry_delay_ms`, `wall_clock_s`, `max_results`, `max_body_chars`, `body_match` | Build, edit and run multi-step request flows: the ordered list of raw HTTP requests, with values carried from one step into the next and conditions that branch on what the target answers. |
| `manage_flow_config` | `action`, `target_id`, `q`, `state`, `source`, `offset`, `max_results`, `endpoint_keys`, `all`, `field`, `custom_header_name`, `custom_header_value`, `custom_user_agent`, `user_agent_mode`, `max_rps`, `max_requests_per_run`, `request_timeout_s`, `max_redirects`, `follow_redirects`, `send_cookies`, `acknowledge_state_risk`, `programme_notes` | Which endpoints detection may reach, and the per-target programme requirements (mandatory header, User-Agent, rate cap, timeout, redirect depth) with per-field provenance saying whether each value was set here, inherited |
| `manage_flow_detection` | `action`, `target_id`, `pattern`, `reason`, `exclusion_id`, `methods`, `rps`, `max_requests`, `follow_redirects`, `max_redirects`, `timeout_s`, `include_query`, `send_recorded_bodies`, `max_results`, `max_body_chars`, `max_targets`, `max_skipped` | Plan and run active flow detection against a target, and manage the endpoints it must never touch. |
| `manage_fuzz` | `action`, `target_id`, `step_id`, `status`, `exclude_status`, `min_size`, `max_size`, `search`, `since_run`, `triage`, `finding_id`, `finding_ids`, `notes`, `step_ids`, `settings`, `replace`, `limit`, `offset`, `detail`, `raw_request`, `seed_endpoint_id`, `name`, `scheme`, `ffuf_mode`, `enabled`, `options`, `replace_options`, `positions`, `acknowledge`, `run_id`, `flow_id`, `flow_name`, `flow_purpose`, `flow_description`, `copy_from_id`, `make_default` | The live ffuf fuzz flow: review what a run found, change what a step sends, price it, run it and follow it. |
| `manage_goals` | `action`, `target_id`, `goal_id`, `title`, `description`, `vuln_class`, `asset_scope`, `success_criteria`, `requires_poc`, `min_severity`, `candidate_evidence`, `verdict`, `verifier_notes`, `max_results` | The engagement GOAL for a scope target: the one specific, PoC-backed objective the hunt converges on, and the one legitimate finish line. |
| `manage_graphql` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the GraphQL tools (graphql-cop, clairvoyance, graphw00f). |
| `manage_identity_patterns` | `action`, `target_id`, `pattern_id`, `name`, `category`, `description`, `raw_request`, `response_status`, `response_headers`, `response_body`, `response_time_ms`, `identifier_location`, `identifier_name`, `identifier_value`, `notes`, `detail`, `max_results`, `max_body_chars`, `body_match`, `body_match_window` | Create, read, update and delete the patterns describing how the server identifies a caller, each backed by one real HTTP request and response, and replay them. |
| `manage_lfi` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the local file inclusion tools (LFImap, LFIHunt). |
| `manage_manual_crawl` | `action`, `target_id`, `session_id`, `target_url`, `observed_out_of_scope`, `all_targets`, `scope`, `hosts`, `in_scope`, `auth_host`, `auth_reason`, `method`, `host`, `status_code`, `resource_type`, `pattern`, `graphql_only`, `with_response_body`, `with_request_body`, `category`, `unique_endpoints`, `detail`, `max_results`, `max_body_chars`, `body_match`, `body_match_window` | Drive and read the manual crawl: start or stop a recording session, list sessions, and read the captures, the endpoints they produced, and the subset that looks like an authentication exchange. |
| `manage_mcp_config` | `action`, `max_results`, `result_truncation_length`, `enabled`, `port`, `confirm_disruptive` | Read or change the MCP server own settings: default result caps, truncation length, and (guarded) whether it runs and on which port. |
| `manage_misc` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the Miscellaneous tools (Upload_Bypass, jwt_tool, pphack). |
| `manage_network_ranges` | `action`, `source`, `scan_id`, `range_id`, `max_results` | Read the CIDR ranges and ASN records one Amass Intel or Metabigor scan discovered, and delete ranges before the IP/port scan consumes them. |
| `manage_notes` | `action`, `target_id`, `note_id`, `title`, `content`, `pattern`, `max_results`, `max_content_chars` | Create, read, update and delete free-text notes on a scope target: working theories, what has already been tried, what to come back to. |
| `manage_oob_webhook` | `action`, `provider`, `listening_url`, `results_url`, `auth_header`, `api_key`, `collector_label`, `collector_host`, `wildcard_dns`, `poll_after_param`, `clear_api_key`, `clear_auth_header`, `send_canary` | Read, configure, sync, and test the global Out-of-Band (OOB) & Webhook receiver inherited by SSRF / Open Redirect scans across all targets. |
| `manage_param_enum` | `action`, `target_id`, `tool`, `endpoint_ids`, `verb`, `mode`, `all`, `include_scripts` | See and control which endpoints the hidden-parameter tools (Arjun, x8) scan. |
| `manage_policy_access` | `action`, `target_id`, `entity_id`, `permission_id`, `instance_id`, `name`, `key`, `subject`, `description`, `notes`, `sort_order`, `settings`, `detail`, `max_results` | Model an application that grants each permission individually: policy entities, their full permission list, and specific configured instances. |
| `manage_redirect` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the open redirect and SSRF tools (REcollapse framework SSRF/redirect probe, Nuclei DAST, and SSRFmap). |
| `manage_request_variants` | `action`, `target_id`, `method`, `host`, `path`, `request_sig`, `response_sig`, `name`, `max_results` | The VARIANTS of a target's endpoints. |
| `manage_request_versions` | `action`, `target_id`, `capture_id`, `version_id`, `parent_version_id`, `label`, `raw_request`, `base_url`, `raw_mode`, `max_results`, `max_request_chars`, `max_body_chars`, `body_match`, `body_match_window`, `include_raw_response` | Version history for a replayed request. |
| `manage_role_access` | `action`, `target_id`, `role_id`, `action_id`, `name`, `description`, `sort_order`, `cells`, `detail`, `max_results` | Model role-based access as a matrix of roles by actions. |
| `manage_scope_rules` | `action`, `target_id`, `rule_id`, `typed`, `note`, `confirm_wide` | Author and read the scope rules for a target: the pattern-capable boundary that decides what the crawl records and what the scanners may contact. |
| `manage_sensitive_leak` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the discovery tools for leaked data and secrets (snallygaster, Mantra, TruffleHog). |
| `manage_session_keeper` | `action`, `target_id`, `keeper_id`, `name`, `target_url`, `cadence_seconds`, `enabled`, `login_url`, `fill_sequence`, `success_probe`, `auto_login_enabled`, `login_username`, `login_password` | Durable headless session keeper: a framework-run headless browser that holds the IdP session, reloads the UNMODIFIED SPA so the app re-mints its own short-lived bearer, and harvests it into the session-token store on a l |
| `manage_session_tokens` | `action`, `target_id`, `token_id`, `auth_flow_id`, `name`, `keeper_name`, `token_type`, `token_role`, `header_name`, `cookie_name`, `param_name`, `value_prefix`, `token_value`, `scope_domains`, `cookie_path`, `cookie_domain`, `cookie_secure`, `cookie_httponly`, `cookie_samesite`, `expires_at`, `is_active`, `notes`, `auto_refresh`, `refresh_flow_id`, `refresh_strategy`, `refresh_transport`, `raw`, `max_results` | Create, read, update and delete session tokens, set which are active, and parse a raw Set-Cookie line, Cookie header or Authorization header into properly scoped tokens. |
| `manage_smuggling` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the request smuggling and desync scanners (smugglex, http2smugl). |
| `manage_sqli` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the SQL injection scanners (sqlmap, Ghauri, SQLiDetector) against the unique attack vectors of this target. |
| `manage_threat_model` | `action`, `target_id`, `threat_id`, `flow_id`, `note`, `note_id`, `note_title`, `note_content`, `category`, `url`, `one_sentence`, `summary`, `attack_id`, `attack_custom_name`, `authenticated`, `severity`, `test_status`, `mechanism`, `target_object`, `steps`, `security_controls`, `impact_customer_data`, `impact_attacker_scope`, `impact_company_reputation`, `pattern`, `detail`, `max_results`, `max_note_content_chars` | Create, read, update and delete threat model entries for a target, and MAP A FLOW ONTO A THREAT so the claim carries the request sequence that demonstrates it. |
| `manage_threat_model_notes` | `collection`, `action`, `target_id`, `row_id`, `name`, `content`, `url`, `pattern`, `detail`, `max_results` | Create, read, update and delete the four supporting threat-model collections: application question answers, mechanism examples, notable objects and security control notes. |
| `manage_tool_config` | `action`, `tool`, `target_id`, `config`, `replace`, `include_field_reference` | Read or write the saved configuration for any URL-workflow tool: ffuf, arjun, x8, nuclei, katana, gospider, linkfinder, waybackurls or gau. |
| `manage_vector_selection` | `action`, `target_id`, `category`, `tool`, `tools`, `grade`, `reflection_status`, `vector_ids` | See and control which attack vectors each vector-testing scanner runs against, per tool, across all twelve sections (xss, sqli, cmdi, redirect-ssrf, lfi, cache, smuggling, access-bypass, graphql, sensitive-leak, exposed- |
| `manage_waf_probe` | `target_id`, `action`, `scan_id`, `max_results` | Abort a running probe, check the 24-hour trip ledger, or list past runs. |
| `manage_wildcard_tools` | `action`, `target_id`, `tool`, `group`, `provenance`, `option`, `settings`, `replace`, `detail` | Read and change how every tool in the Wildcard workflow is configured: amass, sublist3r, assetfinder, gau, ctl, subfinder, httpx, shuffledns, cewl, gospider, subdomainizer, nuclei-screenshot, metadata and nuclei. |
| `manage_wordlists` | `action`, `name`, `content`, `words`, `wordlist_id`, `max_results` | List, upload and delete the FFUF wordlists available to endpoint, header and cookie fuzzing. |
| `manage_xss` | `action`, `search`, `target_id`, `tool`, `tools`, `settings`, `replace`, `finding_id`, `triage` | Configure and run the XSS scanners (Dalfox, domdig, xssFuzz) against the unique attack vectors of this target. |
| `populate_burp` | `action`, `urls`, `target_id`, `endpoint`, `max_urls` | Push discovered live web servers, an arbitrary URL list, or an uploaded API spec through the configured Burp Suite proxy so they land in its sitemap. |
| `query_amass_results` | `target_id`, `tier`, `scan_id`, `provider`, `max_results` | Read what an Amass scan found beyond the subdomain list: cloud domains (the AWS/Azure/GCP takeover and open-bucket candidates), and the Infrastructure Map tiers (ASN, service provider, subnet) that establish whether a ne |
| `query_attack_surface_assets` | `target_id`, `max_results` | Query consolidated attack surface assets for a target |
| `query_by_cidr` | `target_id`, `cidr`, `asn`, `organization`, `max_results` | Search network ranges by CIDR block, ASN, or organization name |
| `query_by_tech_stack` | `target_id`, `technologies`, `match_all`, `max_results` | Find URLs running specific technology stacks (e.g. |
| `query_cloud_assets` | `target_id`, `provider`, `max_results` | Query discovered cloud assets (AWS, Azure, GCP) for a target |
| `query_company_domains` | `target_id`, `max_results` | List discovered company domains from Company workflow |
| `query_company_enumeration` | `dataset`, `scan_id`, `target_id`, `max_results` | Read the Company workflow result sets: Amass Enum cloud domains, DNSx records, Katana cloud assets, the on-prem live web servers and discovered IPs, and the Company metadata enrichment, plus the raw per-domain tool outpu |
| `query_consolidated_endpoints` | `target_id`, `verdict`, `testable`, `content_class`, `method`, `source`, `reach`, `pattern`, `include_deleted`, `include_parameters`, `detail`, `max_results` | The consolidated endpoint list with each row's validation verdict, filterable by verdict, testability, content class, discovery source, verb or URL pattern. |
| `query_discovered_ips` | `scan_id`, `max_results` | List discovered live IPs from an IP/port scan |
| `query_dns_records` | `scan_id`, `record_type`, `max_results` | Query DNS records from an Amass scan by record type |
| `query_endpoints` | `target_id`, `source`, `pattern`, `max_results` | Query raw endpoints as the crawlers found them (katana, linkfinder, waybackurls, gau, gospider, ffuf). |
| `query_live_servers` | `target_id`, `scan_id`, `technology`, `status_code`, `search`, `max_results` | Search live web servers discovered via IP/port scans, filter by technology/status/keyword |
| `query_network_ranges` | `target_id`, `max_results` | List consolidated network ranges (CIDR blocks) with ASN and organization data |
| `query_nuclei_findings` | `target_id`, `min_severity`, `severity`, `search`, `max_results` | Search Nuclei vulnerability findings with filtering. |
| `query_parameters` | `target_id`, `tool`, `max_results` | Query discovered HTTP parameters from arjun or x8 scans |
| `query_subdomains` | `target_id`, `pattern`, `max_results` | Search consolidated subdomains for a Wildcard target with optional pattern filter |
| `query_target_urls` | `target_id`, `status_code`, `technology`, `has_ssl_issues`, `min_roi_score`, `search`, `max_results` | Search target URLs with filters for status code, technology, SSL issues, ROI score |
| `query_technologies` | `target_id` | List all unique technologies detected across target URLs |
| `read_docs` | `path`, `offset`, `limit` | Read one Ars0n Framework documentation page, a window at a time (1-based line offset and limit, with a 20,000-character ceiling). |
| `read_knowledge_file` | `path`, `offset`, `limit` | Read one knowledge base file, a window at a time. |
| `replay_auth_flow` | `flow_id` | Run an entire auth flow end-to-end in order using one shared cookie jar (session carries across steps), re-recording every step's response. |
| `replay_auth_flow_step` | `step_id` | Re-send a single step to the target and re-record its response, seeding cookies from earlier steps. |
| `replay_request` | `action`, `target_id`, `capture_id`, `finding_id`, `category`, `tool`, `include_canary`, `include_response`, `query`, `max_results`, `offset`, `include_tree`, `max_tree_nodes`, `raw_request`, `base_url`, `raw_mode`, `follow_redirects`, `max_redirects`, `max_request_chars`, `max_body_chars`, `body_match`, `body_match_window`, `include_raw_response` | The repeater. |
| `run_company_workflow` | `target_id`, `phases` | Run the Company recon workflow (network discovery, IP port scan, domain discovery, consolidation, httpx, metadata, nuclei). |
| `run_endpoint_scan` | `target_id`, `wait`, `timeout_seconds`, `acknowledge` | Run the combined endpoint scan: validate each consolidated endpoint against a control taken from its own directory to separate real pages from the target's catch-all, then investigate everything validation did not rule o |
| `run_scan` | `target_id`, `tool`, `extra_params` | Run any individual scanning tool against a target. |
| `run_url_workflow` | `target_id`, `phases` | Run the URL recon workflow (URL discovery with katana/linkfinder/waybackurls/gau/gospider, endpoint consolidation, FFUF fuzzing, parameter discovery, nuclei). |
| `run_waf_probe` | `target_id`, `url`, `preset`, `config`, `targets`, `wait`, `timeout_seconds` | Run the Routing & WAF Probe. |
| `run_wildcard_workflow` | `target_id`, `phases` | Run the Wildcard recon workflow (subdomain discovery, consolidation, httpx probing, metadata, nuclei). |
| `search_all` | `target_id`, `search_term`, `max_results` | Full-text search across subdomains, URLs, company domains, and Nuclei findings for a single target |
| `search_docs` | `query`, `section`, `max` | Search the built-in Ars0n Framework documentation (install, workflows, tools, settings, API, troubleshooting, and lessons). |
| `search_global` | `search_term`, `max_results` | Search across ALL scope targets for a term - searches subdomains, URLs, company domains, network ranges, and Nuclei findings |
| `search_knowledge_base` | `query`, `max`, `category`, `attack_id`, `tech`, `surface`, `auth_state`, `severity`, `min_bounty`, `program` | Search the vendored bug bounty knowledge base by literal substring OR structured facets (attack_id from attackCatalog.json, tech stack, attack surface, auth_state, severity, min_bounty, program) across 732 offline-enrich |
| `set_ai_api_key` | `provider`, `api_key_name`, `api_key`, `organization_id`, `project_id`, `endpoint` | Add or update an AI provider API key (e.g. |
| `set_api_key` | `tool_name`, `api_key_name`, `api_key`, `app_id`, `app_secret` | Add or update a recon-tool API key (e.g. |
| `start_auto_scan` | `target_id`, `scan_type` | Start an automated scan session for a target (runs the full workflow automatically) |
| `update_auth_flow` | `flow_id`, `name`, `description`, `auth_type`, `base_url`, `category` | Update an auth flow's name, description, auth_type, base_url, or category. |
| `update_auth_flow_step` | `step_id`, `raw_request`, `name`, `step_order`, `extractions`, `interaction` | Update a step's raw request, name, order, capture rules (extractions: omit to leave alone, [] to clear), or refresh interaction (interaction: omit to leave alone, {kind:"none"} to clear). |
| `update_roi_score` | `url_id`, `roi_score` | Update the ROI score (0-100) of a target URL to prioritize it for bug bounty |
| `update_settings` | `amass_rate_limit`, `httpx_rate_limit`, `subfinder_rate_limit`, `gau_rate_limit`, `sublist3r_rate_limit`, `ctl_rate_limit`, `shuffledns_rate_limit`, `cewl_rate_limit`, `gospider_rate_limit`, `subdomainizer_rate_limit`, `nuclei_screenshot_rate_limit`, `custom_user_agent`, `custom_header`, `burp_proxy_ip`, `burp_proxy_port`, `burp_api_ip`, `burp_api_port`, `burp_api_key` | Update framework settings - per-tool rate limits, custom user-agent/header, and Burp Suite proxy/API config. |
| `whats_next` | `target_id` | WHAT TO DO NEXT ON THIS TARGET, decided from the target's actual stored data rather than from a checklist. |
<!-- /generated -->

## Notes

Every MCP call is authenticated and checked against your token scopes (`mcp:read`, `mcp:hunt`, `mcp:secrets`) and target ACLs. Active hunting tools also enforce the operator goal gate.

## Related pages

- [Connect Claude Code](./connect-claude-code.md)
- [Choose what it may do](./choose-what-it-may-do.md)
- [Agent roles](./agent-roles.md)
