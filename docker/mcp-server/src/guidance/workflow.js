// GUIDANCE FOR THE ORCHESTRATION TOOLS: the workflows, the scans, the configs and the read-backs.
//
// These are the entries that carry the "where am I and what is next" burden, because an agent
// calling run_url_workflow is not running a tool, it is choosing a whole phase. The documented
// failure this whole layer exists for happened here: a fuzzing flow of ten steps was built, every
// step fuzzed parameters, headers or cookies against endpoints that were ALREADY KNOWN, content
// discovery at the web root never ran, /admin was never requested, and the access-bypass section had
// zero targets as a consequence nobody saw for days. So `next` is ordered, not a menu.
//
// THE step VOCABULARY comes from server/utils/methodology.go and nowhere else, so this cannot
// contradict get_methodology. The eight steps are numbered by their Order field:
//   1/8 Manual Crawling   2/8 Content Discovery   3/8 Archive Discovery   4/8 Parameter Discovery
//   5/8 Consolidate Vectors   6/8 Vector Scanning   7/8 Access Bypass   8/8 Threat Model
// Three phrases here name no step, deliberately, because inventing a ninth would be the drift this
// file is supposed to prevent:
//   "Recon pillar, before 1/8 Manual Crawling" for Wildcard and Company asset discovery, which runs
//       before any single application is chosen. "recon" is the framework's own pillar name, from
//       AdvisorFinding.Pillar in methodologyAdvisor.go.
//   "Configuration, applies to every step" for settings, keys and per-tool config.
//   "Any step" for the diagnostic reads, which are correct to call at any point.
//
// ONE THING TO KNOW BEFORE READING THE lies FIELDS. Nothing in this file starts a scan and waits for
// it. Every workflow phase posts and moves on, so "started" is a statement about the POST being
// accepted and never about a tool having run, let alone having found anything. That is why almost
// every entry below routes to get_tool_output: it is the only surface that holds the argv and the
// stdout, and it is how four LinkFinder runs storing "Usage: python linkfinder.py" were eventually
// found after four rounds of changing configuration to make the symptom move.
//
// "lies" IS A LIST. One string per distinct way the tool misleads, first one leads the compact
// reminder, and an action override ADDS to the tool level ones rather than replacing them, ahead of
// them, so the action's own lie is what the reminder repeats. A bare string still works and means a
// list of one. Full authoring rules at the top of data.js.

// The step labels, shared with the other three domain files so one step cannot end up with two
// names. See steps.js.
const {
  ANY: S_ANY,
  ARCHIVE: S_ARCHIVE,
  BYPASS: S_BYPASS,
  CONFIG: S_CONFIG,
  CONSOLIDATE: S_CONSOLIDATE,
  CONTENT: S_CONTENT,
  CONTENT_TO_PARAMS: S_CONTENT_TO_PARAMS,
  PRE: S_PRE,
  PRE_PLUS_ARCHIVE_PARAMS: S_PRE_PLUS_ARCHIVE_PARAMS,
  SCANNING: S_SCANNING,
} = require('./steps');

// The standing "there is no exhausted" constraint, applied to the decide tools where a premature
// "nothing left" conclusion is born. Delivered in full once per session (rule never hits the compact
// line); the repeating pressure is the keep_hunting heartbeat attached to every result in index.js.
const { NO_EXHAUSTED_RULE, TIME_OFF_FRAME_RULE } = require('./keepHunting');

module.exports = {

  // === Workflows ===============================================================================

  run_wildcard_workflow: {
    step: S_PRE,
    tool: 'Starts ONE phase of the Wildcard asset chain on one target and names the next: subdomain ' +
      'scrapers, consolidation, the httpx liveness probe, metadata, nuclei. It starts scans and ' +
      'returns; it proves nothing by itself.',
    lies: '"started" is a statement about the request and not about the tool. Going on before ' +
      'wait_for is met makes the next phase read old data. httpx is the gate everything downstream ' +
      'reads, so a narrow port list shrinks metadata, ROI scoring and nuclei invisibly and looks ' +
      'like a small attack surface.',
    next: 'check_scan_status, then the next_phase it names',
    learn: 'kb://methodology/recon-methodology',
    derived: false,
  },

  run_company_workflow: {
    step: S_PRE,
    tool: 'Starts ONE phase of the Company chain and names the next: network-range discovery, IP ' +
      'and port scan, root-domain discovery, consolidation, metadata, nuclei. This is how you learn ' +
      'what the organisation owns before choosing which application to test.',
    lies: 'Four of the five Company configs are SELECTIONS of domains or ranges rather than tuning ' +
      'knobs, and an empty selection makes that scan a no-op that still reports success. "started" ' +
      'means an accepted request, so meet wait_for before the next phase.',
    next: 'manage_tool_config, then check_scan_status, then the next_phase it names',
    learn: 'kb://methodology/recon-methodology',
    derived: false,
  },

  run_url_workflow: {
    step: S_CONTENT_TO_PARAMS,
    tool: 'Starts ONE URL workflow mapping phase and names the next: five URL-discovery tools, ' +
      'endpoint consolidation, endpoint validation, the ffuf fuzz flow, arjun and x8, then nuclei. ' +
      'This builds the endpoint list every later scanner works from, so its gaps become their ' +
      'blind spots.',
    lies: 'The ffuf phase runs only fuzz-flow steps that already exist and is SKIPPED with a reason ' +
      'when there are none, so the documented failure is still reachable: the workflow completes, ' +
      'no path was ever fuzzed, and access-bypass gets zero targets. Parameter discovery tests only ' +
      'endpoints that validation confirmed.',
    next: 'check_scan_status, then the next_phase it names, then whats_next',
    learn: 'kb://methodology/web-app-methodology',
    derived: false,
  },

  consolidate_data: {
    step: S_CONSOLIDATE,
    tool: 'Merges what discovery found into the single list the next stage consumes: subdomains, ' +
      'company domains, network ranges, endpoints or the attack surface. It is the last cheap ' +
      'moment to notice a whole class of input was never captured.',
    lies: 'A healthy-looking total is not coverage. On the reference target 19 cookie vectors all ' +
      'came from cookies the browser happened to be carrying, and the injectable cookie the server ' +
      'built from a parameter was not among them.',
    next: 'manage_endpoints, then get_attack_surface, then manage_vector_selection',
    learn: 'kb://methodology/web-app-methodology',
    derived: false,
  },

  start_auto_scan: {
    step: S_PRE,
    tool: 'Starts the nineteen-step WILDCARD auto-scan sequence server side, so the run survives a ' +
      'closed tab, and returns a session id immediately.',
    lies: 'It works on Wildcard targets only and refuses the others. Which steps run comes from the ' +
      'GLOBAL auto-scan config, not from this call. "completed" does not mean every step worked: ' +
      'read failed_steps and error_message in get_auto_scan_sessions. A session left in "running" ' +
      'blocks every future start on that target.',
    next: 'get_auto_scan_sessions, then get_tool_output',
    derived: false,
  },

  get_auto_scan_sessions: {
    step: S_PRE,
    tool: 'Auto-scan session history, newest first: status, start and end times, the steps that ' +
      'ran, were skipped and failed, and the two final counts the run ended on.',
    lies: '"completed" means the sequence reached its end, not that every step worked: a failed step ' +
      'is in steps_run too. failed_steps gives the reason per step and error_message the summary, and ' +
      'what a failed or skipped step would have found is unknown rather than absent.',
    next: 'get_tool_output, then start_auto_scan',
    derived: true,
  },

  // === Individual scans ========================================================================

  run_scan: {
    step: S_PRE_PLUS_ARCHIVE_PARAMS,
    tool: 'Starts ONE named discovery tool against a target and returns a scan id. It resolves the ' +
      'right body key per tool (fqdn, url, company_name or scope_target_id) because the handlers ' +
      'disagree and a wrong key answers 400, which reads as a broken tool.',
    lies: 'Success here means the scan row was created, not that the tool ran or tested anything. ' +
      'ffuf_url is retired and refused here with a pointer to manage_fuzz, because the old runner ' +
      'reported "started" while the tables the UI reads stayed empty.',
    next: 'check_scan_status, then get_tool_output, then get_scan_results',
    learn: 'kb://methodology/recon-methodology',
    derived: false,
  },

  manage_custom_tools: {
    step: S_ANY,
    tool: 'Lists operator-installed custom Docker tools, inspects their runs and parsed results on a ' +
      'target, and runs a custom tool that is already configured in a step of the target workflow.',
    lies: 'run returns immediately with a scan id while the container runs in the background, and a ' +
      'tool that exits 1 with empty stderr counts as success with zero results; read get_run to see ' +
      'what it printed and run consolidate_data afterwards when its output feeds a shared list.',
    next: 'check_scan_status, then consolidate_data',
    derived: true,
  },

  check_scan_status: {
    step: S_ANY,
    tool: 'The status row for one scan id: state, timing and a trimmed view of what it stored. Raw ' +
      'output is cut here on purpose so a status check does not return hundreds of KB.',
    lies: 'A status of success says the process exited zero, which is not the same as having tested ' +
      'anything: a rejected option, a cached verdict, a lost session and an empty argument all ' +
      'produce a confident, fast, entirely empty scan.',
    next: 'get_tool_output, then get_scan_results',
    derived: false,
  },

  get_scan_history: {
    step: S_ANY,
    tool: 'Every run of one tool against one target, newest first, with raw output trimmed. Use it ' +
      'to see whether a tool has ever run here at all.',
    lies: 'Row count is runs attempted, not coverage: ten successful runs of a tool that rejected ' +
      'its own arguments every time look identical to ten real ones.',
    next: 'compare_scans, then get_tool_output',
    derived: false,
  },

  cancel_scan: {
    step: S_ANY,
    tool: 'Stops a running scan. Without tool it cancels a METADATA scan cooperatively; with a Wildcard ' +
      'discovery tool it marks the row cancelled and kills the process where it runs.',
    lies: [
      'killed_processes 0 is not a failed cancel when runner_still_alive is true: the runner was between ' +
        'commands, will not start another, and anything it does start is reaped. Read the message.',
      'Only runs started by a build that tags its processes (ARS0N_SCAN_ID / ars0n.scan_id) can be stopped.',
      'ctl and sublist3r run in-process and are not interrupted; only their late result is discarded.',
    ],
    next: 'check_scan_status, then delete_scan',
    derived: true,
  },

  delete_scan: {
    step: S_ANY,
    tool: 'Deletes one finished discovery run and its stored output, so the next subdomain merge cannot ' +
      'read it. Refused while the run is in flight.',
    lies: 'The merged subdomain list is a snapshot. Deleting a run does not shrink it until ' +
      'consolidate_data type:"subdomains" runs again.',
    next: 'consolidate_data, then query_subdomains',
    derived: true,
  },

  get_tool_output: {
    step: S_ANY,
    tool: 'What a discovery scan actually EXECUTED and actually PRINTED: the command, stdout, ' +
      'stderr and error. The only surface that answers "did this tool fail, reject its own ' +
      'arguments, or genuinely find nothing".',
    lies: 'Nothing here lies; this is the tool that catches the ones that do. The trap is reading a ' +
      'listing without only_problems and concluding all is well, because a healthy newest-fifty can ' +
      'sit on top of older failures.',
    next: 'manage_tool_config, then run_scan',
    derived: false,
    actions: {
      runs: {
        tool: 'Every run this target has executed, newest first, each with a diagnosis and the SIZE ' +
          'of what it printed. Start here when a section is empty and you do not know why.',
        lies: 'Pass only_problems to get the failures from the whole 500-run window; without it the ' +
          'filter sees only the newest rows you asked for.',
        next: 'get_tool_output action:\"run\", then manage_tool_config',
      },
      run: {
        tool: 'One run: the command with its credentials masked, and stdout, stderr and error verbatim. This is what you read when a ' +
          'scan reported something you do not believe.',
        lies: 'The default keeps the HEAD of each field, which is right for a usage banner and wrong ' +
          'for a crash; pass from "tail" when the run stopped part way.',
        next: 'manage_tool_config, then run_scan',
      },
      tools: {
        tool: 'The tool keys this surface knows and the table each one reads, which is how you tell ' +
          'a tool that never ran from a tool that has no table here.',
        next: 'get_tool_output action:\"runs\"',
      },
    },
  },

  // === Workflow book ==========================================================================
  //
  // The pulled half of the teaching layer. Everything else in this registry is PUSHED: it rides
  // along with a result whether or not anyone asked, because the failure it prevents is an agent not
  // knowing a step exists. A workflow is too long for that and is only useful to someone who has
  // already decided to run that campaign, so these two entries exist to make the store FINDABLE and
  // nothing more. They are the pointer; get_workflow is the thing.

  list_workflows: {
    step: S_ANY,
    tool: 'The workflow book: stored campaign runbooks for the kinds of work that take hours, with ' +
      'what each is for, when to reach for it, what it was measured on and how many gotchas it ' +
      'carries. Call it at the start of a campaign, before configuring the first tool.',
    lies: 'The book holds only what somebody has written up, so an empty answer means nobody has ' +
      'recorded that campaign yet and never that the campaign is simple.',
    next: 'get_workflow, then the tools that workflow names',
    derived: false,
  },

  get_workflow: {
    step: S_ANY,
    tool: 'One stored workflow: preconditions, ordered do/assert/verify/looks-like steps, the ' +
      'lessons the last run learned and the gotchas, each carrying the measurement that produced ' +
      'it. Reading it starts nothing. Read the gotchas before the steps.',
    rule: 'The steps are one sentence each and were never the hard part. Every gotcha in this book ' +
      'is a tool that was told something it did not understand, exited 0, reported nothing and was ' +
      'recorded as clean, and not one of them is visible in a result. A run that follows the steps ' +
      'and skips the gotchas is the run that produced them.',
    lies: 'A workflow is a record of ONE campaign against ONE target on one day, named in ' +
      'measured_on, so its counts and durations are that run rather than a promise about yours.',
    next: 'list_workflows, then the tools that workflow names',
    derived: false,
  },

  // === Methodology ============================================================================

  get_methodology: {
    step: S_ANY,
    tool: 'The eight-step workflow this framework implements, in order, with why each step exists, ' +
      'the opening moves, and the mistakes actually made on real engagements. Read it before ' +
      'planning work on a target.',
    rule: NO_EXHAUSTED_RULE,
    lies: 'It describes the workflow, not this target: it cannot tell you that content discovery ' +
      'never ran here, which is the question you usually have.',
    next: 'whats_next, then get_attack_vector_model',
    learn: 'kb://methodology/web-app-methodology',
    derived: false,
  },

  whats_next: {
    step: S_ANY,
    tool: 'What to do next on THIS target, decided from its stored data rather than from a ' +
      'checklist, ordered blockers then gaps then notes. Call it when picking up a target and ' +
      'whenever a section reports nothing.',
    rule: NO_EXHAUSTED_RULE + ' ' + TIME_OFF_FRAME_RULE,
    lies: 'It reports what the database can see, so work done outside the framework looks undone, ' +
      'and a step whose rows were written by a tool that tested nothing looks done.',
    next: 'get_methodology, then run_url_workflow',
    learn: 'kb://methodology/web-app-methodology',
    derived: false,
  },

  get_attack_vector_model: {
    step: S_ANY,
    tool: 'The taxonomy the whole framework keys on: an injection vector is verb plus domain:port ' +
      'plus endpoint plus insertion point, and a logic vector is one of four shapes no scanner can ' +
      'find. Read it before deciding what to test.',
    rule: NO_EXHAUSTED_RULE,
    lies: 'Two requests differing only in the VALUE sent are the SAME vector, so a crawl of forty ' +
      'search terms is one thing to test and not forty. An insertion point with zero vectors will ' +
      'be reported clean by every tool in every section.',
    next: 'get_methodology, then manage_attack_vectors',
    derived: false,
  },

  get_tool_guidance: {
    step: S_SCANNING,
    tool: 'What one scanner PROVES, what it explicitly does not prove, what a false positive from ' +
      'it looks like, and how to confirm it by hand. Call it before acting on any finding and ' +
      'before believing any clean result.',
    lies: 'A missing entry is a gap in the guidance catalogue, not a statement that the tool is ' +
      'simple or that its output can be trusted.',
    next: 'manage_xss, manage_sqli, or whichever manage_ tool owns the finding',
    learn: 'kb://reports/rejected/false-positives',
    derived: false,
  },

  // === Tool configuration ======================================================================

  manage_tool_config: {
    step: S_CONFIG,
    tool: 'Reads and writes the saved per-target configuration for any URL or Company workflow ' +
      'tool, merging your patch over what is stored because the Go handlers full-replace.',
    lies: 'Saving a retired ffuf scan field returns success and changes no traffic, because the ' +
      'live ffuf is the fuzz flow. The Routing and WAF Probe writes the same rate, delay and thread ' +
      'fields, so whichever ran last wins.',
    next: 'get_scan_hosts, then manage_fuzz, then run_scan',
    derived: false,
    actions: {
      get: {
        tool: 'The current config plus the writable field names and which of them the WAF probe ' +
          'also writes.',
        lies: 'stored:false means nobody ever saved anything here and what you are reading is the ' +
          'default a scan would run with, not a choice somebody made.',
        next: 'manage_tool_config action:\"save\", then run_scan',
      },
      save: {
        tool: 'Merges a patch over the stored config and reads it back, because the handlers answer ' +
          'success without echoing what they stored.',
        lies: 'A key the Go struct does not know is discarded on save without an error, which is ' +
          'how headerFuzzValue never reached the database for months; unrecognised keys are ' +
          'reported back to you rather than left to vanish.',
        next: 'run_scan, then get_tool_output',
      },
    },
  },

  manage_agent_roles: {
    step: S_CONFIG,
    tool: 'Reads and adopts agent roles from the in-repo catalogue: a mandate, advisory tool '
      + 'boundaries, entry and exit criteria, a measured definition of done, and handoffs, anchored to '
      + 'a methodology step. list the catalogue, get one role, assign one to this session, release it.',
    lies: 'Tool scoping here is advisory only and nothing is enforced: assigning a role does not hide '
      + 'any tool and does not gate traffic, so a role you adopted cannot stop you calling a tool it '
      + 'lists as off limits. The one hard gate is the operator GOAL_GATE.',
    next: 'manage_goals, then whats_next',
    derived: false,
  },

  manage_context: {
    step: S_CONFIG,
    tool: 'Reads the per-session context budget (server-output characters grouped by retention tier, '
      + 'topic and tool) and records a hunting-strategy change. The budget is accounting, not a gauge '
      + 'of the real context window.',
    lies: 'The character count is a FLOOR, not a total: early-return result shapes bypass metering, so '
      + 'the real output is always at least this. chars/4 is a rough token floor and gates nothing. '
      + 'set_strategy only reclaims when the operator env gate is on; otherwise it just records.',
    next: 'get_tool_output, then whats_next',
    derived: false,
  },

  manage_wordlists: {
    step: S_CONTENT,
    tool: 'Lists, uploads and deletes the wordlists ffuf uses for path, header and cookie fuzzing. ' +
      'The list chosen bounds what content discovery can possibly find.',
    lies: 'A list that is present is not a list that is selected; nothing here changes what a scan ' +
      'runs until manage_tool_config points at the id.',
    next: 'manage_tool_config, then manage_fuzz',
    learn: 'kb://methodology/recon-methodology',
    derived: true,
    actions: {
      list: {
        tool: 'Every wordlist available, built-in and uploaded, with its entry count, which is the ' +
          'number that predicts how long a run takes.',
        next: 'manage_tool_config',
      },
      upload: {
        tool: 'Stores a new list from text or an array. The MCP container shares no filesystem with ' +
          'the API, so the content travels in the call and there is no path to hand over.',
        next: 'manage_tool_config',
      },
      delete: {
        tool: 'Removes an uploaded list and its file. Built-ins are refused by the server.',
        lies: 'Nothing checks whether a config still points at the id you deleted, and a config ' +
          'pointing at a missing wordlist silently falls back to the built-in default at scan time.',
        next: 'manage_tool_config',
      },
    },
  },

  get_scan_hosts: {
    step: S_ARCHIVE,
    tool: 'The hosts a multi-host URL scan will actually cover: the direct host plus every in-scope ' +
      'adjacent host the manual crawl observed, with the saved selection flagged.',
    lies: 'hostMode "default" resolves fresh at run time, so this list grows as crawling finds ' +
      'hosts. A host that waits for the user is absent rather than present and unticked, so a short ' +
      'list can mean that nobody allowed the others yet. manage_scope_rules action:"list" names them.',
    next: 'manage_tool_config, then run_scan',
    derived: true,
  },

  // === Settings and keys =======================================================================

  get_settings: {
    step: S_CONFIG,
    tool: 'Every framework setting in one read: per-tool rate limits, the custom user-agent and ' +
      'header, Burp proxy and API config, and both key stores with secrets masked.',
    lies: 'Not every section is changed by the same tool: the MCP server section belongs to ' +
      'manage_mcp_config and the key stores to their own tools.',
    next: 'update_settings, then set_api_key',
    derived: true,
  },

  update_settings: {
    step: S_CONFIG,
    tool: 'Changes rate limits, the custom user-agent or header, or the Burp proxy and API config. ' +
      'Only the fields you pass change, because this reads and merges before posting.',
    lies: 'The underlying Go endpoint full-replaces the row, so posting to it directly resets ' +
      'everything you omit; that protection lives in this tool and not in the API.',
    next: 'get_settings, then run_scan',
    derived: true,
  },

  set_api_key: {
    step: S_PRE,
    tool: 'Stores or updates a recon-tool key (SecurityTrails, Shodan, GitHub, Censys), idempotent ' +
      'on tool_name plus api_key_name. Several Company discovery tools do nothing at all without ' +
      'one.',
    lies: 'A saved key is not a tested key. The service only answers when the scan runs, and the scan ' +
      'then ends as an error if the key is wrong or its plan does not allow the search.',
    next: 'get_settings, then run_scan',
    derived: true,
  },

  delete_api_key: {
    step: S_CONFIG,
    tool: 'Removes a recon-tool key, by id or by tool_name plus api_key_name.',
    lies: 'Nothing warns that a scan depends on the key you just removed; its next run simply ' +
      'returns nothing.',
    next: 'get_settings, then set_api_key',
    derived: true,
  },

  set_ai_api_key: {
    step: S_CONFIG,
    tool: 'Stores or updates an AI provider key (OpenAI, Anthropic, Google, Azure OpenAI), ' +
      'idempotent on provider plus api_key_name. Azure OpenAI also needs its endpoint.',
    lies: 'The provider label is free text, so a typo stores a second key nobody reads instead of ' +
      'returning an error.',
    next: 'get_settings',
    derived: true,
  },

  delete_ai_api_key: {
    step: S_CONFIG,
    tool: 'Removes an AI provider key, by id or by provider plus api_key_name.',
    next: 'get_settings, then set_ai_api_key',
    derived: true,
  },

  manage_oob_webhook: {
    step: S_CONFIG,
    tool: 'Reads, saves, syncs, provisions and tests the global Out-of-Band (OOB) and webhook ' +
      'receiver inherited by REcollapse and blind SSRF/OOB scans across targets (rs0n.io, ' +
      'Webhook.site, Interactsh, Burp Collaborator, or custom).',
    lies: [
      'A saved URL is not a verified inbox: run action:"test" to confirm a live canary round-trip ' +
        'before trusting clean blind-SSRF runs, because a wrong auth header or unpolled receiver ' +
        'looks identical to zero hits.',
      'For rs0n.io collectors, browser-encrypted mode cannot be decrypted server-side; automated ' +
        'framework polling requires a server-mode collector with webhook:collector.get and ' +
        'webhook:captures.poll scopes.',
    ],
    next: 'manage_oob_webhook action:"test", then manage_redirect',
    derived: true,
    actions: {
      get: {
        tool: 'Reads the global OOB webhook config with secrets masked and provider presets listed.',
        next: 'manage_oob_webhook action:"save" or manage_oob_webhook action:"test"',
      },
      save: {
        tool: 'Saves the fields you send and keeps the rest. Changing the provider drops the old ' +
          'one\'s URLs. A stored api_key or auth_header stays until you send a new one or set clear_*.',
        next: 'manage_oob_webhook action:"test", then manage_redirect',
      },
      test: {
        tool: 'Checks inbox readability and, when send_canary is true, sends a live canary GET to ' +
          'verify end-to-end callback capture.',
        lies: 'Passing send_canary:false only proves the results endpoint returned 2xx; it never ' +
          'proves the listening URL routes into that inbox.',
        next: 'manage_redirect',
      },
      sync_rs0n: {
        tool: 'Fetches active *.rs0n.observer collector subdomains for a rs0n.io API key and reports ' +
          'which ones are in server mode ready for automated polling.',
        next: 'manage_oob_webhook action:"save", then manage_oob_webhook action:"test"',
      },
      create_rs0n_collector: {
        tool: 'Provisions a new server-mode *.rs0n.observer collector subdomain on rs0n.io ready for ' +
          'HTTP, DNS, SMTP and LDAP OOB callbacks.',
        next: 'manage_oob_webhook action:"save", then manage_oob_webhook action:"test"',
      },
    },
  },

  // === Reading the estate back =================================================================
  //
  // These eleven read stored discovery data. Wildcard and Company targets keep their pages in
  // target_urls and URL targets in consolidated_url_endpoints; src/utils/targetPages.js picks the
  // right one, and the answer names it as "searched".

  find_subdomain_takeover: {
    step: S_PRE,
    tool: 'Scans stored CNAME records and nuclei findings for dangling pointers at 45 known ' +
      'third-party services, and returns each as a CANDIDATE to verify.',
    vuln: 'Subdomain takeover: claim the abandoned vendor resource the record still points at and ' +
      'you serve content and TLS under the target\'s own name, inheriting its cookie scope, CORS ' +
      'allow lists and OAuth redirect registrations.',
    lies: 'It matches a CNAME suffix and nothing else, never checking whether the vendor resource ' +
      'is actually unclaimed, so every row is a hypothesis. It reads CNAMEs recorded by Amass, so a ' +
      'target Amass never ran on has no candidates by construction.',
    next: 'query_dns_records, then query_nuclei_findings',
    learn: 'kb://reports/accepted/misc-reports',
    derived: true,
  },

  find_exposed_panels: {
    step: S_PRE,
    tool: 'Pattern-matches stored URLs and titles for admin panels, login pages, dashboards, CMS ' +
      'backends and dev tools such as Jenkins, Grafana and Kibana, ordered by ROI score.',
    vuln: 'An exposed management interface is default credentials, a known CVE in a named product, ' +
      'or an access-control bypass target that no generic scanner would reach on its own.',
    lies: 'It matches words in stored addresses and titles, so a panel nobody has crawled or fuzzed ' +
      'yet is absent. On a Wildcard target the rows come from httpx probing HOSTS, so a panel only ' +
      'path fuzzing would find is not in them.',
    next: 'find_interesting_responses, then manage_access_bypass',
    derived: false,
  },

  find_api_endpoints: {
    step: S_ARCHIVE,
    tool: 'Finds Swagger and OpenAPI documents, GraphQL endpoints, REST routes, docs pages and auth ' +
      'endpoints, searching consolidated_url_endpoints for a URL target and target_urls otherwise.',
    vuln: 'An API schema is a map of every route and parameter, which turns guesswork into a ' +
      'checklist; an old API version found this way is usually the least maintained code on the ' +
      'estate.',
    lies: 'Read the searched field it returns: an empty answer from consolidated_url_endpoints on a ' +
      'target that never ran consolidation is a statement about the table, not about the ' +
      'application.',
    next: 'consolidate_endpoints, then manage_graphql, then manage_endpoints',
    learn: 'kb://methodology/api-testing-methodology',
    derived: false,
  },

  find_interesting_responses: {
    step: S_BYPASS,
    tool: 'Buckets stored URLs by what their response means: 403 bypass candidates, 401 auth ' +
      'targets, 5xx info disclosure, redirects, oversized bodies and uncommon status codes.',
    vuln: 'A 403 proves the resource exists and is being withheld, which is the best starting ' +
      'position on a target; a 5xx often carries a stack trace naming the stack and the query.',
    lies: 'A page nobody requested has no status and is in no bucket: pages_without_status counts ' +
      'those, so read it before you call a bucket empty. A 403 found by path fuzzing is not here, ' +
      'it is in manage_fuzz action:"findings".',
    next: 'manage_access_bypass, then manage_fuzz, then manage_redirect',
    learn: 'kb://methodology/web-app-methodology',
    derived: false,
  },

  find_sensitive_files: {
    step: S_CONTENT,
    tool: 'Matches stored URLs against about fifty sensitive filenames and groups the hits into ' +
      'config, backup, source control, debug, security and dependency files.',
    vuln: 'An exposed .env, .git directory or backup archive is credentials and source code, which ' +
      'is usually the route to everything else rather than a finding on its own.',
    lies: 'It filters on the URL STRING and never on the status code, so a 404 for /.env sits in ' +
      'the list beside a 200; read the status on every row.',
    next: 'manage_exposed_git, then manage_sensitive_leak, then manage_fuzz',
    learn: 'kb://reports/accepted/info-disclosure-reports',
    derived: false,
  },

  compare_scans: {
    step: S_ANY,
    tool: 'Diffs the two most recent SUCCESSFUL runs of one subdomain or probe tool, reporting what ' +
      'appeared and what vanished between them.',
    lies: 'A run that rejected its own arguments and stored nothing still counts as successful, so ' +
      'a diff reading "everything removed" is usually a broken run and not a shrinking estate. ' +
      'new_items and removed_items are capped at 50 while the counts beside them are not.',
    next: 'get_tool_output, then run_scan',
    derived: true,
  },

  get_scope_stats: {
    step: S_ANY,
    tool: 'Per-tool scan counts with success, running, failed and cancelled totals and the last run time, plus ' +
      'the unique technology count and the status-code distribution.',
    lies: 'A tool with zero rows is absent from the output rather than reported as never run, which ' +
      'is usually the fact you came for. Execution time is not reported at all, because it is ' +
      'stored as a Go duration string that SQL cannot average.',
    next: 'get_tool_output, then whats_next',
    derived: true,
  },

  find_unique_hosts: {
    step: S_PRE,
    tool: 'Every distinct hostname this target has anywhere: subdomains, target URLs and company ' +
      'domains, deduplicated into one list.',
    lies: 'A hostname being known is not a hostname being live or in scope; this comes from the ' +
      'discovery tables, not from httpx and not from the scope rules.',
    next: 'query_live_servers, then manage_scope_rules',
    derived: true,
  },

  query_by_cidr: {
    step: S_PRE,
    tool: 'Searches discovered network ranges by CIDR, ASN or organisation name, which is how you ' +
      'work out which of the ranges actually belong to the target.',
    lies: 'Registry organisation names are inconsistent and frequently name a hosting provider ' +
      'rather than the target, so a match is a lead and never proof of ownership.',
    next: 'query_network_ranges, then manage_network_ranges, then run_scan',
    derived: true,
  },

  query_by_tech_stack: {
    step: S_PRE,
    tool: 'Finds the URLs running a given technology combination, matching ANY by default and ALL ' +
      'when asked. Use it to group the hosts that will share the same bug.',
    lies: 'Technologies come from httpx fingerprinting, which reports only what the headers and ' +
      'body admit to, so a technology missing from a row means it was not detected and not that it ' +
      'is not there.',
    next: 'query_technologies, then list_nuclei_templates, then manage_tool_config',
    derived: true,
  },

  search_global: {
    step: S_ANY,
    tool: 'One text search across every scope target you have access to: subdomains, URLs, endpoints, ' +
      'company domains, network ranges and nuclei findings. Use it when you do not yet know which target a string ' +
      'belongs to.',
    lies: 'It searches stored discovery data only, so a string that appears solely inside a ' +
      'captured request body or a tool\'s raw output is not findable here.',
    next: 'search_all, then get_tool_output',
    derived: true,
  },
};
