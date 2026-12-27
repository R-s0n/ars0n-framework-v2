const { z } = require('zod');
const { apiPost, apiGet } = require('../api');
const { query } = require('../db');
const { getCurrentPrincipal, accessibleTargetSql } = require('../security');
const { limitFetched, clampLimit } = require('../utils/truncate');
const { runScan } = require('./scans');
const { consolidateEndpoints, runEndpointScan } = require('./endpoints');

// === The three workflow tools ===
//
// Each call starts ONE phase and names the next one. A phase reads what the phase before it wrote,
// so posting them all at once ran the later ones on old data, or on none, and still answered
// "started" for every one of them.

const NUCLEI_NEEDS_CONFIG = 'Nuclei has no saved settings for this target yet. Save its targets and '
  + 'templates with manage_tool_config (action "save", tool "nuclei"), then run this phase again.';

const SCANS_FINISHED = 'Check each scan_id above with check_scan_status, or read them all with '
  + 'get_scan_status. Go on when none of them is pending or running.';

// Runs the scans of one phase through run_scan, which already knows the body each route wants.
async function startScans(targetId, tools) {
  const scans = {};
  let started = 0;
  for (const tool of tools) {
    const res = await runScan({ target_id: targetId, tool });
    if (res.error) {
      scans[tool] = { status: 'error', error: res.error };
    } else {
      started += 1;
      scans[tool] = { status: 'started', scan_id: res.scan_id };
    }
  }
  const failed = tools.length - started;
  return {
    status: started === 0 ? 'error' : 'started',
    scans,
    note: failed > 0
      ? `${failed} of ${tools.length} scans did not start. Read their error before you go on.`
      : undefined,
    wait_for: started > 0 ? SCANS_FINISHED : undefined,
  };
}

async function startNuclei(targetId) {
  const res = await runScan({ target_id: targetId, tool: 'nuclei' });
  if (res.error) {
    const unconfigured = /No Nuclei configuration found/i.test(res.error);
    return { status: 'error', error: unconfigured ? NUCLEI_NEEDS_CONFIG : res.error };
  }
  return { status: 'started', scans: { nuclei: { status: 'started', scan_id: res.scan_id } }, wait_for: SCANS_FINISHED };
}

// The list consolidations answer when they are done, so there is nothing to wait for.
async function consolidateList(path) {
  const result = await apiPost(path, {});
  return { status: 'finished', result };
}

async function consolidateUrlEndpoints(targetId) {
  const result = await consolidateEndpoints({ target_id: targetId, timeout_seconds: 50 });
  if (result.status === 'success') return { status: 'finished', result };
  if (result.status === 'error') return { status: 'error', error: result.error || result.error_message || 'Consolidation failed.', result };
  return {
    status: 'started',
    result,
    wait_for: 'Consolidation is still running. Go on when get_scan_status shows endpoint_consolidation as success.',
  };
}

async function startValidation(targetId) {
  const run = await runEndpointScan({ target_id: targetId, wait: false });
  if (run.refused) {
    return {
      status: 'error',
      error: run.reason,
      note: 'The endpoint scan was refused. Fix the cause, or run run_endpoint_scan with acknowledge:true.',
    };
  }
  return {
    status: 'started',
    run_id: run.run_id,
    total_endpoints: run.total_endpoints,
    wait_for: 'Go on when get_endpoint_scan_status shows success or partial. Parameter discovery only '
      + 'tests endpoints this phase confirmed as valid.',
  };
}

// A fuzz run needs steps, and a step is a deliberate act: a raw request with marked positions and a
// wordlist for each. There is nothing sensible to invent here, so a target without steps is told so.
async function startFuzzFlow(targetId) {
  const flow = await apiGet(`/fuzz/${targetId}/flow?tool=ffuf`);
  const enabled = (flow.steps || []).filter((s) => s.enabled);
  if (enabled.length === 0) {
    return {
      status: 'skipped',
      note: 'This target has no enabled ffuf steps, so nothing was fuzzed. Build them with '
        + 'manage_fuzz (action "save_step"), then run this phase again. You can go on without it.',
    };
  }
  const res = await apiPost(`/fuzz/${targetId}/run`, { tool: 'ffuf' });
  return {
    status: 'started',
    steps: enabled.length,
    ...res,
    wait_for: 'Go on when manage_fuzz (action "status") shows the run has finished.',
  };
}

// The phases of each workflow, in the order they have to run.
const WORKFLOWS = {
  Wildcard: {
    tool: 'run_wildcard_workflow',
    phases: {
      subdomain_discovery: (id) => startScans(id, ['amass', 'subfinder', 'sublist3r', 'assetfinder', 'gau', 'ctl']),
      consolidation: (id) => consolidateList(`/consolidate-subdomains/${id}`),
      httpx: (id) => startScans(id, ['httpx']),
      metadata: (id) => startScans(id, ['metadata']),
      nuclei: startNuclei,
    },
  },
  Company: {
    tool: 'run_company_workflow',
    phases: {
      network_discovery: (id) => startScans(id, ['amass_intel', 'metabigor_company']),
      consolidate_ranges: (id) => consolidateList(`/consolidate-network-ranges/${id}`),
      ip_port_scan: (id) => startScans(id, ['ip_port_scan']),
      domain_discovery: (id) => startScans(id, ['amass_enum_company', 'dnsx_company', 'cloud_enum']),
      consolidate_domains: (id) => consolidateList(`/consolidate-company-domains/${id}`),
      metadata: (id) => startScans(id, ['metadata_company']),
      nuclei: startNuclei,
    },
  },
  URL: {
    tool: 'run_url_workflow',
    phases: {
      url_discovery: (id) => startScans(id, ['katana_url', 'linkfinder_url', 'waybackurls', 'gau_url', 'gospider_url']),
      consolidate_endpoints: consolidateUrlEndpoints,
      endpoint_validation: startValidation,
      ffuf: startFuzzFlow,
      parameter_discovery: (id) => startScans(id, ['arjun', 'x8']),
      nuclei: startNuclei,
    },
  },
};

const WILDCARD_PHASES = Object.keys(WORKFLOWS.Wildcard.phases);
const COMPANY_PHASES = Object.keys(WORKFLOWS.Company.phases);
const URL_PHASES = Object.keys(WORKFLOWS.URL.phases);

async function runPhase(type, params) {
  const workflow = WORKFLOWS[type];
  const order = Object.keys(workflow.phases);
  const target = await targetType(params.target_id);
  if (!target) return { target_id: params.target_id, error: 'No scope target with that id.' };
  if (target !== type) {
    return {
      target_id: params.target_id,
      error: `This is a ${target} target, and ${workflow.tool} only works on ${type} targets. Nothing was started. `
        + `Use ${WORKFLOWS[target] ? WORKFLOWS[target].tool : 'the tools for its type'} instead.`,
    };
  }

  let result;
  try {
    result = await workflow.phases[params.phase](params.target_id);
  } catch (err) {
    result = { status: 'error', error: err.message };
  }

  const nextPhase = order[order.indexOf(params.phase) + 1] || null;
  let next;
  if (result.status === 'error') {
    next = `This phase did not start. Fix the error, then call ${workflow.tool} with phase "${params.phase}" again.`;
  } else if (!nextPhase) {
    next = 'This was the last phase of the workflow.';
  } else if (result.wait_for) {
    next = `Wait for this phase to finish, then call ${workflow.tool} with phase "${nextPhase}".`;
  } else {
    next = `Call ${workflow.tool} with phase "${nextPhase}".`;
  }

  return {
    target_id: params.target_id,
    phase: params.phase,
    ...result,
    next_phase: nextPhase,
    next,
    all_phases: order,
  };
}

async function targetType(targetId) {
  const res = await query('SELECT type FROM scope_targets WHERE id = $1', [targetId]);
  return res.rows.length ? res.rows[0].type : null;
}

// === Run Wildcard Workflow ===
const runWildcardWorkflowSchema = z.object({
  target_id: z.string().uuid().describe('The Wildcard scope target UUID'),
  phase: z.enum(WILDCARD_PHASES).describe(
    'The one phase to start. In order: subdomain_discovery (amass, subfinder, sublist3r, assetfinder, ' +
    'gau, ctl), consolidation, httpx, metadata, nuclei. The answer names the next one.'),
});

const runWildcardWorkflow = (params) => runPhase('Wildcard', params);

// === Run Company Workflow ===
const runCompanyWorkflowSchema = z.object({
  target_id: z.string().uuid().describe('The Company scope target UUID'),
  phase: z.enum(COMPANY_PHASES).describe(
    'The one phase to start. In order: network_discovery (amass_intel, metabigor), consolidate_ranges, ' +
    'ip_port_scan, domain_discovery (amass_enum, dnsx, cloud_enum), consolidate_domains, metadata ' +
    '(the live web servers the IP and port scan found), nuclei. The answer names the next one.'),
});

const runCompanyWorkflow = (params) => runPhase('Company', params);

// === Run URL Workflow ===
const runUrlWorkflowSchema = z.object({
  target_id: z.string().uuid().describe('The URL scope target UUID'),
  phase: z.enum(URL_PHASES).describe(
    'The one phase to start. In order: url_discovery (katana, linkfinder, waybackurls, gau, gospider), ' +
    'consolidate_endpoints, endpoint_validation (parameter discovery tests only what it confirms), ffuf, ' +
    'parameter_discovery (arjun, x8), nuclei. The answer names the next one.'),
});

const runUrlWorkflow = (params) => runPhase('URL', params);

// === Consolidate Data ===
const consolidateDataSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  type: z.enum(['subdomains', 'company_domains', 'network_ranges', 'endpoints', 'attack_surface']).describe('What to consolidate: subdomains, company_domains, network_ranges, endpoints, or attack_surface'),
});

async function consolidateData(params) {
  const paths = {
    subdomains: `/consolidate-subdomains/${params.target_id}`,
    company_domains: `/consolidate-company-domains/${params.target_id}`,
    network_ranges: `/consolidate-network-ranges/${params.target_id}`,
    endpoints: null,
    attack_surface: null,
  };

  if (params.type === 'endpoints') {
    const res = await apiPost(`/consolidated-endpoints/${params.target_id}/consolidate`, {});
    return { type: params.type, result: res };
  }

  if (params.type === 'attack_surface') {
    const res = await apiPost(`/consolidate-attack-surface/${params.target_id}`, {});
    return { type: params.type, result: res };
  }

  const path = paths[params.type];
  if (!path) return { error: `Unknown consolidation type: ${params.type}` };

  const res = await apiPost(path, {});
  return { type: params.type, result: res };
}

// === Auto-Scan Session Management ===
const startAutoScanSchema = z.object({
  target_id: z.string().uuid().describe('The Wildcard scope target UUID'),
});

async function startAutoScan(params) {
  const type = await targetType(params.target_id);
  if (!type) return { error: 'No scope target with that id.' };
  if (type !== 'Wildcard') {
    return {
      error: `Auto scan only works on Wildcard targets, and this is a ${type} target. Nothing was started. `
        + `Use ${WORKFLOWS[type] ? WORKFLOWS[type].tool : 'the tools for its type'} instead.`,
    };
  }
  try {
    const started = await apiPost('/api/auto-scan/session/start', { scope_target_id: params.target_id });
    return {
      ...started,
      next: 'The server runs the steps one after another, which can take hours. get_auto_scan_sessions shows '
        + 'the steps that are done, skipped and failed.',
    };
  } catch (err) {
    return autoScanRefusal(err);
  }
}

// The server refuses a second run on the same target and says which one is running. As a thrown error
// that sentence sat behind the route and the status code.
function autoScanRefusal(err) {
  const match = String(err.message || err).match(/failed \((\d+)\):\s*([\s\S]*)$/);
  if (!match || Number(match[1]) >= 500) throw err;
  let body = {};
  try { body = JSON.parse(match[2]); } catch { /* plain text */ }
  return {
    started: false,
    error: body.message || match[2].trim(),
    session_id: body.session_id,
    next: body.session_id && 'get_auto_scan_sessions shows how far it is. The user can cancel it in the app.',
  };
}

const getAutoScanSessionsSchema = z.object({
  max_results: z.number().optional().describe('Maximum sessions to return (default 10)'),
});

async function getAutoScanSessions(params) {
  try {
    // Actual auto_scan_sessions columns (there is no scan_type/current_phase/total_findings/error).
    const lim = clampLimit(params.max_results, 10);
    const vis = accessibleTargetSql(getCurrentPrincipal(), 'st', 1);
    const whereSql = vis.clause ? `WHERE ${vis.clause}` : '';
    const sql = `SELECT a.id, a.scope_target_id, st.scope_target AS target, a.status, a.started_at, a.ended_at, a.steps_run,
      a.skipped_steps, a.failed_steps, a.error_message, a.final_consolidated_subdomains, a.final_live_web_servers
      FROM auto_scan_sessions a
      JOIN scope_targets st ON st.id = a.scope_target_id
      ${whereSql}
      ORDER BY a.started_at DESC LIMIT ${lim + 1}`;
    const result = await query(sql, vis.params);
    return limitFetched(result.rows, lim);
  } catch {
    // Fallback to API
    try {
      const result = await apiGet('/api/auto-scan/sessions');
      return result;
    } catch (err) {
      return { error: err.message };
    }
  }
}

module.exports = {
  WORKFLOWS,
  runWildcardWorkflowSchema, runWildcardWorkflow,
  runCompanyWorkflowSchema, runCompanyWorkflow,
  runUrlWorkflowSchema, runUrlWorkflow,
  consolidateDataSchema, consolidateData,
  startAutoScanSchema, startAutoScan,
  getAutoScanSessionsSchema, getAutoScanSessions,
};
