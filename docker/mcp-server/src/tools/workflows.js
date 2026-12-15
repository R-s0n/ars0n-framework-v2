const { z } = require('zod');
const { apiPost, apiGet } = require('../api');
const { query } = require('../db');
const { getCurrentPrincipal, accessibleTargetSql } = require('../security');
const { limitResults, limitFetched, clampLimit } = require('../utils/truncate');

// === Run Wildcard Workflow ===
const runWildcardWorkflowSchema = z.object({
  target_id: z.string().uuid().describe('The Wildcard scope target UUID'),
  phases: z.array(z.enum([
    'subdomain_discovery', 'consolidation', 'httpx', 'metadata', 'nuclei',
  ])).optional().describe('Specific phases to run (default: all). Phases: subdomain_discovery (amass/subfinder/sublist3r/assetfinder/gau/ctl), consolidation, httpx, metadata, nuclei'),
});

async function runWildcardWorkflow(params) {
  const phases = params.phases || ['subdomain_discovery', 'consolidation', 'httpx', 'metadata', 'nuclei'];
  const results = {};

  // The Wildcard run handlers take {fqdn}, not {scope_target_id}, and answer 400 without it. Every
  // tool below was posted the wrong key, so this workflow could not start a single scan: the loop
  // caught each 400 and reported six "error" entries, which reads as six broken tools rather than
  // as one wrong field name. Resolve the bare domain once, up front.
  let fqdn = null;
  const needsFqdn = phases.some((p) => p === 'subdomain_discovery' || p === 'httpx');
  if (needsFqdn) {
    const res = await query('SELECT scope_target, type FROM scope_targets WHERE id = $1', [params.target_id]);
    if (!res.rows.length) {
      return { workflow: 'wildcard', target_id: params.target_id, error: 'No scope target with that id' };
    }
    if (res.rows[0].type !== 'Wildcard') {
      return {
        workflow: 'wildcard', target_id: params.target_id,
        error: `This workflow needs a Wildcard target; ${params.target_id} is type ${res.rows[0].type}.`,
      };
    }
    // Stored as "*.example.com"; the handlers rebuild that form themselves from the bare domain.
    fqdn = String(res.rows[0].scope_target || '').replace(/^\*\./, '');
  }

  for (const phase of phases) {
    try {
      if (phase === 'subdomain_discovery') {
        const tools = ['amass', 'subfinder', 'sublist3r', 'assetfinder', 'gau', 'ctl'];
        const scanResults = {};
        for (const tool of tools) {
          try {
            const res = await apiPost(`/${tool}/run`, { fqdn });
            scanResults[tool] = { status: 'started', ...res };
          } catch (err) {
            scanResults[tool] = { status: 'error', error: err.message };
          }
        }
        results.subdomain_discovery = scanResults;
      } else if (phase === 'consolidation') {
        const res = await apiPost(`/consolidate-subdomains/${params.target_id}`, {});
        results.consolidation = res;
      } else if (phase === 'httpx') {
        const res = await apiPost('/httpx/run', { fqdn });
        results.httpx = { status: 'started', ...res };
      } else if (phase === 'metadata') {
        const res = await apiPost('/metadata/run', { scope_target_id: params.target_id });
        results.metadata = { status: 'started', ...res };
      } else if (phase === 'nuclei') {
        const res = await apiPost(`/scopetarget/${params.target_id}/scans/nuclei/start`, {});
        results.nuclei = { status: 'started', ...res };
      }
    } catch (err) {
      results[phase] = { status: 'error', error: err.message };
    }
  }

  return {
    workflow: 'wildcard',
    target_id: params.target_id,
    phases_requested: phases,
    results,
  };
}

// === Run Company Workflow ===
const runCompanyWorkflowSchema = z.object({
  target_id: z.string().uuid().describe('The Company scope target UUID'),
  phases: z.array(z.enum([
    'network_discovery', 'consolidate_ranges', 'ip_port_scan', 'domain_discovery',
    'consolidate_domains', 'httpx', 'metadata', 'nuclei',
  ])).optional().describe('Specific phases to run (default: all). Phases: network_discovery (amass_intel/metabigor), consolidate_ranges, ip_port_scan, domain_discovery (amass_enum/dnsx/cloud_enum), consolidate_domains, httpx, metadata, nuclei'),
});

async function runCompanyWorkflow(params) {
  const phases = params.phases || ['network_discovery', 'consolidate_ranges', 'ip_port_scan', 'domain_discovery', 'consolidate_domains', 'httpx', 'metadata', 'nuclei'];
  const results = {};

  // Amass Intel, Metabigor and Cloud Enum take {company_name}, not {scope_target_id}, and answer
  // 400 without it. Same defect the Wildcard workflow had with {fqdn}: every one of these phases
  // reported an error that read as a broken tool rather than as a wrong field name.
  let companyName = null;
  const needsName = phases.some((p) => p === 'network_discovery' || p === 'domain_discovery');
  if (needsName) {
    const res = await query('SELECT scope_target, type FROM scope_targets WHERE id = $1', [params.target_id]);
    if (!res.rows.length) {
      return { workflow: 'company', target_id: params.target_id, error: 'No scope target with that id' };
    }
    if (res.rows[0].type !== 'Company') {
      return {
        workflow: 'company', target_id: params.target_id,
        error: `This workflow needs a Company target; ${params.target_id} is type ${res.rows[0].type}.`,
      };
    }
    companyName = res.rows[0].scope_target;
  }

  for (const phase of phases) {
    try {
      if (phase === 'network_discovery') {
        const scanResults = {};
        try {
          const res = await apiPost('/amass-intel/run', { company_name: companyName });
          scanResults.amass_intel = { status: 'started', ...res };
        } catch (err) { scanResults.amass_intel = { status: 'error', error: err.message }; }
        try {
          const res = await apiPost('/metabigor-company/run', { company_name: companyName });
          scanResults.metabigor = { status: 'started', ...res };
        } catch (err) { scanResults.metabigor = { status: 'error', error: err.message }; }
        results.network_discovery = scanResults;
      } else if (phase === 'consolidate_ranges') {
        results.consolidate_ranges = await apiPost(`/consolidate-network-ranges/${params.target_id}`, {});
      } else if (phase === 'ip_port_scan') {
        const res = await apiPost('/ip-port-scan/run', { scope_target_id: params.target_id });
        results.ip_port_scan = { status: 'started', ...res };
      } else if (phase === 'domain_discovery') {
        const scanResults = {};
        try {
          const res = await apiPost(`/amass-enum-company/run/${params.target_id}`, {});
          scanResults.amass_enum = { status: 'started', ...res };
        } catch (err) { scanResults.amass_enum = { status: 'error', error: err.message }; }
        try {
          const res = await apiPost(`/dnsx-company/run/${params.target_id}`, {});
          scanResults.dnsx = { status: 'started', ...res };
        } catch (err) { scanResults.dnsx = { status: 'error', error: err.message }; }
        try {
          const res = await apiPost('/cloud-enum/run', { company_name: companyName });
          scanResults.cloud_enum = { status: 'started', ...res };
        } catch (err) { scanResults.cloud_enum = { status: 'error', error: err.message }; }
        results.domain_discovery = scanResults;
      } else if (phase === 'consolidate_domains') {
        results.consolidate_domains = await apiPost(`/consolidate-company-domains/${params.target_id}`, {});
      } else if (phase === 'httpx') {
        const res = await apiPost('/httpx/run', { scope_target_id: params.target_id });
        results.httpx = { status: 'started', ...res };
      } else if (phase === 'metadata') {
        const res = await apiPost('/metadata/run', { scope_target_id: params.target_id });
        results.metadata = { status: 'started', ...res };
      } else if (phase === 'nuclei') {
        const res = await apiPost(`/scopetarget/${params.target_id}/scans/nuclei/start`, {});
        results.nuclei = { status: 'started', ...res };
      }
    } catch (err) {
      results[phase] = { status: 'error', error: err.message };
    }
  }

  return {
    workflow: 'company',
    target_id: params.target_id,
    phases_requested: phases,
    results,
  };
}

// === Run URL Workflow ===
const runUrlWorkflowSchema = z.object({
  target_id: z.string().uuid().describe('The URL scope target UUID'),
  phases: z.array(z.enum([
    'url_discovery', 'consolidate_endpoints', 'ffuf', 'parameter_discovery', 'nuclei',
  ])).optional().describe('Specific phases to run (default: all). Phases: url_discovery (katana/linkfinder/waybackurls/gau/gospider), consolidate_endpoints, ffuf, parameter_discovery (arjun/x8), nuclei'),
});

async function runUrlWorkflow(params) {
  const phases = params.phases || ['url_discovery', 'consolidate_endpoints', 'ffuf', 'parameter_discovery', 'nuclei'];
  const results = {};

  for (const phase of phases) {
    try {
      if (phase === 'url_discovery') {
        const tools = [
          { name: 'katana_url', path: '/katana-url/run' },
          { name: 'linkfinder_url', path: '/linkfinder-url/run' },
          { name: 'waybackurls', path: '/waybackurls/run' },
          { name: 'gau_url', path: '/gau-url/run' },
          { name: 'gospider_url', path: '/gospider-url/run' },
        ];
        // These five routes take `url`, NOT `scope_target_id`, and each looks the scope target up by
        // its URL (see RunWaybackURLsScan in server/utils/urlScanUtils.go and its four siblings).
        // Posting scope_target_id made every one of them 400 with "Invalid request body. `url` is
        // required.", so this whole phase never started a single scan. run_scan has always sent the
        // right key, which is why the two disagreed.
        const targets = await apiGet('/scopetarget/read');
        const target = (Array.isArray(targets) ? targets : [])
          .find((t) => t.id === params.target_id);
        if (!target || !target.scope_target) {
          results.url_discovery = {
            status: 'error',
            error: `Could not resolve target ${params.target_id} to a URL, and these five scans are `
              + 'looked up by URL rather than by id.',
          };
        } else {
          const scanResults = {};
          for (const tool of tools) {
            try {
              const res = await apiPost(tool.path, { url: target.scope_target });
              scanResults[tool.name] = { status: 'started', ...res };
            } catch (err) {
              scanResults[tool.name] = { status: 'error', error: err.message };
            }
          }
          results.url_discovery = scanResults;
        }
      } else if (phase === 'consolidate_endpoints') {
        const res = await apiPost(`/consolidated-endpoints/${params.target_id}/consolidate`, {});
        results.consolidate_endpoints = res;
      } else if (phase === 'ffuf') {
        // The live ffuf is the fuzz flow. This phase used to post /ffuf-url/run, which drove the
        // retired runner AND omitted the `url` that handler required, so it failed on every
        // invocation and reported "started" anyway.
        //
        // A fuzz run needs steps, and steps are a deliberate act: a raw request with marked
        // positions and a wordlist bound to each. There is nothing sensible to invent here, so a
        // target with no steps is reported as such rather than silently skipped.
        const flow = await apiGet(`/fuzz/${params.target_id}/flow?tool=ffuf`);
        const enabled = (flow.steps || []).filter((s) => s.enabled);
        if (enabled.length === 0) {
          results.ffuf = {
            status: 'skipped',
            reason: 'This target has no enabled ffuf steps, so there is nothing to run. Build them '
              + 'with the manage_fuzz tool (action save_step), then run this phase again.',
          };
        } else {
          const res = await apiPost(`/fuzz/${params.target_id}/run`, { tool: 'ffuf' });
          results.ffuf = { status: 'started', steps: enabled.length, ...res };
        }
      } else if (phase === 'parameter_discovery') {
        const scanResults = {};
        for (const tool of ['arjun', 'x8']) {
          try {
            const res = await apiPost(`/${tool}/run`, { scope_target_id: params.target_id });
            scanResults[tool] = { status: 'started', ...res };
          } catch (err) {
            scanResults[tool] = { status: 'error', error: err.message };
          }
        }
        results.parameter_discovery = scanResults;
      } else if (phase === 'nuclei') {
        const res = await apiPost(`/scopetarget/${params.target_id}/scans/nuclei/start`, {});
        results.nuclei = { status: 'started', ...res };
      }
    } catch (err) {
      results[phase] = { status: 'error', error: err.message };
    }
  }

  return {
    workflow: 'url',
    target_id: params.target_id,
    phases_requested: phases,
    results,
  };
}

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
  target_id: z.string().uuid().describe('The scope target UUID'),
  scan_type: z.enum(['wildcard', 'company', 'url']).describe('The auto-scan workflow type'),
});

async function startAutoScan(params) {
  const result = await apiPost('/api/auto-scan/session/start', {
    scope_target_id: params.target_id,
    scan_type: params.scan_type,
  });
  return result;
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
    const sql = `SELECT a.id, a.scope_target_id, a.status, a.started_at, a.ended_at, a.steps_run,
      a.error_message, a.final_consolidated_subdomains, a.final_live_web_servers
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
  runWildcardWorkflowSchema, runWildcardWorkflow,
  runCompanyWorkflowSchema, runCompanyWorkflow,
  runUrlWorkflowSchema, runUrlWorkflow,
  consolidateDataSchema, consolidateData,
  startAutoScanSchema, startAutoScan,
  getAutoScanSessionsSchema, getAutoScanSessions,
};
