const { z } = require('zod');
const { query } = require('../db');
const { getCurrentPrincipal, accessibleTargetSql } = require('../security');
const { limitFetched, clampLimit } = require('../utils/truncate');
const { countStore, notApplicable, storeApplies } = require('../utils/scopeStores');

const listTargetsSchema = z.object({
  type: z.enum(['Company', 'Wildcard', 'URL']).optional().describe('Filter by target type'),
  active_only: z.boolean().optional().describe('Only return active targets'),
  search: z.string().optional().describe('Only targets whose name or address contains this text'),
  max_results: z.number().optional().describe('Maximum targets to return, newest first (default 50, max 1000). '
    + 'total always counts every match, so raise this when truncated is true.'),
});

async function listTargets(params) {
  const vis = accessibleTargetSql(getCurrentPrincipal(), 'st', 1);
  const values = [...vis.params];
  let where = `WHERE ${vis.clause || 'TRUE'}`;
  if (params.type) {
    values.push(params.type);
    where += ` AND st.type = $${values.length}`;
  }
  if (params.active_only) where += ' AND st.active = true';
  if (params.search) {
    values.push(`%${params.search}%`);
    where += ` AND st.scope_target ILIKE $${values.length}`;
  }

  const lim = clampLimit(params.max_results);
  const result = await query(
    `SELECT st.id, st.type, st.mode, st.scope_target, st.active, st.created_at
       FROM scope_targets st ${where} ORDER BY st.created_at DESC LIMIT ${lim + 1}`, values);
  let total = null;
  if (result.rows.length > lim) {
    const count = await query(`SELECT COUNT(*) AS count FROM scope_targets st ${where}`, values);
    total = parseInt(count.rows[0]?.count || '0', 10);
  }
  return limitFetched(result.rows, lim, total);
}

const getTargetSummarySchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
});

// The asset stores each target type can actually hold. A URL target's assets are its endpoints,
// parameters and attack vectors; it has no subdomains and no target_urls rows, because nothing in
// the URL workflow writes those tables.
const ASSET_STORES_BY_TYPE = {
  Wildcard: ['consolidated_subdomains', 'target_urls'],
  Company: ['consolidated_company_domains', 'consolidated_network_ranges', 'target_urls'],
  URL: ['consolidated_url_endpoints', 'discovered_endpoints', 'consolidated_url_parameters', 'attack_vectors'],
};

// The stores worth naming even when they do not apply, so an agent that came looking for one is
// told why it is absent instead of being shown a zero it will read as "nothing found".
const CROSS_WORKFLOW_STORES = [
  'consolidated_subdomains', 'target_urls', 'consolidated_company_domains',
  'consolidated_network_ranges', 'consolidated_url_endpoints', 'attack_vectors',
];

// The scan tables each workflow can ever write a row into.
//
// This list used to be a single Wildcard set (amass, subfinder, sublist3r, assetfinder, httpx,
// nuclei, gau, ctl, gospider, shuffledns, cewl) applied to every target type, so a URL target got
// scan_counts: {} no matter how much had run. On http://10.0.0.18:3000, seventeen finished runs
// across katana_url, linkfinder_url, waybackurls, gau_url, gospider_url, arjun and x8 reported as
// an empty object, which reads as "nothing has been scanned here".
const SCAN_TABLES_BY_TYPE = {
  Wildcard: [
    'amass_scans', 'subfinder_scans', 'sublist3r_scans', 'assetfinder_scans', 'gau_scans',
    'ctl_scans', 'gospider_scans', 'subdomainizer_scans', 'shuffledns_scans',
    'shufflednscustom_scans', 'cewl_scans', 'httpx_scans', 'metadata_scans',
    'nuclei_screenshots', 'nuclei_scans', 'investigate_scans',
  ],
  Company: [
    'amass_intel_scans', 'metabigor_company_scans', 'securitytrails_company_scans',
    'censys_company_scans', 'shodan_company_scans', 'github_recon_scans', 'cloud_enum_scans',
    'ctl_company_scans', 'amass_enum_company_scans', 'dnsx_company_scans', 'katana_company_scans',
    'ip_port_scans', 'company_metadata_scans', 'httpx_scans', 'metadata_scans', 'nuclei_scans',
  ],
  URL: [
    'katana_url_scans', 'linkfinder_url_scans', 'waybackurls_scans', 'gau_url_scans',
    'gospider_url_scans', 'endpoint_consolidation_runs', 'endpoint_scan_runs', 'endpoint_validation_scans',
    'endpoint_investigation_scans', 'fuzz_runs', 'arjun_scans', 'x8_scans', 'waf_probe_scans',
    'vector_scans', 'nuclei_scans',
  ],
};

async function getTargetSummary(params) {
  const target = await query('SELECT id, type, mode, scope_target, active, created_at FROM scope_targets WHERE id = $1', [params.target_id]);
  if (target.rows.length === 0) return { error: 'Target not found' };

  const t = target.rows[0];
  const summary = { target: t, asset_counts: {}, scan_counts: {} };

  for (const store of ASSET_STORES_BY_TYPE[t.type] || []) {
    summary.asset_counts[store] = await countStore(query, store, t.type, params.target_id);
  }
  for (const store of CROSS_WORKFLOW_STORES) {
    if (!(store in summary.asset_counts) && !storeApplies(store, t.type)) {
      summary.asset_counts[store] = notApplicable(store, t.type);
    }
  }

  // Every applicable table is reported, zeros included, and a table that could not be read is
  // reported separately. The previous code dropped both: `if (count > 0)` hid every tool that had
  // not run, and a bare catch hid every tool whose table was missing, so an empty scan_counts meant
  // "nothing ran", "nothing exists" and "nothing was asked" at the same time.
  const unreadable = [];
  let lastActivity = null;
  const tables = SCAN_TABLES_BY_TYPE[t.type] || [];
  for (const table of tables) {
    summary.scan_counts[table.replace(/_scans$|_runs$/, '')] = 0;
  }
  if (tables.length > 0) {
    const unionSql = tables
      .map(
        (table) =>
          `SELECT '${table}'::text AS tbl, COUNT(*)::bigint AS count, MAX(created_at) AS last_run FROM ${table} WHERE scope_target_id = $1`
      )
      .join('\nUNION ALL\n');
    try {
      const res = await query(unionSql, [params.target_id]);
      for (const row of res.rows) {
        const key = row.tbl.replace(/_scans$|_runs$/, '');
        summary.scan_counts[key] = parseInt(row.count || '0', 10);
        const last = row.last_run;
        if (last && (!lastActivity || new Date(last) > new Date(lastActivity))) lastActivity = last;
      }
    } catch {
      // Fallback per-table if any single table is missing or unreadable in an older DB.
      for (const table of tables) {
        try {
          const res = await query(
            `SELECT COUNT(*) AS count, MAX(created_at) AS last_run FROM ${table} WHERE scope_target_id = $1`,
            [params.target_id]
          );
          summary.scan_counts[table.replace(/_scans$|_runs$/, '')] = parseInt(res.rows[0]?.count || '0', 10);
          const last = res.rows[0]?.last_run;
          if (last && (!lastActivity || new Date(last) > new Date(lastActivity))) lastActivity = last;
        } catch (err) {
          unreadable.push({ table, error: String(err.message || err) });
        }
      }
    }
  }
  if (unreadable.length > 0) summary.unreadable_scan_tables = unreadable;
  summary.last_activity = lastActivity;
  summary.scan_counts_note = `Counts cover the ${t.type} workflow's scan tables only. The other two workflows`
    + ' never write a row for this target, so their tables are omitted rather than reported as 0.';

  return summary;
}

const getScanStatusSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
});

// Table names whose scan goes by another name in run_scan or in the tool that starts it.
const SCAN_NAMES = {
  nuclei_screenshots: 'nuclei_screenshot',
  company_metadata_scans: 'metadata_company',
  ip_port_scans: 'ip_port_scan',
};

const scanName = (table) => SCAN_NAMES[table] || table.replace(/_scans$|_runs$/, '');

// The tables that name their columns differently from the other scan tables.
const SCAN_COLUMNS = {
  endpoint_scan_runs: { id: 'run_id', detail: 'phase' },
  fuzz_runs: { id: 'id', detail: 'tool' },
  // One table holds the runs of every vector tool, so the newest three would hide most of them.
  vector_scans: { id: 'id', detail: 'tool', time: '(completed_at - created_at)', perTool: true },
};

function latestScansSql(table) {
  const c = { id: 'scan_id', time: 'execution_time', detail: 'NULL', ...SCAN_COLUMNS[table] };
  const columns = `'${table}'::text AS tbl, ${c.id}::text AS scan_id, status::text AS status, created_at, `
    + `${c.time}::text AS execution_time, ${c.detail}::text AS detail`;
  return c.perTool
    ? `(SELECT DISTINCT ON (tool) ${columns} FROM ${table} WHERE scope_target_id = $1 ORDER BY tool, created_at DESC)`
    : `(SELECT ${columns} FROM ${table} WHERE scope_target_id = $1 ORDER BY created_at DESC LIMIT 3)`;
}

async function getScanStatus(params) {
  const target = await query('SELECT type FROM scope_targets WHERE id = $1', [params.target_id]);
  if (target.rows.length === 0) return { error: 'Target not found' };
  const type = target.rows[0].type;
  const tables = SCAN_TABLES_BY_TYPE[type] || [];

  const rows = [];
  const unreadable = [];
  try {
    rows.push(...(await query(tables.map(latestScansSql).join('\nUNION ALL\n'), [params.target_id])).rows);
  } catch {
    // One missing or unreadable table fails the whole union, so ask each on its own and say which.
    for (const table of tables) {
      try {
        rows.push(...(await query(latestScansSql(table), [params.target_id])).rows);
      } catch (err) {
        unreadable.push({ scan: scanName(table), error: String(err.message || err) });
      }
    }
  }

  const scans = {};
  for (const row of rows) {
    const detailColumn = SCAN_COLUMNS[row.tbl]?.detail;
    (scans[scanName(row.tbl)] ||= []).push({
      scan_id: row.scan_id,
      ...(detailColumn ? { [detailColumn]: row.detail } : {}),
      status: row.status,
      created_at: row.created_at,
      execution_time: row.execution_time,
    });
  }

  const failed = new Set(unreadable.map((u) => u.scan));
  return {
    target_type: type,
    scans,
    never_ran: tables.map(scanName).filter((name) => !scans[name] && !failed.has(name)),
    unreadable: unreadable.length > 0 ? unreadable : undefined,
    note: `Covers every scan of the ${type} workflow, newest first. The other workflows do not run on this target.`,
  };
}

module.exports = {
  listTargetsSchema, listTargets,
  getTargetSummarySchema, getTargetSummary,
  getScanStatusSchema, getScanStatus,
  SCAN_TABLES_BY_TYPE,
};
