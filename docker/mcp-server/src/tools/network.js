const { z } = require('zod');
const { query } = require('../db');
const { getCurrentPrincipal, accessibleTargetSql } = require('../security');
const { limitResults, limitFetched, clampLimit } = require('../utils/truncate');
const { parseAmassRecord } = require('../utils/dns');

// These tools take a scan id and no target, so whose target it belongs to is checked here. A scan of
// a target the caller cannot see answers the same as one that does not exist.
async function findScan(table, scanId) {
  const vis = accessibleTargetSql(getCurrentPrincipal(), 'st', 2);
  const res = await query(
    `SELECT s.status FROM ${table} s JOIN scope_targets st ON st.id = s.scope_target_id
      WHERE s.scan_id = $1${vis.clause ? ` AND ${vis.clause}` : ''}`, [scanId, ...vis.params]);
  return res.rows[0] || null;
}

const noSuchScan = (kind) => ({ error: `No ${kind} scan with that id. get_scan_status lists the scans of a target.` });

const queryDnsRecordsSchema = z.object({
  scan_id: z.string().uuid().describe('The amass scan UUID'),
  record_type: z.enum(['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'PTR', 'SRV', 'SOA']).optional().describe('Filter by DNS record type'),
  max_results: z.number().optional().describe('Maximum results to return (default 50)'),
});

async function queryDnsRecords(params) {
  const scan = await findScan('amass_scans', params.scan_id);
  if (!scan) return noSuchScan('amass');
  // dns_records has a single `record` column (composite arrow-string), not record_name/value.
  let sql = `SELECT id, record_type, record, created_at
    FROM dns_records WHERE scan_id = $1`;
  const values = [params.scan_id];
  let idx = 2;

  if (params.record_type) {
    sql += ` AND record_type = $${idx++}`;
    values.push(params.record_type);
  }
  const lim = clampLimit(params.max_results);
  sql += ` ORDER BY record_type, record LIMIT ${lim + 1}`;

  const result = await query(sql, values);
  const parsed = result.rows.map((r) => {
    const { name, value } = parseAmassRecord(r.record);
    return {
      id: r.id,
      record_type: r.record_type,
      record_name: name,
      record_value: value,
      raw: r.record,
      created_at: r.created_at,
    };
  });
  return { scan_status: scan.status, ...limitFetched(parsed, lim) };
}

const queryDiscoveredIpsSchema = z.object({
  scan_id: z.string().uuid().describe('The IP port scan UUID'),
  max_results: z.number().optional().describe('Maximum results to return (default 50)'),
});

async function queryDiscoveredIps(params) {
  const scan = await findScan('ip_port_scans', params.scan_id);
  if (!scan) return noSuchScan('IP and port');
  const sql = `SELECT id, ip_address, hostname, open_ports, ping_time_ms, discovered_at
    FROM discovered_live_ips WHERE scan_id = $1 ORDER BY ip_address`;

  const result = await query(sql, [params.scan_id]);
  return { scan_status: scan.status, ...limitResults(result.rows, clampLimit(params.max_results)) };
}

module.exports = {
  queryDnsRecordsSchema, queryDnsRecords,
  queryDiscoveredIpsSchema, queryDiscoveredIps,
};
