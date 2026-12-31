const { z } = require('zod');
const { query } = require('../db');
const { getCurrentPrincipal, accessibleTargetSql } = require('../security');
const { limitFetched, clampLimit } = require('../utils/truncate');
const { openPages, NO_TARGET } = require('../utils/targetPages');

const queryLiveServersSchema = z.object({
  target_id: z.string().uuid().optional().describe('Filter by scope target UUID'),
  scan_id: z.string().uuid().optional().describe('Filter by IP port scan UUID'),
  technology: z.string().optional().describe('Filter by technology (e.g. "nginx", "Apache", "React")'),
  status_code: z.number().optional().describe('Filter by HTTP status code'),
  search: z.string().optional().describe('Search in URL, title, or server header'),
  max_results: z.number().optional().describe('Maximum results to return (default 50)'),
});

async function queryLiveServers(params) {
  // live_web_servers has no scope_target_id (only scan_id). Its target is found through ip_port_scans,
  // and the join is always there: without a target_id this would otherwise list the servers of
  // targets the caller has no access to.
  const vis = accessibleTargetSql(getCurrentPrincipal(), 'st', 1);
  let sql = `SELECT lws.id, lws.scan_id, lws.ip_address, lws.port, lws.protocol, lws.url, lws.status_code,
    lws.title, lws.server_header, lws.content_length, lws.technologies, lws.response_time_ms,
    lws.screenshot_path, lws.last_checked
    FROM live_web_servers lws
    JOIN ip_port_scans ips ON ips.scan_id = lws.scan_id
    JOIN scope_targets st ON st.id = ips.scope_target_id
    WHERE ${vis.clause || 'TRUE'}`;
  const values = [...vis.params];
  let idx = values.length + 1;

  if (params.target_id) {
    sql += ` AND ips.scope_target_id = $${idx++}`;
    values.push(params.target_id);
  }
  if (params.scan_id) {
    sql += ` AND lws.scan_id = $${idx++}`;
    values.push(params.scan_id);
  }
  if (params.technology) {
    sql += ` AND lws.technologies::text ILIKE $${idx++}`;
    values.push(`%${params.technology}%`);
  }
  if (params.status_code) {
    sql += ` AND lws.status_code = $${idx++}`;
    values.push(params.status_code);
  }
  if (params.search) {
    sql += ` AND (lws.url ILIKE $${idx} OR lws.title ILIKE $${idx} OR lws.server_header ILIKE $${idx})`;
    values.push(`%${params.search}%`);
    idx++;
  }
  const lim = clampLimit(params.max_results);
  sql += ` ORDER BY lws.last_checked DESC LIMIT ${lim + 1}`;

  const result = await query(sql, values);
  const out = limitFetched(result.rows, lim);
  if (out.returned === 0) out.note = await explainNoServers(params);
  return out;
}

// Only the Company IP and port scan writes live web servers, so an empty answer for another kind of
// target says nothing about it.
async function explainNoServers(params) {
  if (!params.target_id) return 'No live web server matched on the targets you have access to.';
  const pages = await openPages(params.target_id);
  if (!pages) return NO_TARGET.error;
  if (pages.type !== 'Company') {
    return `Live web servers come from the Company IP and port scan, which does not run for a ${pages.type} `
      + 'target. Use query_target_urls instead.';
  }
  return 'No live web server matched. If ip_port_scan has not finished for this target yet, run it first.';
}

const queryTargetUrlsSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  status_code: z.number().optional().describe('Filter by HTTP status code'),
  technology: z.string().optional().describe('Filter by technology keyword'),
  has_ssl_issues: z.boolean().optional().describe('Only return URLs with SSL/TLS issues'),
  min_roi_score: z.number().optional().describe('Minimum ROI score (1-100)'),
  search: z.string().optional().describe('Search in URL or title'),
  max_results: z.number().optional().describe('Maximum results to return (default 50)'),
});

async function queryTargetUrls(params) {
  const pages = await openPages(params.target_id);
  if (!pages) return NO_TARGET;
  if (pages.isUrl) return queryUrlTargetPages(pages, params);

  // Screenshots live in target_url_screenshots (BYTEA) with fallback to legacy target_urls.screenshot.
  // Returning a boolean keeps the list lean; the full image is fetched on demand via
  // GET /api/target-urls/{id}/screenshot.
  let sql = `SELECT id, url, status_code, title, technologies, content_length,
    has_deprecated_tls, has_expired_ssl, has_mismatched_ssl, has_revoked_ssl, has_self_signed_ssl,
    roi_score,
    (EXISTS (SELECT 1 FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id) OR (screenshot IS NOT NULL AND screenshot != '')) AS has_screenshot,
    created_at, metadata_missed_at
    FROM target_urls WHERE scope_target_id = $1`;
  const values = [params.target_id];
  let idx = 2;

  if (params.status_code) {
    sql += ` AND status_code = $${idx++}`;
    values.push(params.status_code);
  }
  if (params.technology) {
    sql += ` AND array_to_string(technologies, ',') ILIKE $${idx++}`;
    values.push(`%${params.technology}%`);
  }
  if (params.has_ssl_issues) {
    sql += ' AND (has_deprecated_tls = true OR has_expired_ssl = true OR has_mismatched_ssl = true OR has_revoked_ssl = true OR has_self_signed_ssl = true)';
  }
  if (params.min_roi_score) {
    sql += ` AND roi_score >= $${idx++}`;
    values.push(params.min_roi_score);
  }
  if (params.search) {
    sql += ` AND (url ILIKE $${idx} OR title ILIKE $${idx})`;
    values.push(`%${params.search}%`);
    idx++;
  }
  const lim = clampLimit(params.max_results);
  sql += ` ORDER BY roi_score DESC NULLS LAST, created_at DESC LIMIT ${lim + 1}`;

  const result = await query(sql, values);
  const out = limitFetched(result.rows, lim);
  if (out.returned === 0) out.note = await pages.explainEmpty('these filters');
  else if (result.rows.some((row) => row.metadata_missed_at)) {
    out.note = 'Rows with metadata_missed_at did not answer the Metadata run of that time. Their data is older.';
  }
  return out;
}

// The same question for a URL target, whose pages are its consolidated endpoints. The filters that
// need ROI, certificate or technology data are refused, because they would always match nothing.
async function queryUrlTargetPages(pages, params) {
  if (params.technology || params.has_ssl_issues || params.min_roi_score) {
    return pages.notRecorded('Technologies, certificate checks and ROI scores');
  }
  const res = await pages.find({
    words: params.search ? [params.search] : undefined,
    statuses: params.status_code ? [[params.status_code, params.status_code]] : undefined,
  }, clampLimit(params.max_results));
  return {
    searched: pages.table,
    data: res.rows,
    returned: res.rows.length,
    truncated: res.truncated,
    total: res.total,
    note: res.total === 0 ? await pages.explainEmpty('these filters') : undefined,
  };
}

module.exports = {
  queryLiveServersSchema, queryLiveServers,
  queryTargetUrlsSchema, queryTargetUrls,
};
