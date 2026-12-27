const { z } = require('zod');
const { query } = require('../db');
const { limitResults, limitFetched, clampLimit } = require('../utils/truncate');

const queryLiveServersSchema = z.object({
  target_id: z.string().uuid().optional().describe('Filter by scope target UUID'),
  scan_id: z.string().uuid().optional().describe('Filter by IP port scan UUID'),
  technology: z.string().optional().describe('Filter by technology (e.g. "nginx", "Apache", "React")'),
  status_code: z.number().optional().describe('Filter by HTTP status code'),
  search: z.string().optional().describe('Search in URL, title, or server header'),
  max_results: z.number().optional().describe('Maximum results to return (default 50)'),
});

async function queryLiveServers(params) {
  let sql = `SELECT id, scan_id, ip_address, port, protocol, url, status_code, title, server_header,
    content_length, technologies, response_time_ms, screenshot_path, last_checked
    FROM live_web_servers WHERE 1=1`;
  const values = [];
  let idx = 1;

  // live_web_servers has no scope_target_id (only scan_id). To scope by target we go through
  // ip_port_scans (scan_id -> scope_target_id), mirroring how the Go API counts them
  // (main.go: JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id WHERE ips.scope_target_id = ...).
  if (params.target_id) {
    sql += ` AND scan_id IN (SELECT scan_id FROM ip_port_scans WHERE scope_target_id = $${idx++})`;
    values.push(params.target_id);
  }
  if (params.scan_id) {
    sql += ` AND scan_id = $${idx++}`;
    values.push(params.scan_id);
  }
  if (params.technology) {
    sql += ` AND technologies::text ILIKE $${idx++}`;
    values.push(`%${params.technology}%`);
  }
  if (params.status_code) {
    sql += ` AND status_code = $${idx++}`;
    values.push(params.status_code);
  }
  if (params.search) {
    sql += ` AND (url ILIKE $${idx} OR title ILIKE $${idx} OR server_header ILIKE $${idx})`;
    values.push(`%${params.search}%`);
    idx++;
  }
  const lim = clampLimit(params.max_results);
  sql += ` ORDER BY last_checked DESC LIMIT ${lim + 1}`;

  const result = await query(sql, values);
  return limitFetched(result.rows, lim);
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
  // Screenshots live in target_url_screenshots (BYTEA) with fallback to legacy target_urls.screenshot.
  // Returning a boolean keeps the list lean; the full image is fetched on demand via
  // GET /api/target-urls/{id}/screenshot.
  let sql = `SELECT id, url, status_code, title, technologies, content_length,
    has_deprecated_tls, has_expired_ssl, has_mismatched_ssl, has_revoked_ssl, has_self_signed_ssl,
    roi_score,
    (EXISTS (SELECT 1 FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id) OR (screenshot IS NOT NULL AND screenshot != '')) AS has_screenshot,
    created_at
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
  return limitFetched(result.rows, lim);
}

module.exports = {
  queryLiveServersSchema, queryLiveServers,
  queryTargetUrlsSchema, queryTargetUrls,
};
