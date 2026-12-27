const { z } = require('zod');
const { query } = require('../db');
const { clampLimit } = require('../utils/truncate');
const { openPages, NO_TARGET } = require('../utils/targetPages');

const findHighValueTargetsSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  max_results: z.number().optional().describe('Maximum results to return (default 25)'),
});

const INTERESTING_KEYWORDS = ['jenkins', 'grafana', 'kibana', 'swagger', 'graphql', 'wordpress', 'jira',
  'confluence', 'gitlab', 'phpmyadmin', 'adminer', 'tomcat', 'weblogic', 'struts'];

async function findHighValueTargets(params) {
  const pages = await openPages(params.target_id);
  if (!pages) return NO_TARGET;
  const limit = clampLimit(params.max_results, 25);

  // A URL target has no ROI scores, certificates or technologies to rank by, so what is left is the
  // address of each endpoint.
  if (pages.isUrl) {
    const res = await pages.find({ words: INTERESTING_KEYWORDS }, limit);
    return {
      searched: pages.table,
      high_roi_targets: pages.notRecorded('ROI scores'),
      ssl_issues: pages.notRecorded('Certificate checks'),
      interesting_technologies: pages.notRecorded('Technologies'),
      interesting_endpoints: { total: res.total, truncated: res.truncated, urls: res.rows },
      note: res.total === 0 ? await pages.explainEmpty('a well-known product name')
        : 'Matched on the address only. find_exposed_panels, find_api_endpoints and '
          + 'find_interesting_responses look at the same endpoints in other ways.',
    };
  }

  const highRoi = await query(
    `SELECT url, status_code, title, technologies, roi_score,
      has_deprecated_tls, has_expired_ssl, has_mismatched_ssl, has_self_signed_ssl
    FROM target_urls WHERE scope_target_id = $1 AND roi_score IS NOT NULL AND roi_score > 0
    ORDER BY roi_score DESC LIMIT $2`,
    [params.target_id, limit]
  );

  const sslIssues = await query(
    `SELECT url, status_code, title,
      has_deprecated_tls, has_expired_ssl, has_mismatched_ssl, has_revoked_ssl, has_self_signed_ssl
    FROM target_urls WHERE scope_target_id = $1
      AND (has_deprecated_tls = true OR has_expired_ssl = true OR has_mismatched_ssl = true
           OR has_revoked_ssl = true OR has_self_signed_ssl = true)
    LIMIT 25`,
    [params.target_id]
  );

  const techResults = [];
  let techError = null;
  try {
    const res = await query(
      `SELECT kw.tech AS technology, u.url, u.title, u.technologies
       FROM unnest($2::text[]) WITH ORDINALITY AS kw(tech, ord)
       JOIN LATERAL (
         SELECT url, title, technologies
         FROM target_urls
         WHERE scope_target_id = $1
           AND array_to_string(technologies, ',') ILIKE '%' || kw.tech || '%'
         LIMIT 5
       ) u ON true
       ORDER BY kw.ord`,
      [params.target_id, INTERESTING_KEYWORDS]
    );
    const byTech = new Map();
    for (const row of res.rows) {
      if (!byTech.has(row.technology)) byTech.set(row.technology, []);
      byTech.get(row.technology).push({
        url: row.url,
        title: row.title,
        technologies: row.technologies,
      });
    }
    for (const [technology, urls] of byTech.entries()) {
      techResults.push({ technology, urls });
    }
  } catch (err) {
    techError = err.message;
  }

  const empty = highRoi.rows.length + sslIssues.rows.length + techResults.length === 0 && !techError;
  return {
    searched: pages.table,
    high_roi_targets: highRoi.rows,
    ssl_issues: sslIssues.rows,
    interesting_technologies: techError ? { error: techError } : techResults,
    note: empty ? await pages.explainEmpty('a ROI score, a certificate problem or a well-known product') : undefined,
  };
}

const searchAllSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  search_term: z.string().describe('Text to search for across all scan data'),
  max_results: z.number().optional().describe('Maximum results per category (default 10)'),
});

async function searchAll(params) {
  const pages = await openPages(params.target_id);
  if (!pages) return NO_TARGET;
  const limit = clampLimit(params.max_results, 10);
  const like = `%${params.search_term}%`;
  const results = {};
  const unreadable = [];

  try {
    const res = await pages.find({ words: [params.search_term] }, limit);
    if (res.total > 0) results[pages.isUrl ? 'url_endpoints' : 'target_urls'] = res.rows;
  } catch (err) { unreadable.push(`${pages.table}: ${err.message}`); }

  const searches = {
    subdomains: `SELECT subdomain FROM consolidated_subdomains
       WHERE scope_target_id = $1 AND subdomain ILIKE $2 LIMIT $3`,
    company_domains: `SELECT domain, source FROM consolidated_company_domains
       WHERE scope_target_id = $1 AND domain ILIKE $2 LIMIT $3`,
    nuclei_findings: `SELECT scan_id, status, substring(result, 1, 500) as result_preview FROM nuclei_scans
       WHERE scope_target_id = $1 AND result ILIKE $2 LIMIT $3`,
  };
  for (const [name, sql] of Object.entries(searches)) {
    try {
      const res = await query(sql, [params.target_id, like, limit]);
      if (res.rows.length > 0) results[name] = res.rows;
    } catch (err) { unreadable.push(`${name}: ${err.message}`); }
  }

  if (Object.keys(results).length === 0) {
    results.note = `Nothing matched in ${pages.table}, subdomains, company domains or Nuclei results. `
      + await pages.explainEmpty('the search term');
  }
  if (unreadable.length > 0) results.unreadable = unreadable;
  return results;
}

module.exports = {
  findHighValueTargetsSchema, findHighValueTargets,
  searchAllSchema, searchAll,
};
