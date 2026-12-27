const { z } = require('zod');
const { query } = require('../db');
const { getCurrentPrincipal, accessibleTargetSql } = require('../security');
const { limitResults, limitFetched, truncateText, clampLimit } = require('../utils/truncate');
const { parseAmassRecord } = require('../utils/dns');
const { openPages, NO_TARGET } = require('../utils/targetPages');
const { readNucleiRuns, describeRuns } = require('../utils/nucleiRuns');

// === Find Subdomain Takeover Candidates ===
// How many changed items compare_scans lists per direction by default. A default, not a wall:
// max_items raises it and the counts are always over everything.
const DIFF_ITEMS = 50;

const findSubdomainTakeoverSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  max_results: z.number().optional().describe('Maximum results (default 50)'),
});

async function findSubdomainTakeover(params) {
  const candidates = [];
  const unreadable = [];

  // Check for CNAME records pointing to known takeover-vulnerable services
  const takeoverServices = [
    'amazonaws.com', 'cloudfront.net', 'heroku.com', 'herokudns.com',
    'herokuapp.com', 'github.io', 'gitlab.io', 'azurewebsites.net',
    'cloudapp.azure.com', 'trafficmanager.net', 'blob.core.windows.net',
    'azure-api.net', 'azureedge.net', 'azurefd.net', 'azurecontainer.io',
    'shopify.com', 'myshopify.com', 'fastly.net', 'ghost.io',
    'pantheon.io', 'zendesk.com', 'surge.sh', 'bitbucket.io',
    'ghost.org', 'helpjuice.com', 'helpscoutdocs.com', 'feedpress.me',
    'freshdesk.com', 'tumblr.com', 'wordpress.com', 'fly.dev',
    'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev',
    'unbouncepages.com', 'cargo.site', 'statuspage.io',
  ];

  // Query DNS CNAME records. dns_records stores a single composite `record` column
  // ("name (FQDN) --> cname_record --> target (FQDN)"), not record_name/record_value, so we
  // select `record` and parse it into name/value before matching against takeover services.
  try {
    const cnames = await query(`
      SELECT dr.record, dr.scan_id
      FROM dns_records dr
      JOIN amass_scans a ON a.scan_id = dr.scan_id
      WHERE a.scope_target_id = $1 AND dr.record_type = 'CNAME'
      ORDER BY dr.created_at DESC`, [params.target_id]);

    for (const cname of cnames.rows) {
      const { name, value } = parseAmassRecord(cname.record);
      const valueLower = (value || '').toLowerCase();
      for (const service of takeoverServices) {
        if (valueLower.includes(service)) {
          candidates.push({
            subdomain: name,
            cname_target: value,
            vulnerable_service: service,
            risk: 'potential_takeover',
            action: 'Verify if the CNAME target is unclaimed/available',
          });
          break;
        }
      }
    }
  } catch (err) { unreadable.push(`dns_records: ${err.message}`); }

  // Check Nuclei findings for takeover templates
  let nucleiRuns = [];
  try {
    nucleiRuns = await readNucleiRuns(params.target_id, 10);
    for (const run of nucleiRuns) {
      for (const f of run.findings) {
        const tags = (f.info?.tags || []);
        const templateId = f['template-id'] || f.templateID || '';
        if (tags.includes('takeover') || templateId.includes('takeover')) {
          candidates.push({
            subdomain: f.host || f.url,
            template: templateId,
            name: f.info?.name,
            severity: f.info?.severity,
            matched_at: f['matched-at'] || f.matchedAt,
            risk: 'confirmed_by_nuclei',
          });
        }
      }
    }
  } catch (err) { unreadable.push(`nuclei_scans: ${err.message}`); }

  // Check subdomains with no HTTP response (dead subdomains = potential takeovers)
  try {
    const deadSubs = await query(`
      SELECT cs.subdomain
      FROM consolidated_subdomains cs
      WHERE cs.scope_target_id = $1
        AND NOT EXISTS (
          SELECT 1 FROM target_urls tu
          WHERE tu.scope_target_id = $1
            AND tu.url LIKE '%' || cs.subdomain || '%'
        )
      LIMIT $2`,
      [params.target_id, clampLimit(params.max_results)]
    );
    if (deadSubs.rows.length > 0) {
      candidates.push({
        category: 'dead_subdomains',
        count: deadSubs.rows.length,
        note: 'Subdomains with no HTTP response - check for dangling DNS',
        // Every row the query returned. A second cap here under a `count` taken from the same
        // rows meant the response said 50 and listed 20, and a caller reads the list.
        subdomains: deadSubs.rows.map(r => r.subdomain),
      });
    }
  } catch (err) { unreadable.push(`consolidated_subdomains: ${err.message}`); }

  return {
    candidates,
    total: candidates.length,
    ...describeRuns(nucleiRuns),
    unreadable: unreadable.length > 0 ? unreadable : undefined,
  };
}

// === Find Exposed Panels ===
const findExposedPanelsSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  max_results: z.number().optional().describe('Maximum results (default 50)'),
});

async function findExposedPanels(params) {
  const panelKeywords = [
    'admin', 'login', 'dashboard', 'panel', 'console', 'manager',
    'portal', 'cms', 'control', 'manage', 'backend', 'backoffice',
    'wp-admin', 'wp-login', 'phpmyadmin', 'adminer', 'grafana',
    'kibana', 'jenkins', 'gitlab', 'jira', 'confluence',
    'webmail', 'cpanel', 'plesk', 'directadmin',
  ];

  try {
    const pages = await openPages(params.target_id);
    if (!pages) return NO_TARGET;
    const res = await pages.find({ words: panelKeywords }, clampLimit(params.max_results));

    // Categorize
    const categorized = {
      admin_panels: [],
      login_pages: [],
      dashboards: [],
      cms_panels: [],
      dev_tools: [],
      other: [],
    };

    for (const row of res.rows) {
      const urlLower = (row.url + ' ' + (row.title || '')).toLowerCase();
      if (urlLower.includes('jenkins') || urlLower.includes('gitlab') || urlLower.includes('grafana') || urlLower.includes('kibana')) {
        categorized.dev_tools.push(row);
      } else if (urlLower.includes('wp-admin') || urlLower.includes('phpmyadmin') || urlLower.includes('cms') || urlLower.includes('wordpress')) {
        categorized.cms_panels.push(row);
      } else if (urlLower.includes('dashboard') || urlLower.includes('console')) {
        categorized.dashboards.push(row);
      } else if (urlLower.includes('login') || urlLower.includes('signin') || urlLower.includes('sign-in')) {
        categorized.login_pages.push(row);
      } else if (urlLower.includes('admin') || urlLower.includes('panel') || urlLower.includes('manage') || urlLower.includes('backend')) {
        categorized.admin_panels.push(row);
      } else {
        categorized.other.push(row);
      }
    }

    return {
      searched: pages.table,
      returned: res.rows.length,
      truncated: res.truncated,
      total: res.total,
      categories: categorized,
      note: res.total === 0 ? await pages.explainEmpty('a panel or login keyword') : undefined,
    };
  } catch (err) {
    return { error: err.message };
  }
}

// === Find API Endpoints ===
const findApiEndpointsSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  max_results: z.number().optional().describe('Maximum results (default 50)'),
});

async function findApiEndpoints(params) {
  const apiKeywords = [
    'api', 'swagger', 'graphql', 'graphiql', 'rest', 'v1', 'v2', 'v3',
    'openapi', 'docs', 'developer', 'endpoint', 'webhook',
    'oauth', 'token', 'auth', '.json', '.xml', '.yaml', '.yml',
    'wsdl', 'soap', 'grpc', 'websocket',
  ];

  try {
    const pages = await openPages(params.target_id);
    if (!pages) return NO_TARGET;
    const res = await pages.find({ words: apiKeywords }, clampLimit(params.max_results));

    // Categorize
    const categorized = {
      swagger_openapi: [],
      graphql: [],
      rest_api: [],
      documentation: [],
      authentication: [],
      other: [],
    };

    for (const row of res.rows) {
      const urlLower = row.url.toLowerCase();
      if (urlLower.includes('swagger') || urlLower.includes('openapi') || urlLower.includes('api-docs')) {
        categorized.swagger_openapi.push(row);
      } else if (urlLower.includes('graphql') || urlLower.includes('graphiql')) {
        categorized.graphql.push(row);
      } else if (urlLower.includes('docs') || urlLower.includes('developer') || urlLower.includes('documentation')) {
        categorized.documentation.push(row);
      } else if (urlLower.includes('oauth') || urlLower.includes('token') || urlLower.includes('auth')) {
        categorized.authentication.push(row);
      } else if (urlLower.includes('/api/') || urlLower.includes('/api.') || urlLower.includes('/v1') || urlLower.includes('/v2') || urlLower.includes('/v3') || urlLower.includes('/rest')) {
        categorized.rest_api.push(row);
      } else {
        categorized.other.push(row);
      }
    }

    return {
      searched: pages.table,
      returned: res.rows.length,
      truncated: res.truncated,
      total: res.total,
      categories: categorized,
      note: res.total === 0 ? await pages.explainEmpty('an API keyword') : undefined,
    };
  } catch (err) {
    return { error: err.message };
  }
}

// === Find Interesting Responses ===
const findInterestingResponsesSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  max_results: z.number().optional().describe('Maximum pages per group (default 25)'),
});

const RESPONSE_GROUPS = {
  forbidden_403: { statuses: [[403, 403]], note: 'Potential 403 bypass candidates' },
  unauthorized_401: { statuses: [[401, 401]], note: 'Authentication required - test for weak/default creds' },
  server_errors_5xx: { statuses: [[500, 599]], note: 'Server errors - potential info disclosure or injection points' },
  redirects: { statuses: [[301, 302], [307, 308]], note: 'Redirects - test for open redirect vulnerabilities' },
  uncommon_status_codes: {
    statuses: [[100, 199], [201, 300], [303, 306], [309, 400], [402, 402], [405, 499]],
    note: 'Uncommon HTTP status codes worth investigating',
  },
};

async function findInterestingResponses(params) {
  try {
    const pages = await openPages(params.target_id);
    if (!pages) return NO_TARGET;
    const limit = clampLimit(params.max_results, 25);
    const results = { searched: pages.table };
    let matched = 0;

    for (const [group, { statuses, note }] of Object.entries(RESPONSE_GROUPS)) {
      const res = await pages.find({ statuses }, limit);
      matched += res.total;
      if (res.total > 0) results[group] = { count: res.total, truncated: res.truncated, urls: res.rows, note };
    }

    // Response sizes are only stored for target_urls.
    if (pages.isUrl) {
      results.large_responses = pages.notRecorded('Response sizes');
    } else {
      const res = await pages.find({ extra: () => 'content_length > 100000' }, limit, {
        columns: 'url, title, content_length, technologies', order: 'content_length DESC',
      });
      matched += res.total;
      if (res.total > 0) {
        results.large_responses = {
          count: res.total,
          truncated: res.truncated,
          urls: res.rows,
          note: 'Large responses - potential data exposure or verbose error messages',
        };
      }
    }

    // A page nobody requested has no status to judge, so it can be in none of the groups above.
    const unknown = await pages.countWithoutStatus();
    if (unknown > 0) {
      results.pages_without_status = {
        count: unknown,
        note: pages.isUrl
          ? 'These pages have no recorded status, so they are in none of the groups. run_endpoint_scan requests them.'
          : 'These pages have no recorded status, so they are in none of the groups. The httpx scan records it.',
      };
    }
    if (matched === 0) results.note = await pages.explainEmpty('one of these response types');
    return results;
  } catch (err) {
    return { error: err.message };
  }
}

// === Find Sensitive Files / Info Disclosure ===
const findSensitiveFilesSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  max_results: z.number().optional().describe('Maximum results (default 50)'),
});

async function findSensitiveFiles(params) {
  const sensitivePatterns = [
    '.env', '.git', '.svn', '.htaccess', '.htpasswd', '.DS_Store',
    'web.config', 'wp-config', 'config.php', 'config.json', 'config.yml', 'config.yaml',
    'database.yml', 'settings.py', 'application.properties', 'appsettings.json',
    '.bak', '.backup', '.old', '.orig', '.save', '.swp', '.tmp',
    'dump.sql', 'backup.sql', 'database.sql', 'db.sql',
    'phpinfo', 'info.php', 'test.php', 'debug',
    'robots.txt', 'sitemap.xml', 'crossdomain.xml', 'clientaccesspolicy.xml',
    '.well-known', 'security.txt', 'humans.txt',
    'package.json', 'composer.json', 'Gemfile', 'requirements.txt',
    'Dockerfile', 'docker-compose', '.dockerignore',
    'server-status', 'server-info', 'elmah.axd', 'trace.axd',
  ];

  try {
    const pages = await openPages(params.target_id);
    if (!pages) return NO_TARGET;
    const res = await pages.find({ words: sensitivePatterns }, clampLimit(params.max_results),
      pages.isUrl ? undefined : { columns: 'url, status_code, title, content_length', order: 'status_code ASC, url' });

    // Group by category
    const grouped = {
      config_files: [],
      backup_files: [],
      source_control: [],
      debug_info: [],
      security_files: [],
      dependency_files: [],
      other: [],
    };

    for (const row of res.rows) {
      const urlLower = row.url.toLowerCase();
      if (urlLower.includes('.git') || urlLower.includes('.svn')) grouped.source_control.push(row);
      else if (urlLower.includes('.bak') || urlLower.includes('.backup') || urlLower.includes('.old') || urlLower.includes('.orig') || urlLower.includes('dump.sql') || urlLower.includes('backup.sql')) grouped.backup_files.push(row);
      else if (urlLower.includes('config') || urlLower.includes('.env') || urlLower.includes('settings') || urlLower.includes('application.properties') || urlLower.includes('.htaccess') || urlLower.includes('web.config')) grouped.config_files.push(row);
      else if (urlLower.includes('phpinfo') || urlLower.includes('debug') || urlLower.includes('server-status') || urlLower.includes('server-info') || urlLower.includes('elmah') || urlLower.includes('trace.axd') || urlLower.includes('info.php') || urlLower.includes('test.php')) grouped.debug_info.push(row);
      else if (urlLower.includes('robots.txt') || urlLower.includes('security.txt') || urlLower.includes('.well-known') || urlLower.includes('crossdomain') || urlLower.includes('clientaccess')) grouped.security_files.push(row);
      else if (urlLower.includes('package.json') || urlLower.includes('composer.json') || urlLower.includes('gemfile') || urlLower.includes('requirements.txt') || urlLower.includes('dockerfile')) grouped.dependency_files.push(row);
      else grouped.other.push(row);
    }

    return {
      searched: pages.table,
      returned: res.rows.length,
      truncated: res.truncated,
      total: res.total,
      categories: grouped,
      note: res.total === 0 ? await pages.explainEmpty('a sensitive file name') : undefined,
    };
  } catch (err) {
    return { error: err.message };
  }
}

// === Compare Scan Results ===
const compareScansSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  tool: z.enum([
    'amass', 'subfinder', 'sublist3r', 'assetfinder', 'httpx', 'nuclei',
    'gau', 'ctl', 'gospider', 'shuffledns', 'cewl', 'subdomainizer',
  ]).describe('Tool to compare scan results for'),
  max_items: z.number().int().positive().optional().describe(
    `How many changed items to list, per direction (default ${DIFF_ITEMS}, max 1000). The counts ` +
    'are over everything either way, and new_items_truncated / removed_items_truncated say ' +
    'whether the list is the whole of it. A new subdomain is the reason this tool exists, so ' +
    'raise this rather than reading the first fifty and stopping.'),
});

async function compareScans(params) {
  try {
    const table = `${params.tool}_scans`;
    const scans = await query(
      `SELECT scan_id, status, result, created_at, execution_time
       FROM ${table} WHERE scope_target_id = $1 AND status = 'success'
       ORDER BY created_at DESC LIMIT 5`,
      [params.target_id]
    );

    if (scans.rows.length < 2) {
      return { message: `Need at least 2 completed scans to compare. Found ${scans.rows.length}.` };
    }

    const comparison = {
      tool: params.tool,
      scans_compared: scans.rows.length,
      scans: scans.rows.map(s => ({
        scan_id: s.scan_id,
        date: s.created_at,
        execution_time: s.execution_time,
        result_length: s.result ? s.result.length : 0,
        result_line_count: s.result ? s.result.split('\n').length : 0,
      })),
    };

    // For subdomain tools, compare actual subdomain sets
    if (['amass', 'subfinder', 'sublist3r', 'assetfinder', 'gau', 'ctl', 'shuffledns'].includes(params.tool)) {
      const latest = new Set((scans.rows[0].result || '').split('\n').filter(Boolean));
      const previous = new Set((scans.rows[1].result || '').split('\n').filter(Boolean));

      const diffLimit = clampLimit(params.max_items, DIFF_ITEMS);
      const newItems = [...latest].filter(x => !previous.has(x));
      const removedItems = [...previous].filter(x => !latest.has(x));

      comparison.latest_vs_previous = {
        latest_count: latest.size,
        previous_count: previous.size,
        new_items: newItems.slice(0, diffLimit),
        new_count: newItems.length,
        new_items_truncated: newItems.length > diffLimit,
        removed_items: removedItems.slice(0, diffLimit),
        removed_count: removedItems.length,
        removed_items_truncated: removedItems.length > diffLimit,
      };
    }

    return comparison;
  } catch (err) {
    return { error: err.message };
  }
}

// === Get Scope Statistics ===
const getScopeStatsSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
});

async function getScopeStats(params) {
  const stats = {};

  // Per-tool scan counts and success rates
  const scanTables = [
    'amass_scans', 'subfinder_scans', 'sublist3r_scans', 'assetfinder_scans',
    'httpx_scans', 'nuclei_scans', 'gau_scans', 'ctl_scans',
    'gospider_scans', 'shuffledns_scans', 'cewl_scans', 'subdomainizer_scans',
    'metadata_scans', 'katana_url_scans', 'linkfinder_url_scans', 'waybackurls_scans',
    'gau_url_scans', 'gospider_url_scans', 'ffuf_url_scans',
    'amass_intel_scans', 'metabigor_company_scans',
  ];

  // Scanners end a failed run as either failed or error. "other" holds whatever is left, such as
  // pending, so the numbers always add up to total_scans.
  const statsSql = (table) => `
        SELECT
          '${table}'::text AS tbl,
          COUNT(*)::bigint AS total,
          COUNT(*) FILTER (WHERE status = 'success')::bigint AS success,
          COUNT(*) FILTER (WHERE status = 'running')::bigint AS running,
          COUNT(*) FILTER (WHERE status IN ('failed', 'error'))::bigint AS failed,
          COUNT(*) FILTER (WHERE status = 'cancelled')::bigint AS cancelled,
          MAX(created_at) AS last_run
        FROM ${table} WHERE scope_target_id = $1`;

  stats.tools = {};
  const rows = [];
  const unreadable = [];
  try {
    rows.push(...(await query(scanTables.map(statsSql).join('\nUNION ALL\n'), [params.target_id])).rows);
  } catch {
    for (const table of scanTables) {
      try {
        rows.push(...(await query(statsSql(table), [params.target_id])).rows);
      } catch (err) { unreadable.push(`${table}: ${err.message}`); }
    }
  }
  for (const row of rows) {
    const total = parseInt(row.total, 10);
    if (total === 0) continue;
    const counts = {
      successful: parseInt(row.success, 10),
      running: parseInt(row.running, 10),
      failed: parseInt(row.failed, 10),
      cancelled: parseInt(row.cancelled, 10),
    };
    stats.tools[row.tbl.replace('_scans', '')] = {
      total_scans: total,
      ...counts,
      other: total - Object.values(counts).reduce((sum, n) => sum + n, 0),
      last_run: row.last_run,
    };
  }
  if (unreadable.length > 0) stats.unreadable = unreadable;

  // Unique technology count
  try {
    const res = await query(
      `SELECT COUNT(DISTINCT unnest) as count FROM (SELECT unnest(technologies) FROM target_urls WHERE scope_target_id = $1 AND technologies IS NOT NULL) sub`,
      [params.target_id]
    );
    stats.unique_technologies = parseInt(res.rows[0]?.count || '0');
  } catch (err) { stats.unique_technologies = { error: err.message }; }

  // URLs by status code distribution
  try {
    const res = await query(`
      SELECT status_code, COUNT(*) as count
      FROM target_urls WHERE scope_target_id = $1
      GROUP BY status_code ORDER BY count DESC`,
      [params.target_id]
    );
    stats.status_code_distribution = res.rows;
  } catch (err) { stats.status_code_distribution = { error: err.message }; }

  return stats;
}

// === Find Unique Hosts ===
const findUniqueHostsSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  max_results: z.number().optional().describe('Maximum results (default 100)'),
});

async function findUniqueHosts(params) {
  const hosts = new Set();
  const unreadable = [];
  const sources = {
    consolidated_subdomains: 'SELECT subdomain AS host FROM consolidated_subdomains WHERE scope_target_id = $1',
    target_urls: "SELECT DISTINCT substring(url from '^[a-zA-Z]+://([^/:?#]+)') AS host FROM target_urls WHERE scope_target_id = $1",
    consolidated_company_domains: 'SELECT domain AS host FROM consolidated_company_domains WHERE scope_target_id = $1',
    consolidated_url_endpoints: `SELECT DISTINCT domain AS host FROM consolidated_url_endpoints
      WHERE scope_target_id = $1 AND deleted_at IS NULL`,
    // A URL target names a host itself, even before anything was scanned.
    scope_targets: `SELECT substring(scope_target from '^[a-zA-Z]+://([^/:?#]+)') AS host FROM scope_targets
      WHERE id = $1 AND type = 'URL'`,
  };
  for (const [table, sql] of Object.entries(sources)) {
    try {
      const res = await query(sql, [params.target_id]);
      res.rows.forEach((r) => { if (r.host) hosts.add(r.host.toLowerCase()); });
    } catch (err) {
      unreadable.push(`${table}: ${err.message}`);
    }
  }

  const sorted = [...hosts].sort();
  return {
    ...limitResults(sorted, clampLimit(params.max_results, 100)),
    unreadable: unreadable.length > 0 ? unreadable : undefined,
    note: sorted.length === 0 && unreadable.length === 0
      ? 'No subdomain, page or domain is stored for this target yet. Run its discovery phase first.' : undefined,
  };
}

// === Query by CIDR/ASN ===
const queryByCidrSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  cidr: z.string().optional().describe('CIDR block to search (e.g. "192.168.0.0/16")'),
  asn: z.string().optional().describe('ASN to search (e.g. "AS12345")'),
  organization: z.string().optional().describe('Organization name to search'),
  max_results: z.number().optional().describe('Maximum results (default 50)'),
});

async function queryByCidr(params) {
  let sql = `SELECT id, cidr_block, asn, organization, description, country, source, created_at
    FROM consolidated_network_ranges WHERE scope_target_id = $1`;
  const values = [params.target_id];
  let idx = 2;

  if (params.cidr) {
    sql += ` AND cidr_block ILIKE $${idx++}`;
    values.push(`%${params.cidr}%`);
  }
  if (params.asn) {
    sql += ` AND asn ILIKE $${idx++}`;
    values.push(`%${params.asn}%`);
  }
  if (params.organization) {
    sql += ` AND organization ILIKE $${idx++}`;
    values.push(`%${params.organization}%`);
  }
  const lim = clampLimit(params.max_results);
  sql += ` ORDER BY cidr_block ASC LIMIT ${lim + 1}`;

  try {
    const result = await query(sql, values);
    return limitFetched(result.rows, lim);
  } catch (err) {
    return { error: err.message };
  }
}

// === Query URLs by Technology Stack ===
const queryByTechStackSchema = z.object({
  target_id: z.string().uuid().describe('The scope target UUID'),
  technologies: z.array(z.string()).min(1).describe('Technologies to search for (e.g. ["React", "nginx", "PHP"])'),
  match_all: z.boolean().optional().describe('If true, URLs must match ALL technologies. If false (default), match ANY.'),
  max_results: z.number().optional().describe('Maximum results (default 50)'),
});

async function queryByTechStack(params) {
  try {
    const pages = await openPages(params.target_id);
    if (!pages) return NO_TARGET;
    if (pages.isUrl) return pages.notRecorded('Technologies');

    const filter = {
      extra: (first) => `(${params.technologies.map((_, i) => `array_to_string(technologies, ',') ILIKE $${first + i}`)
        .join(params.match_all ? ' AND ' : ' OR ')})`,
      extraValues: params.technologies.map((t) => `%${t}%`),
    };
    const lim = clampLimit(params.max_results);
    const res = await pages.find(filter, lim);
    return {
      data: res.rows,
      returned: res.rows.length,
      truncated: res.truncated,
      total: res.total,
      note: res.total === 0 ? await pages.explainEmpty('these technologies') : undefined,
    };
  } catch (err) {
    return { error: err.message };
  }
}

// === Search Across All Targets ===
const searchGlobalSchema = z.object({
  search_term: z.string().describe('Text to search for across ALL targets'),
  max_results: z.number().optional().describe('Maximum results per category (default 20)'),
});

async function searchGlobal(params) {
  const limit = clampLimit(params.max_results, 20);
  const results = {};
  const unreadable = [];
  const like = `%${params.search_term}%`;
  const vis = accessibleTargetSql(getCurrentPrincipal(), 'st', 2);
  const visAnd = vis.clause ? ` AND ${vis.clause}` : '';

  const searches = {
    subdomains: `SELECT cs.subdomain, st.scope_target, st.type
       FROM consolidated_subdomains cs JOIN scope_targets st ON st.id = cs.scope_target_id
       WHERE cs.subdomain ILIKE $1`,
    target_urls: `SELECT tu.url, tu.status_code, tu.title, st.scope_target, st.type
       FROM target_urls tu JOIN scope_targets st ON st.id = tu.scope_target_id
       WHERE (tu.url ILIKE $1 OR tu.title ILIKE $1)`,
    url_endpoints: `SELECT e.url, e.method, e.status_codes, st.scope_target, st.type
       FROM consolidated_url_endpoints e JOIN scope_targets st ON st.id = e.scope_target_id
       WHERE e.deleted_at IS NULL AND e.url ILIKE $1`,
    company_domains: `SELECT cd.domain, cd.source, st.scope_target
       FROM consolidated_company_domains cd JOIN scope_targets st ON st.id = cd.scope_target_id
       WHERE cd.domain ILIKE $1`,
    network_ranges: `SELECT nr.cidr_block, nr.asn, nr.organization, st.scope_target
       FROM consolidated_network_ranges nr JOIN scope_targets st ON st.id = nr.scope_target_id
       WHERE (nr.cidr_block ILIKE $1 OR nr.organization ILIKE $1 OR nr.asn ILIKE $1)`,
  };
  for (const [name, sql] of Object.entries(searches)) {
    try {
      const res = await query(`${sql}${visAnd} LIMIT ${limit}`, [like, ...vis.params]);
      if (res.rows.length > 0) results[name] = res.rows;
    } catch (err) {
      unreadable.push(`${name}: ${err.message}`);
    }
  }

  // Nuclei findings
  try {
    const res = await query(
      `SELECT ns.result, ns.status, st.scope_target
       FROM nuclei_scans ns
       JOIN scope_targets st ON st.id = ns.scope_target_id
       WHERE ns.status IN ('success', 'cancelled') AND ns.result ILIKE $1${visAnd}
       ORDER BY ns.created_at DESC LIMIT 5`,
      [like, ...vis.params]
    );
    const findings = [];
    for (const row of res.rows) {
      let parsed;
      try { parsed = JSON.parse(row.result); } catch { continue; }
      if (!Array.isArray(parsed)) continue;
      const term = params.search_term.toLowerCase();
      const matching = parsed.filter((f) => JSON.stringify(f).toLowerCase().includes(term)).slice(0, 5);
      if (matching.length > 0) {
        findings.push({
          scope_target: row.scope_target,
          partial: row.status === 'cancelled' || undefined,
          findings: matching.map((f) => ({
            name: f.info?.name,
            severity: f.info?.severity,
            host: f.host,
            matched_at: f['matched-at'] || f.matchedAt,
          })),
        });
      }
    }
    if (findings.length > 0) results.nuclei_findings = findings;
  } catch (err) {
    unreadable.push(`nuclei_findings: ${err.message}`);
  }

  if (Object.keys(results).length === 0) {
    results.note = 'Nothing matched in subdomains, target URLs, URL endpoints, company domains, network ranges '
      + 'or Nuclei findings of the targets you have access to.';
  }
  if (unreadable.length > 0) results.unreadable = unreadable;
  return results;
}

module.exports = {
  findSubdomainTakeoverSchema, findSubdomainTakeover,
  findExposedPanelsSchema, findExposedPanels,
  findApiEndpointsSchema, findApiEndpoints,
  findInterestingResponsesSchema, findInterestingResponses,
  findSensitiveFilesSchema, findSensitiveFiles,
  compareScansSchema, compareScans,
  getScopeStatsSchema, getScopeStats,
  findUniqueHostsSchema, findUniqueHosts,
  queryByCidrSchema, queryByCidr,
  queryByTechStackSchema, queryByTechStack,
  searchGlobalSchema, searchGlobal,
};
