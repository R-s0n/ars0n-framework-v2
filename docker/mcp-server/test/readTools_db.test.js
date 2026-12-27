const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

// The read tools against a real, migrated Postgres, as the read-only role the server runs with. The
// other tests answer queries from a fake, so only this one notices a column that does not exist, a
// table the role may not read, or a target shown to somebody without access.
//
// Set TRIAGE_TEST_DATABASE_URL to a throwaway database, as for the Go database tests. Never point it
// at a real one.
const DSN = (process.env.TRIAGE_TEST_DATABASE_URL || '').trim();
const maybe = (name, fn) => test(name, { skip: DSN ? false : 'TRIAGE_TEST_DATABASE_URL is not set' }, fn);

if (DSN) {
  process.env.DATABASE_URL = `${DSN}${DSN.includes('?') ? '&' : '?'}options=${encodeURIComponent('-c role=ars0n_mcp_ro')}`;
}

const { Pool } = require('pg');
const db = require('../src/db');
const { runWithPrincipal, assertTargetAccessForPrincipal } = require('../src/security');
const bugbounty = require('../src/tools/bugbounty');
const analysis = require('../src/tools/analysis');
const servers = require('../src/tools/servers');
const findings = require('../src/tools/findings');
const recon = require('../src/tools/recon');
const network = require('../src/tools/network');
const targets = require('../src/tools/targets');
const scans = require('../src/tools/scans');
const settings = require('../src/mcpSettings');

const id = () => crypto.randomUUID();
const ids = {
  owner: id(), member: id(), url: id(), hidden: id(), company: id(),
  amass: id(), ports: id(), nuclei: id(), metadata: id(),
};
const mark = ids.hidden.slice(0, 8);
const as = (user, fn) => runWithPrincipal({ userId: ids[user], isAdmin: false, scopes: ['mcp:read'] }, fn);

let seed;
const put = (sql, values) => seed.query(sql, values);

test.before(async () => {
  if (!DSN) return;
  seed = new Pool({ connectionString: DSN });
  for (const user of ['owner', 'member']) {
    await put(`INSERT INTO users (id, email, display_name, role) VALUES ($1, $2, $3, 'member')`,
      [ids[user], `${user}-${ids[user]}@test.invalid`, user]);
  }
  const target = `INSERT INTO scope_targets (id, type, mode, scope_target, active, created_by, visibility)
    VALUES ($1, $2, 'Passive', $3, FALSE, $4, $5)`;
  await put(target, [ids.url, 'URL', `https://app-${mark}.test`, ids.owner, 'workspace']);
  await put(target, [ids.hidden, 'Wildcard', `*.hidden-${mark}.test`, ids.owner, 'restricted']);
  await put(target, [ids.company, 'Company', `Hidden ${mark}`, ids.owner, 'restricted']);

  const endpoint = `INSERT INTO consolidated_url_endpoints
    (scope_target_id, url, normalized_url, domain, path, status_codes, deleted_at, endpoint_key)
    VALUES ($1, $2, $2, $3, $4, $5::jsonb, $6, $2)`;
  const host = `app-${mark}.test`;
  for (const [path, codes, gone] of [
    ['/admin/login', '[200]', null], ['/api/v1/users', '["403", 200]', null], ['/.env', '[]', null],
    ['/graphql', '[500]', null], ['/admin/removed', '[200]', new Date()],
  ]) await put(endpoint, [ids.url, `https://${host}${path}`, host, path, codes, gone]);

  await put(`INSERT INTO target_urls (url, scope_target_id, status_code, title, technologies, roi_score)
    VALUES ($1, $2, 200, 'Admin', ARRAY['nginx'], 80)`, [`https://admin.hidden-${mark}.test/admin`, ids.hidden]);
  await put(`INSERT INTO nuclei_scans (scan_id, scope_target_id, targets, templates, status, result)
    VALUES ($1, $2, ARRAY['x'], ARRAY['cves'], 'cancelled', $3)`, [ids.nuclei, ids.hidden, JSON.stringify([
    { 'template-id': 'example-takeover', host: `old.hidden-${mark}.test`, info: { name: 'Takeover', severity: 'high', tags: ['takeover'] } },
  ])]);
  await put(`INSERT INTO amass_scans (scan_id, scope_target_id, domain, status) VALUES ($1, $2, $3, 'cancelled')`,
    [ids.amass, ids.hidden, `hidden-${mark}.test`]);
  await put(`INSERT INTO dns_records (scan_id, record, record_type) VALUES ($1, $2, 'A')`,
    [ids.amass, `a.hidden-${mark}.test (FQDN) --> a_record --> 192.0.2.1 (IPAddress)`]);
  await put(`INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`,
    [ids.ports, ids.company]);
  await put(`INSERT INTO company_metadata_scans (scan_id, scope_target_id, ip_port_scan_id, status)
    VALUES ($1, $2, $3, 'success')`, [ids.metadata, ids.company, ids.ports]);
  await put(`INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url, status_code)
    VALUES ($1, '192.0.2.9', 443, 'https', $2, 200)`, [ids.ports, `https://192.0.2.9/${mark}`]);
  await put(`INSERT INTO parameter_enumeration_results
    (scan_id, scan_type, scope_target_id, endpoint_url, parameter_name, parameter_type)
    SELECT $1, 'arjun', $2, $3, 'p' || n, 'query' FROM generate_series(1, 60) n`,
  [ids.nuclei, ids.url, `https://${host}/search`]);
});

test.after(async () => {
  if (!DSN) return;
  await put('DELETE FROM scope_targets WHERE id IN ($1, $2, $3)', [ids.url, ids.hidden, ids.company]);
  await put('DELETE FROM users WHERE id IN ($1, $2)', [ids.owner, ids.member]);
  await seed.end();
  await db.getPool().end();
});

const inUrl = { target_id: ids.url };
const inHidden = { target_id: ids.hidden };

maybe('the finders read the endpoints of a URL target', async () => {
  const panels = await bugbounty.findExposedPanels(inUrl);
  assert.equal(panels.searched, 'consolidated_url_endpoints');
  assert.equal(panels.total, 1, 'the removed page must not count');

  const api = await bugbounty.findApiEndpoints(inUrl);
  assert.equal(api.total, 2);
  assert.equal(api.categories.graphql.length, 1);

  const files = await bugbounty.findSensitiveFiles(inUrl);
  assert.equal(files.categories.config_files.length, 1);

  const responses = await bugbounty.findInterestingResponses(inUrl);
  assert.equal(responses.forbidden_403.count, 1, 'a status code stored as text counts too');
  assert.equal(responses.server_errors_5xx.count, 1);
  assert.equal(responses.pages_without_status.count, 1);
  assert.equal(responses.large_responses.applicable, false);

  assert.deepEqual((await bugbounty.findUniqueHosts(inUrl)).data, [`app-${mark}.test`]);
  assert.equal((await servers.queryTargetUrls({ ...inUrl, status_code: 403 })).total, 1);
  assert.equal((await bugbounty.queryByTechStack({ ...inUrl, technologies: ['nginx'] })).applicable, false);

  for (const answer of [
    await analysis.findHighValueTargets(inUrl), await analysis.searchAll({ ...inUrl, search_term: 'admin' }),
  ]) {
    assert.ok(!answer.error, answer.error);
    assert.match(JSON.stringify(answer), /graphql|admin\/login/, 'no endpoint is in the answer');
    assert.ok(!JSON.stringify(answer).includes('/admin/removed'), 'a removed page is in the answer');
  }
});

maybe('the finders still read target_urls for a Wildcard target', async () => {
  const panels = await bugbounty.findExposedPanels(inHidden);
  assert.equal(panels.searched, 'target_urls');
  assert.equal(panels.total, 1);
  assert.equal((await bugbounty.queryByTechStack({ ...inHidden, technologies: ['NGINX'] })).total, 1);
  assert.equal((await servers.queryTargetUrls({ ...inHidden, technology: 'nginx' })).returned, 1);
  const tech = await findings.queryTechnologies(inHidden);
  assert.equal(tech.total, 1);
});

maybe('a stopped Nuclei scan keeps its findings and is called partial', async () => {
  const summary = await findings.getNucleiFindingSummary(inHidden);
  assert.equal(summary.total_findings, 1);
  assert.equal(summary.partial, true);
  const list = await findings.queryNucleiFindings(inHidden);
  assert.equal(list.total, 1);
  assert.equal(list.partial, true);
  const takeover = await bugbounty.findSubdomainTakeover(inHidden);
  assert.ok(takeover.candidates.some((c) => c.risk === 'confirmed_by_nuclei'));
  assert.equal(takeover.unreadable, undefined);
  const never = await findings.queryNucleiFindings(inUrl);
  assert.match(never.note, /has not run/);
});

maybe('scan counts name the runs that were cancelled', async () => {
  const stats = await bugbounty.getScopeStats(inHidden);
  assert.equal(stats.unreadable, undefined);
  assert.equal(stats.tools.amass.cancelled, 1);
  assert.equal(stats.tools.nuclei.total_scans, 1);
});

maybe('get_scan_status covers every scan table of each target type', async () => {
  for (const target of [ids.url, ids.hidden, ids.company]) {
    const status = await targets.getScanStatus({ target_id: target });
    assert.equal(status.unreadable, undefined, JSON.stringify(status.unreadable));
    assert.ok(status.never_ran.length > 0);
  }
  const company = await targets.getScanStatus({ target_id: ids.company });
  assert.equal(company.scans.ip_port_scan[0].scan_id, ids.ports);
});

maybe('a restricted target shows up for nobody without access', async () => {
  const hiddenIn = (answer) => JSON.stringify(answer).includes(mark)
    && JSON.stringify(answer).replaceAll(`app-${mark}`, '').includes(mark);
  const reads = {
    list_targets: () => targets.listTargets({ search: mark }),
    get_scope_overview: () => recon.getScopeOverview(),
    search_global: () => bugbounty.searchGlobal({ search_term: mark }),
    query_live_servers: () => servers.queryLiveServers({ search: mark }),
    query_dns_records: () => network.queryDnsRecords({ scan_id: ids.amass }),
    query_discovered_ips: () => network.queryDiscoveredIps({ scan_id: ids.ports }),
    check_scan_status: () => scans.checkScanStatus({ tool: 'metadata_company', scan_id: ids.metadata }),
  };
  for (const [tool, read] of Object.entries(reads)) {
    const seen = await as('owner', read);
    const refused = await as('member', read);
    assert.ok(!hiddenIn(refused), `${tool} shows a restricted target to a member without access`);
    assert.notDeepEqual(refused, seen, `${tool} answers the owner and an outsider the same`);
  }
});

maybe('query_parameters says how many there are', async () => {
  const { arjun } = await recon.queryParameters(inUrl);
  assert.deepEqual([arjun.parameters.length, arjun.returned, arjun.total, arjun.truncated], [50, 50, 60, true]);
});

maybe('an id without a target is told apart from a target without access', async () => {
  const check = (principal, target) => assertTargetAccessForPrincipal(principal, target, db.query);
  const admin = { userId: 'static-admin', isAdmin: true };
  const member = { userId: ids.member, isAdmin: false };
  assert.equal((await check(admin, ids.hidden)).allowed, true);
  assert.equal((await check(member, ids.hidden)).error, 'TARGET_ACCESS_DENIED');
  for (const who of [admin, member]) {
    assert.equal((await check(who, id())).error, 'TARGET_NOT_FOUND');
    assert.equal((await check(who, 'not-an-id')).error, 'TARGET_NOT_FOUND');
  }
});

maybe('the server can read its own settings', async () => {
  settings._reset();
  const read = [];
  await settings.refreshSettings({
    force: true,
    read: async () => {
      const res = await db.query('SELECT enabled, max_results, result_truncation_length FROM mcp_server_config LIMIT 1');
      read.push(...res.rows);
      return res.rows[0];
    },
  });
  assert.equal(read.length, 1);
  assert.equal(typeof read[0].enabled, 'boolean');
});
