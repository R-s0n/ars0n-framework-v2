const test = require('node:test');
const assert = require('node:assert/strict');

// What a tool answers when there is nothing, when something was stopped, and when a save did or did
// not happen. The API and the database are replaced, so each test decides what is stored.
const sent = [];
const queries = [];
let api = {};
let rowsFor = () => [];

function stub(file, exports) {
  const path = require.resolve(file);
  require.cache[path] = { id: path, filename: path, loaded: true, exports };
}
async function call(method, path, body) {
  sent.push({ method, path, body });
  const answer = api[`${method} ${path.split('?')[0]}`] ?? api[method];
  if (answer instanceof Error) throw answer;
  if (typeof answer === 'function') return answer(path, body);
  if (answer === undefined) throw new Error(`API ${method} ${path} failed (404): 404 page not found`);
  return structuredClone(answer);
}
stub('../src/api', {
  apiGet: (p) => call('GET', p), apiPost: (p, b) => call('POST', p, b), apiPut: (p, b) => call('PUT', p, b),
  apiPatch: (p, b) => call('PATCH', p, b), apiDelete: (p) => call('DELETE', p),
  getAuthHeaders: () => ({}),
});
stub('../src/db', {
  getPool: () => null,
  query: async (sql, params) => {
    queries.push({ sql, params });
    const rows = rowsFor(sql, params);
    if (rows instanceof Error) throw rows;
    return { rows };
  },
});

const { runWithPrincipal } = require('../src/security');
const bugbounty = require('../src/tools/bugbounty');
const servers = require('../src/tools/servers');
const findings = require('../src/tools/findings');
const targets = require('../src/tools/targets');
const network = require('../src/tools/network');
const recon = require('../src/tools/recon');
const scans = require('../src/tools/scans');
const company = require('../src/tools/company');
const wildcard = require('../src/tools/wildcard');
const settings = require('../src/tools/settings');
const configs = require('../src/tools/toolconfigs');
const vector = require('../src/tools/vectortools');
const kb = require('../src/tools/knowledgebase');
const endpoints = require('../src/tools/endpoints');
const workflows = require('../src/tools/workflows');

const target = { target_id: '11111111-1111-4111-8111-111111111111' };

test.beforeEach(() => {
  sent.length = 0;
  queries.length = 0;
  api = {};
  rowsFor = () => [];
});

// --- finders -----------------------------------------------------------------------------------

const FINDERS = {
  find_exposed_panels: bugbounty.findExposedPanels,
  find_api_endpoints: bugbounty.findApiEndpoints,
  find_sensitive_files: bugbounty.findSensitiveFiles,
  find_interesting_responses: bugbounty.findInterestingResponses,
  query_target_urls: servers.queryTargetUrls,
};

test('a server that did not answer the newest Metadata run reads as older data', async () => {
  let missed = null;
  rowsFor = (sql) => {
    if (/SELECT id, url, status_code, title/.test(sql)) return [{ url: 'https://a.example.test', metadata_missed_at: missed }];
    return /FROM scope_targets/.test(sql) ? [{ type: 'Wildcard' }] : [];
  };
  assert.equal((await servers.queryTargetUrls(target)).note, undefined);
  missed = '2026-01-02T10:00:00Z';
  assert.match((await servers.queryTargetUrls(target)).note, /Their data is older/);
});

test('a finder searches the endpoints of a URL target, and says so when there are none', async () => {
  rowsFor = (sql) => (/FROM scope_targets/.test(sql) ? [{ type: 'URL' }] : []);
  for (const [name, find] of Object.entries(FINDERS)) {
    queries.length = 0;
    const out = await find(target);
    const asked = queries.map((q) => q.sql).join('\n');
    assert.match(asked, /FROM consolidated_url_endpoints/, name);
    assert.doesNotMatch(asked, /FROM target_urls/, `${name} looks in a table a URL target never fills`);
    assert.match(asked, /deleted_at IS NULL/, `${name} would list removed endpoints`);
    assert.match(out.note, /nothing was searched/, `${name} lets an empty target read as a clean one`);
  }
  const tech = await bugbounty.queryByTechStack({ ...target, technologies: ['nginx'] });
  assert.equal(tech.applicable, false);
});

test('scan counts add up, with failed, error and cancelled runs in them', async () => {
  rowsFor = (sql) => (/COUNT\(\*\) FILTER/.test(sql) && /UNION ALL/.test(sql)
    ? [{ tbl: 'httpx_scans', total: '7', success: '2', running: '0', failed: '3', cancelled: '1', last_run: null }] : []);
  const { httpx } = (await bugbounty.getScopeStats(target)).tools;
  assert.deepEqual([httpx.successful, httpx.failed, httpx.cancelled, httpx.other], [2, 3, 1, 1]);
  assert.match(queries[0].sql, /'failed', 'error'/);
});

// --- Nuclei ------------------------------------------------------------------------------------

test('findings of a stopped Nuclei scan are returned and marked partial', async () => {
  rowsFor = (sql) => (/result IS NOT NULL/.test(sql) ? [{
    scan_id: 's', status: 'cancelled', created_at: null,
    result: JSON.stringify([{ 'template-id': 'x', host: 'a.test', info: { name: 'X', severity: 'high' } }]),
  }] : []);
  const out = await findings.queryNucleiFindings(target);
  assert.equal(out.total, 1);
  assert.equal(out.partial, true);
  assert.match(out.note, /stopped early/);
  assert.match(queries[0].sql, /'success', 'cancelled'/);
});

test('no Nuclei result is never reported as zero findings alone', async () => {
  rowsFor = (sql) => (/GROUP BY status/.test(sql) ? [{ status: 'failed', count: '4' }] : []);
  assert.match((await findings.getNucleiFindingSummary(target)).note, /4 failed/);
  rowsFor = () => [];
  assert.match((await findings.getNucleiFindingSummary(target)).note, /has not run/);
});

// --- access ------------------------------------------------------------------------------------

test('every tool that reads across targets filters by access, and an admin sees all', async () => {
  const scanId = '22222222-2222-4222-8222-222222222222';
  const reads = {
    list_targets: () => targets.listTargets({}),
    get_scope_overview: () => recon.getScopeOverview(),
    search_global: () => bugbounty.searchGlobal({ search_term: 'a' }),
    query_live_servers: () => servers.queryLiveServers({}),
    query_live_servers_by_scan: () => servers.queryLiveServers({ scan_id: scanId }),
    query_dns_records: () => network.queryDnsRecords({ scan_id: scanId }),
    query_discovered_ips: () => network.queryDiscoveredIps({ scan_id: scanId }),
    check_scan_status: () => scans.checkScanStatus({ tool: 'metadata_company', scan_id: scanId }),
    get_scan_history: () => scans.getScanHistory({ tool: 'metadata_company', ...target }),
  };
  const member = { userId: 'member-1', isAdmin: false, scopes: ['mcp:read'] };
  for (const [name, read] of Object.entries(reads)) {
    queries.length = 0;
    await runWithPrincipal(member, read);
    assert.ok(queries.length > 0, name);
    for (const { sql, params } of queries) {
      assert.match(sql, /scope_target_members/, `${name} reads without checking access: ${sql}`);
      assert.ok(params.includes('member-1'), name);
    }
    queries.length = 0;
    await runWithPrincipal({ userId: 'admin-1', isAdmin: true, scopes: ['mcp:read'] }, read);
    for (const { sql } of queries) assert.doesNotMatch(sql, /scope_target_members/, name);
  }
});

test('list_targets says how many targets there are, not how many it returned', async () => {
  rowsFor = (sql) => (/COUNT\(\*\)/.test(sql) ? [{ count: '124' }]
    : Array.from({ length: 11 }, (_, i) => ({ id: i, type: 'URL', scope_target: `t${i}.test` })));
  const out = await targets.listTargets({ max_results: 10, search: 'needle' });
  assert.deepEqual([out.returned, out.truncated, out.total], [10, true, 124]);
  assert.ok(queries.every((q) => q.params.includes('%needle%')));
});

test('get_scan_status names what never ran and what could not be read', async () => {
  rowsFor = (sql) => {
    if (/SELECT type FROM/.test(sql)) return [{ type: 'URL' }];
    if (/UNION ALL/.test(sql)) return new Error('permission denied');
    if (/x8_scans/.test(sql)) return new Error('permission denied');
    if (/arjun_scans/.test(sql)) return [{ tbl: 'arjun_scans', scan_id: 'a1', status: 'success' }];
    return [];
  };
  const out = await targets.getScanStatus(target);
  assert.equal(out.scans.arjun[0].scan_id, 'a1');
  assert.deepEqual(out.unreadable.map((u) => u.scan), ['x8']);
  assert.ok(out.never_ran.includes('katana_url'));
  assert.ok(!out.never_ran.includes('x8'), 'a table that could not be read is not a scan that never ran');
});

// --- saving ------------------------------------------------------------------------------------

const OOB = {
  provider: 'custom', listening_url: 'https://listen.test/a', results_url: 'https://listen.test/r',
  auth_header_preview: 'X-Key: abc...wxyz', has_auth_header: true, wildcard_dns: false, poll_after_param: 'since',
};

test('saving one webhook setting keeps the others and never sends a masked secret back', async () => {
  api = { 'GET /oob-webhook': { settings: OOB }, POST: { ok: true } };
  await settings.manageOobWebhook({ action: 'save', results_url: 'https://listen.test/new' });
  const { body } = sent.find((s) => s.method === 'POST');
  assert.equal(body.provider, 'custom');
  assert.equal(body.listening_url, 'https://listen.test/a');
  assert.equal(body.results_url, 'https://listen.test/new');
  assert.equal(body.poll_after_param, 'since');
  assert.equal(body.auth_header, '');
  assert.equal(body.clear_auth_header, false);
});

test('changing the webhook provider drops the addresses of the old one', async () => {
  api = { 'GET /oob-webhook': { settings: OOB }, POST: { ok: true } };
  await settings.manageOobWebhook({ action: 'save', provider: 'rs0n_io', collector_host: 'box.rs0n.observer' });
  const { body } = sent.find((s) => s.method === 'POST');
  assert.deepEqual([body.listening_url, body.results_url, body.poll_after_param], ['', '', '']);
  assert.equal(body.collector_host, 'box.rs0n.observer');
});

test('choosing another collector drops the address of the old one', async () => {
  const stored = { provider: 'rs0n_io', collector_label: 'old', collector_host: 'old.rs0n.observer',
    listening_url: 'https://old.rs0n.observer', results_url: 'https://api.test/captures' };
  api = { 'GET /oob-webhook': { settings: stored }, POST: { ok: true } };
  await settings.manageOobWebhook({ action: 'save', collector_host: 'new.rs0n.observer' });
  const { body } = sent.find((s) => s.method === 'POST');
  assert.deepEqual([body.collector_host, body.collector_label, body.listening_url], ['new.rs0n.observer', '', '']);
  assert.equal(body.results_url, 'https://api.test/captures');
});

test('nothing is saved when the stored webhook settings cannot be read', async () => {
  api = { 'GET /oob-webhook': new Error('API GET /oob-webhook failed (500)'), POST: { ok: true } };
  await assert.rejects(settings.manageOobWebhook({ action: 'save', results_url: 'https://listen.test/new' }));
  assert.equal(sent.filter((s) => s.method === 'POST').length, 0);
});

test('manage_mcp_config changes nothing it was not asked to change', async () => {
  api = {
    'GET /api/mcp-config': { enabled: true, port: 3001, max_results: 50, result_truncation_length: 3000 },
    POST: (_path, body) => body,
  };
  await wildcard.manageMcpConfig({ action: 'update', max_results: 20 });
  const { body } = sent.find((s) => s.method === 'POST');
  assert.deepEqual([body.enabled, body.max_results, body.result_truncation_length], [true, 20, 3000]);
  assert.ok(!('port' in wildcard.manageMcpConfigSchema.shape), 'nothing listens on a port saved here');

  api = { 'GET /api/mcp-config': new Error('API GET /api/mcp-config failed (500)'), POST: {} };
  sent.length = 0;
  await wildcard.manageMcpConfig({ action: 'update', max_results: 20 }).catch(() => null);
  assert.equal(sent.filter((s) => s.method === 'POST').length, 0, 'unread settings would be replaced by defaults');
});

test('the config tool only offers settings the server stores', async () => {
  api = { GET: {} };
  for (const tool of ['katana', 'gospider']) {
    const out = await configs.manageToolConfig({ action: 'get', tool, ...target });
    for (const key of ['cache_bust', 'reuse_session']) {
      assert.ok(!(key in out.fields), `${tool} offers ${key}`);
      assert.ok(!out.probe_writes.includes(key), `${tool} says the probe writes ${key}`);
    }
  }
});

test('Burp gets the servers of the last httpx run, and no older ones when it found nothing', async () => {
  const stored = { result: '{"url":"https://a.example.com:443"}\n' };
  rowsFor = (sql) => {
    if (sql.includes('FROM httpx_scans')) return [stored];
    return sql.includes('FROM target_urls') ? [{ url: 'https://old.example.com' }] : [];
  };
  api = { POST: {} };
  const found = await wildcard.populateBurp({ action: 'urls', ...target });
  assert.deepEqual([found.sent, found.source], [1, 'httpx_scan']);
  assert.deepEqual(sent[0].body, { urls: ['https://a.example.com:443'], scope_target_id: target.target_id });
  assert.match(queries[0].sql, /status IN \('success', 'completed'\)/);

  sent.length = 0;
  stored.result = '';
  const none = await wildcard.populateBurp({ action: 'urls', ...target });
  assert.match(none.error, /^The last httpx run found no live web servers\./);
  assert.equal(sent.length, 0);
});

test('the Nuclei settings say whether anyone saved them', async () => {
  api = { GET: { targets: [], templates: ['cves'], created_at: null } };
  assert.equal((await configs.manageToolConfig({ action: 'get', tool: 'nuclei', ...target })).stored, false);
  api = { GET: { targets: [], templates: ['cves'], created_at: '2026-01-02T03:04:05Z' } };
  assert.equal((await configs.manageToolConfig({ action: 'get', tool: 'nuclei', ...target })).stored, true);
});

test('build_wordlist asks for a list that exists and says it is not saved', async () => {
  api = { POST: (path) => (path.endsWith('/brute') ? { message: 'admin\napi\n' } : new Error('wrong type')) };
  const out = await company.enrichCompanyAssets({ action: 'build_wordlist', ...target });
  assert.deepEqual([out.wordlist_type, out.entries, out.saved], ['brute', 2, false]);
  assert.deepEqual(company.enrichCompanyAssetsSchema.shape.wordlist_type.unwrap().options, ['mutations', 'brute']);
});

// --- catalogues and search ---------------------------------------------------------------------

test('the template list filters by directory and by path', async () => {
  const template = (path) => ({ id: path.split('/').pop().replace('.yaml', ''), path, directory: path.split('/').slice(0, -1).join('/') });
  api = { 'GET /nuclei-templates': { templates: [
    template('http/takeovers/example-takeover.yaml'), template('http/cves/2024/CVE-2024-1.yaml'),
    template('http/cves-old/CVE-1999-1.yaml'),
  ] } };
  const ids = async (params) => (await wildcard.listNucleiTemplates(params)).data.map((t) => t.id);
  assert.deepEqual(await ids({ directory: 'http/takeovers' }), ['example-takeover']);
  assert.deepEqual(await ids({ directory: '/http/cves/' }), ['CVE-2024-1'], 'a directory is not a prefix of its neighbour');
  assert.deepEqual(await ids({ pattern: 'cves/2024' }), ['CVE-2024-1']);
  const { directories } = await wildcard.listNucleiTemplates({});
  assert.ok(directories.some((d) => d.dir === 'http/takeovers' && d.count === 1));
});

test('a missing knowledge base file is not blamed on the api image', async () => {
  api = { GET: new Error('API GET /knowledge-base/file failed (404): {"error":"unknown_file","message":"No file"}') };
  const missing = await kb.readKnowledgeFile({ path: 'methodology/nope.md' });
  assert.match(missing.error, /no knowledge base file at that path/);
  api = { GET: new Error('API GET /knowledge-base/file failed (404): 404 page not found') };
  assert.match((await kb.readKnowledgeFile({ path: 'methodology/nope.md' })).error, /Rebuild the api service/);
});

test('a search without hits says how the words were matched', async () => {
  api = { 'GET /knowledge-base/search': { hits: [], total_matches: 0 } };
  assert.match((await kb.searchKnowledgeBase({ query: 'jwt none' })).hint, /all of these words/);
});

test('a long hit is cut around the word that matched, not around the whole query', async () => {
  const line = `${'x '.repeat(900)}the jwt header says none${' y'.repeat(900)}`;
  api = { 'GET /knowledge-base/search': { hits: [{ path: 'methodology/a.md', line_number: 3, line, heading: '' }], total_matches: 1 } };
  const [match] = (await kb.searchKnowledgeBase({ query: 'none jwt' })).matches;
  assert.match(match.line, /jwt header says none/);
});

// --- attack tool results -----------------------------------------------------------------------

const EXPLAIN = 'long explanation '.repeat(50);
const finding = (n) => ({
  id: `f${n}`, vector_id: `v${n}`, tool: 'dalfox', kind: 'V', severity: 'high', param: 'q', url: `https://a.test/?q=${n}`,
  payload: 'p'.repeat(900), raw_request: 'GET / HTTP/1.1', raw_response: 'r'.repeat(5000), triage: 'new',
  explain: { title: 'Reached an executable position', what_it_proved: EXPLAIN, validation_steps: ['step'] },
});
const results = (over = {}) => ({
  scan_id: 's1', scan: { status: 'completed', verdict: 'found' }, findings: [finding(1), finding(2), finding(3)],
  skipped: [], untested: [], traces: [{ exit_detail: 'exit 0', stdout: 'o'.repeat(4000) }],
  rate_observations: [{ verdict: 'ok' }, { verdict: 'ok' }],
  canary: { fired: true, meaning: 'The control fired.', findings: [finding(9)] }, ...over,
});

test('results are compact by default and explain each kind once', async () => {
  api = { GET: results() };
  const out = await vector.manageXSS({ action: 'results', tool: 'dalfox', ...target });
  const text = JSON.stringify(out);
  assert.equal(out.findings.length, 3);
  assert.equal(text.split('Reached an executable position').length - 1, 1, 'the explanation is repeated');
  assert.ok(!text.includes('r'.repeat(400)), 'a response body is in the compact rows');
  assert.ok(text.length < 6000, `${text.length} characters for three findings`);
  assert.equal(out.canary.fired, true);
  assert.equal(out.traces.total, 1);
  assert.equal(out.rate_observations.by_verdict.ok, 2);
});

test('results can be limited, read in full, or read one finding at a time', async () => {
  api = { GET: results() };
  const read = (extra) => vector.manageXSS({ action: 'results', tool: 'dalfox', ...target, ...extra });
  const one = await read({ max_results: 1 });
  assert.deepEqual([one.findings.length, one.findings_total, one.findings_truncated], [1, 3, true]);
  const full = await read({ detail: 'full' });
  assert.equal(full.findings[0].raw_response.length, 5000);
  assert.equal(full.traces.rows.length, 1);
  assert.equal((await read({ finding_id: 'f2' })).finding.raw_response.length, 5000);
  assert.match((await read({ finding_id: 'gone' })).error, /no finding with that id/);
  const both = await vector.manageXSS({ action: 'results', tools: ['dalfox', 'kxss'], ...target });
  assert.ok(!JSON.stringify(both).includes('r'.repeat(400)), 'the form for several tools is not compact');
});

test('a tool that never ran is not a clean result', async () => {
  api = { GET: results({ scan: null, scan_id: null, findings: [], traces: [], rate_observations: [], canary: null }) };
  const out = await vector.manageXSS({ action: 'results', tool: 'dalfox', ...target });
  assert.match(out.note, /has not run on this target yet/);

  api = { GET: results({ findings: [], skipped: [
    { insertion_point: 'header', reason: 'no webhook', method: 'GET', domain: 'a.test', path: '/1' },
    { insertion_point: 'header', reason: 'no webhook', method: 'GET', domain: 'a.test', path: '/2' },
  ] }) };
  const skipped = await vector.manageXSS({ action: 'results', tool: 'dalfox', ...target });
  assert.match(skipped.note, /2 attack vectors were never sent/);
  assert.equal(skipped.skipped.by_reason[0].count, 2);
});

test('what every finding of a kind repeats is said once, and pages can be read on', async () => {
  const same = { kind: 'no-cache-detected', confidence: 'not tested: no cache here', evidence: 'E'.repeat(200) };
  const rows = [1, 2, 3, 4].map((n) => ({ id: `f${n}`, url: `https://a.test/${n}`, severity: 'info', ...same }));
  api = { GET: results({ findings: rows }) };
  const read = (extra) => vector.manageCache({ action: 'results', tool: 'wcvs', ...target, ...extra });
  const out = await read();
  assert.equal(JSON.stringify(out).split(same.evidence).length - 1, 1);
  assert.equal(out.same_for_all_of_kind['no-cache-detected'].confidence, same.confidence);
  assert.equal(out.findings[3].url, 'https://a.test/4');

  const second = await read({ max_results: 3, offset: 3 });
  assert.deepEqual(second.findings.map((f) => f.id), ['f4']);
  assert.deepEqual([second.findings_total, second.findings_truncated], [4, false]);
  assert.equal(second.findings[0].evidence, same.evidence, 'a single row keeps its own text');
});

// --- endpoint scan -----------------------------------------------------------------------------

test('endpoint findings say once what a host shares', async () => {
  const signal = (kind, over = {}) => ({ severity: 'p3', kind, title: kind, detail: `About ${kind}.`, confidence: 'measured', ...over });
  const page = (n, signals, host = 'a.test') => ({
    endpoint_id: `e${n}`, method: 'GET', url: `https://${host}/${n}`, status_code: 200, interest_score: n,
    technologies: ['nginx'], security_headers: { missing: ['Content-Security-Policy'] }, signals,
  });
  const scan = (list) => ({ GET: { status: 'success', investigation: { status: 'success', endpoints: list } } });
  const read = (extra) => endpoints.getEndpointScanResults({ ...target, section: 'findings', ...extra });

  api = scan([
    ...Array.from({ length: 30 }, (_, n) => page(n, [signal('csp_absent'), signal('reflected', { evidence: `p${n}` })])),
    page(99, [signal('upload', { severity: 'p1' })], 'b.test'),
  ]);
  const out = await read();
  assert.deepEqual([out.data.length, out.total, out.truncated], [15, 31, true]);
  const host = out.hosts.find((h) => h.host === 'a.test');
  assert.deepEqual([host.endpoints, host.signals[0].kind, host.signals[0].on_endpoints], [30, 'csp_absent', 30]);
  assert.deepEqual(host.technologies, ['nginx']);
  assert.ok(out.data.every((e) => !e.signals.some((s) => s.kind === 'csp_absent')));
  assert.equal(JSON.stringify(out).split('About reflected.').length - 1, 1, 'the explanation is repeated');
  assert.equal(out.signal_details.upload, 'About upload.');

  const full = await read({ detail: 'full' });
  assert.equal(full.hosts, undefined);
  assert.ok(full.data.some((e) => e.signals.some((s) => s.kind === 'csp_absent' && s.detail)));

  // Nothing of their own is not the same as nothing.
  api = scan([1, 2, 3, 4].map((n) => page(n, [signal('csp_absent')])));
  const shared = await read();
  assert.equal(shared.total, 0);
  assert.match(shared.note, /hosts holds the signals they share/);
});

// --- exports and auto scan ---------------------------------------------------------------------

test('an exported file comes with the command that copies it out', () => {
  const compose = require('node:fs').readFileSync(
    require('node:path').join(__dirname, '..', '..', '..', 'docker-compose.yml'), 'utf8').replaceAll('\r\n', '\n');
  const service = compose.slice(compose.indexOf('\n  mcp-server:\n'));
  const name = service.match(/container_name: (\S+)/)[1];
  assert.match(service.slice(0, service.indexOf('\n\n  ')), /mcp_exports:\/app\/exports/);

  process.env.MCP_EXPORT_DIR = '/app/exports';
  try {
    assert.equal(wildcard.copyCommand('/app/exports/my export.zip', true), `docker cp "${name}:/app/exports/my export.zip" .`);
    assert.ok(!wildcard.copyCommand('/app/exports/$(id).zip', true).includes('$('), 'a file name must not run in the shell');
    assert.equal(wildcard.copyCommand('/app/exports/a.zip', false), undefined);
  } finally {
    delete process.env.MCP_EXPORT_DIR;
  }
});

test('a refused auto scan says why in plain words', async () => {
  rowsFor = () => [{ type: 'Wildcard' }];
  api = { POST: new Error('API POST /api/auto-scan/session/start failed (409): '
    + '{"error":"auto_scan_already_running","message":"An auto scan is already running on this target.","session_id":"s9"}') };
  const out = await workflows.startAutoScan(target);
  assert.deepEqual([out.started, out.error, out.session_id], [false, 'An auto scan is already running on this target.', 's9']);

  api = { POST: { session_id: 's1' } };
  assert.match((await workflows.startAutoScan(target)).next, /get_auto_scan_sessions/);
  api = { POST: new Error('API POST /api/auto-scan/session/start failed (500): Failed to create session') };
  await assert.rejects(workflows.startAutoScan(target), /500/);
});

// --- targets that do not exist -----------------------------------------------------------------

test('every tool answers "Target not found" for an id that names no target', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => ({ ok: true, status: 200, text: async () => '{}', json: async () => ({}) }));
  const tools = require('../src/index').createServer()._registeredTools;
  const admin = { userId: 'static-admin', isAdmin: true, scopes: ['mcp:read', 'mcp:hunt', 'mcp:secrets'] };
  const gone = '00000000-0000-4000-8000-000000000000';
  let checked = 0;
  for (const [name, tool] of Object.entries(tools)) {
    const fields = tool.inputSchema.shape;
    const args = fields.target_id ? { target_id: gone } : fields.scope_target_ids && { scope_target_ids: [gone] };
    if (!args) continue;
    checked += 1;
    sent.length = 0;
    const out = await runWithPrincipal(admin, () => tool.handler({ action: 'list', ...args }, {}));
    assert.equal(out.isError, true, name);
    assert.match(out.content[0].text, /TARGET_NOT_FOUND/, name);
    assert.deepEqual(sent, [], `${name} still called the API`);
  }
  assert.ok(checked > 110, `${checked} tools were checked`);
});

// --- attack tools ------------------------------------------------------------------------------

test('a start the API turns down says what is missing or which run to follow', async () => {
  const scanPath = (tool) => `/xss/${target.target_id}/${tool}/scan`;
  const refuse = (tool, status, body) => {
    api[`POST ${scanPath(tool)}`] = new Error(`API POST ${scanPath(tool)} failed (${status}): ${JSON.stringify(body)}\n`);
  };
  api[`POST ${scanPath('dalfox')}`] = { scan_id: 'new', status: 'running' };
  refuse('domdig', 409, { error: 'scan_running', message: 'domdig is already running.', scan_id: 'old' });
  refuse('xssfuzz', 400, { error: 'nothing_to_test', message: 'It needs a query parameter.' });

  const all = await vector.manageXSS({ ...target, action: 'run', tools: ['dalfox', 'domdig', 'xssfuzz'] });
  assert.equal(all.results.dalfox.scan_id, 'new');
  assert.equal(all.results.domdig.already_running, 'old');
  assert.equal(all.results.xssfuzz.skipped, 'It needs a query parameter.');
  assert.deepEqual(all.not_started, ['xssfuzz'], 'a tool that is already running did start');

  const one = await vector.manageXSS({ ...target, action: 'run', tool: 'domdig' });
  assert.deepEqual([one.started, one.already_running], [false, 'old']);
  refuse('domdig', 500, { error: 'other', message: 'broken' });
  await assert.rejects(vector.manageXSS({ ...target, action: 'run', tool: 'domdig' }), /failed \(500\)/);
});

test('a run that tested nothing is not described as clean', () => {
  const { shapeResults } = require('../src/utils/vectorResults');
  const scan = { id: 's', status: 'completed', verdict: 'nothing_tested', verdict_reason: 'Every vector is out of scope.' };
  const out = shapeResults({ scan, findings: [], skipped: [{ reason: 'Out of scope' }] }, {}, 'lfimap');
  assert.match(out.note, /tested nothing.*not a clean result\. Every vector is out of scope\./);
});
