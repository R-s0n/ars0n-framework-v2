const test = require('node:test');
const assert = require('node:assert/strict');

// The workflow tools with the API and the database replaced: what is posted, in which order, and
// what the assistant is told about the next step.
const posted = [];
let targetType = 'URL';
let fuzzSteps = [];
let nucleiHasTargets = true;
let endpointRun = { run_id: 'r1', status: 'running', total_endpoints: 3 };

function stub(file, exports) {
  const path = require.resolve(file);
  require.cache[path] = { id: path, filename: path, loaded: true, exports };
}
stub('../src/api', {
  apiGet: async (p) => {
    if (p.startsWith('/fuzz/')) return { steps: fuzzSteps };
    return [];
  },
  apiPost: async (p, body) => {
    posted.push({ path: p, body });
    if (p.includes('nuclei') && !nucleiHasTargets) {
      throw new Error(`API POST ${p} failed (400): No httpx results for this target yet. Run httpx first.`);
    }
    return { scan_id: `scan-${posted.length}` };
  },
  apiPut: async () => ({}), apiPatch: async () => ({}), apiDelete: async () => ({}),
});
stub('../src/db', {
  getPool: () => null,
  query: async (sql) => (/FROM scope_targets/.test(sql) && targetType ? { rows: [{ type: targetType }] } : { rows: [] }),
});
stub('../src/tools/endpoints', {
  ...require('../src/tools/endpoints'),
  consolidateEndpoints: async () => ({ status: 'success', endpoints: 4 }),
  runEndpointScan: async () => endpointRun,
});

const workflows = require('../src/tools/workflows');
const target = '11111111-1111-4111-8111-111111111111';
const url = (phase) => workflows.runUrlWorkflow({ target_id: target, phase });

test.beforeEach(() => {
  posted.length = 0;
  targetType = 'URL';
  nucleiHasTargets = true;
  fuzzSteps = [];
});

test('one call starts one phase and names the next one', async () => {
  const out = await url('url_discovery');
  assert.equal(out.status, 'started');
  assert.deepEqual(Object.keys(out.scans), ['katana_url', 'linkfinder_url', 'waybackurls', 'gau_url', 'gospider_url']);
  assert.equal(posted.length, 5, 'only the scans of this phase are posted');
  assert.equal(out.next_phase, 'consolidate_endpoints');
  assert.match(out.wait_for, /get_scan_status/);
  assert.match(out.next, /Wait for this phase to finish/);
});

test('validation runs before parameter discovery, which needs it', async () => {
  const order = Object.keys(workflows.WORKFLOWS.URL.phases);
  assert.ok(order.indexOf('endpoint_validation') < order.indexOf('parameter_discovery'));
  assert.ok(order.indexOf('consolidate_endpoints') < order.indexOf('endpoint_validation'));
  const out = await url('endpoint_validation');
  assert.equal(out.run_id, 'r1');
  assert.equal(out.next_phase, 'ffuf');

  endpointRun = { refused: true, reason: 'The WAF probe has not run.' };
  const refused = await url('endpoint_validation');
  endpointRun = { run_id: 'r1' };
  assert.equal(refused.status, 'error');
  assert.match(refused.next, /did not start/);
});

test('a phase that starts nothing never says it did', async () => {
  const fuzz = await url('ffuf');
  assert.equal(fuzz.status, 'skipped');
  assert.equal(posted.length, 0);
  assert.equal(fuzz.next_phase, 'parameter_discovery');

  nucleiHasTargets = false;
  const nuclei = await url('nuclei');
  assert.equal(nuclei.status, 'error');
  assert.match(nuclei.error, /Run httpx first/);
});

test('the workflow of another target type is refused and the right tool is named', async () => {
  targetType = 'Company';
  const out = await url('url_discovery');
  assert.match(out.error, /run_company_workflow/);
  const auto = await workflows.startAutoScan({ target_id: target });
  assert.match(auto.error, /only works on Wildcard targets/);
  assert.match(auto.error, /run_company_workflow/);
  assert.equal(posted.length, 0, 'nothing may be started for the wrong kind of target');

  targetType = 'Wildcard';
  await workflows.startAutoScan({ target_id: target });
  assert.deepEqual(posted.map((p) => p.path), ['/api/auto-scan/session/start']);

  targetType = null;
  assert.match((await url('nuclei')).error, /No scope target/);
});

test('every phase of every workflow is in the schema of its tool', () => {
  for (const [type, schema] of [['Wildcard', workflows.runWildcardWorkflowSchema],
    ['Company', workflows.runCompanyWorkflowSchema], ['URL', workflows.runUrlWorkflowSchema]]) {
    assert.deepEqual(schema.shape.phase.options, Object.keys(workflows.WORKFLOWS[type].phases));
  }
});
