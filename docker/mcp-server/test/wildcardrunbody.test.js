const test = require('node:test');
const assert = require('node:assert');

// Two people can each hold a target for the same domain. A run started here has to say which target
// it belongs to, not only which domain to scan.
const POSTED = [];
const TARGET = '11111111-2222-4333-8444-555555555555';

function stub(id, exports) {
  const file = require.resolve(id);
  require.cache[file] = { id: file, filename: file, loaded: true, exports };
}
stub('../src/api.js', {
  apiGet: async () => ({}),
  apiDelete: async () => ({}),
  apiPost: async (path, body) => { POSTED.push({ path, body }); return { scan_id: 's-1' }; },
});
stub('../src/db.js', { query: async () => ({ rows: [{ scope_target: '*.example.com', type: 'Wildcard' }] }) });

const { runScan, SCAN_TOOLS } = require('../src/tools/scans.js');
const { runWildcardWorkflow, startAutoScan, startAutoScanSchema } = require('../src/tools/workflows.js');

test('every Wildcard tool is started with its target id and its domain', async () => {
  const tools = Object.keys(SCAN_TOOLS).filter((k) => (SCAN_TOOLS[k].bodyKeys || []).includes('fqdn'));
  assert.equal(tools.length, 11);
  for (const tool of tools) {
    POSTED.length = 0;
    const result = await runScan({ target_id: TARGET, tool });
    assert.ok(result.success, `${tool}: ${result.error}`);
    assert.deepEqual(POSTED[0].body, { scope_target_id: TARGET, fqdn: 'example.com' }, tool);
  }
});

test('the Wildcard workflow names the target in every run', async () => {
  POSTED.length = 0;
  for (const phase of ['subdomain_discovery', 'httpx']) await runWildcardWorkflow({ target_id: TARGET, phase });
  assert.equal(POSTED.length, 7);
  for (const { path, body } of POSTED) assert.equal(body.scope_target_id, TARGET, path);
});

test('start_auto_scan offers no scan type, because only the Wildcard one exists', async () => {
  assert.deepEqual(Object.keys(startAutoScanSchema.shape), ['target_id']);
  POSTED.length = 0;
  await startAutoScan({ target_id: TARGET });
  assert.deepEqual(POSTED[0].body, { scope_target_id: TARGET });
});
