const test = require('node:test');
const assert = require('node:assert/strict');

const CALLS = [];
const TARGET = '11111111-2222-4333-8444-555555555555';

function stub(id, exports) {
  const file = require.resolve(id);
  require.cache[file] = { id: file, filename: file, loaded: true, exports };
}

stub('../src/api.js', {
  apiGet: async (path) => {
    CALLS.push({ method: 'GET', path });
    if (path === `/scopetarget/${TARGET}/wildcard-candidates`) {
      return {
        confirmed: { domain: 'northwind.example', by_user: true },
        suggestions: [{ domain: 'northwind.example', names: 880 }],
        run: { scan_id: 'scan-1', status: 'success', records_missing: 0 },
        counts: { theirs: 1, maybe: 0, none: 0, other: 0, unchecked: 0, all: 1 },
        answers: { ok: 1 },
        needs_certificate_search: false,
        domains: [{ domain: 'northwind.example', whose: 'proven', points: 50 }],
      };
    }
    return {};
  },
  apiDelete: async () => ({}),
  apiPost: async (path, body) => {
    CALLS.push({ method: 'POST', path, body });
    return { scan_id: 's-invest-1' };
  },
});
stub('../src/db.js', {
  query: async () => ({ rows: [{ scope_target: 'Northwind', type: 'Company' }] }),
});

const { runScan, runScanSchema } = require('../src/tools/scans.js');
const { queryCompanyEnumeration, queryCompanyEnumerationSchema } = require('../src/tools/company.js');

test('run_scan forwards confirmed_domain when running investigate', async () => {
  assert.ok(runScanSchema.shape.confirmed_domain, 'runScanSchema should expose confirmed_domain');
  CALLS.length = 0;
  const res = await runScan({
    target_id: TARGET,
    tool: 'investigate',
    confirmed_domain: 'northwind.example',
  });
  assert.equal(res.success, true);
  assert.deepEqual(CALLS[0], {
    method: 'POST',
    path: '/investigate/run',
    body: {
      confirmed_domain: 'northwind.example',
      scope_target_id: TARGET,
    },
  });
});

test('query_company_enumeration supports wildcard_candidates by target_id', async () => {
  assert.ok(
    queryCompanyEnumerationSchema.shape.dataset.options.includes('wildcard_candidates'),
    'dataset enum should include wildcard_candidates'
  );
  const missing = await queryCompanyEnumeration({ dataset: 'wildcard_candidates' });
  assert.match(missing.error, /target_id/);

  CALLS.length = 0;
  const res = await queryCompanyEnumeration({
    dataset: 'wildcard_candidates',
    target_id: TARGET,
    max_results: 25,
  });
  assert.equal(CALLS[0].path, `/scopetarget/${TARGET}/wildcard-candidates`);
  assert.equal(res.dataset, 'wildcard_candidates');
  assert.equal(res.confirmed.domain, 'northwind.example');
  assert.equal(res.counts.theirs, 1);
  assert.equal(res.needs_certificate_search, false);
  assert.equal(res.data.length, 1);
  assert.equal(res.data[0].domain, 'northwind.example');
});
