const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

// scans.js imports zod, and the repo carries no node_modules locally (the image installs them), so
// the suite skips rather than fails where the dependency is absent. See parity.test.js.
let scans = null;
try {
  scans = require('../src/tools/scans');
} catch (error) {
  if (error.code !== 'MODULE_NOT_FOUND') throw error;
}
const maybe = scans ? test : test.skip;

// The Go map is the server's truth about which tools /scans/{tool}/... accepts. An MCP enum that
// drifts from it either offers a tool the API answers 400 for, or hides one it can stop.
const goSource = path.join(__dirname, '..', '..', '..', 'server', 'utils', 'discoveryScanControl.go');
const goKeys = () => {
  const src = fs.readFileSync(goSource, 'utf8');
  const block = src.slice(src.indexOf('var discoveryScanKinds'), src.indexOf('\n}\n', src.indexOf('var discoveryScanKinds')));
  return [...block.matchAll(/^\s*"([a-z0-9_]+)":\s*\{/gm)].map((m) => m[1]).sort();
};

const goAvailable = fs.existsSync(goSource);

(scans && goAvailable ? test : test.skip)('the MCP discovery tool list matches the server', () => {
  const keys = goKeys();
  assert.ok(keys.length >= 11, `expected the full discovery tool set from the Go source, got ${keys}`);
  assert.deepStrictEqual([...scans.DISCOVERY_SCAN_TOOLS].sort(), keys);
});

maybe('cancel_scan routes every tool including metadata to /scans/{tool}/{scan_id}/cancel', () => {
  const id = '00000000-0000-0000-0000-000000000001';
  assert.strictEqual(scans.cancelScanPath('metadata', id), `/scans/metadata/${id}/cancel`);
  assert.strictEqual(scans.cancelScanPath('gau', id), `/scans/gau/${id}/cancel`);
  assert.strictEqual(scans.cancelScanPath('httpx', id), `/scans/httpx/${id}/cancel`);
  assert.strictEqual(scans.cancelScanPath('katana_url', id), `/scans/katana_url/${id}/cancel`);
  assert.strictEqual(scans.cancelScanPath('auto_scan', id), `/scans/auto_scan/${id}/cancel`);
});

maybe('cancel_scan accepts any non-empty registry key and keeps bare scan_id defaulting to metadata', () => {
  const id = '00000000-0000-0000-0000-000000000001';
  const bare = scans.cancelScanSchema.parse({ scan_id: id });
  assert.strictEqual(bare.tool, undefined);
  assert.strictEqual(scans.cancelScanSchema.parse({ scan_id: id, tool: 'nuclei' }).tool, 'nuclei');
  assert.strictEqual(scans.cancelScanSchema.parse({ scan_id: id, tool: 'katana_url' }).tool, 'katana_url');
  assert.strictEqual(scans.cancelScanSchema.parse({ scan_id: id, tool: 'auto_scan' }).tool, 'auto_scan');
  assert.throws(() => scans.cancelScanSchema.parse({ scan_id: id, tool: '   ' }));
});

maybe('delete_scan only takes discovery tools', () => {
  const id = '00000000-0000-0000-0000-000000000001';
  assert.doesNotThrow(() => scans.deleteScanSchema.parse({ tool: 'subfinder', scan_id: id }));
  assert.throws(() => scans.deleteScanSchema.parse({ tool: 'metadata', scan_id: id }));
});

// The default changed from 31 ports to 443, and the only place an agent learns how to widen it is
// this description.
maybe('run_scan tells the caller httpx defaults to 443 and how to override it', () => {
  const described = scans.runScanSchema.shape.extra_params.description;
  assert.match(described, /443 ONLY/);
  assert.match(described, /"ports"/);
});
