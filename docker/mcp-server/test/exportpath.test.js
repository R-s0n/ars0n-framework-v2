const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

// The image runs as the unprivileged node user, which cannot write /app (the working directory), so a
// file_path must land inside /app/exports (MCP_EXPORT_DIR here). These cases pin that: both exports
// write inside the export dir, the bundle reads resolve the same way so an export round-trips into
// import_file / inspect, absolute paths outside exportDir and ../ traversals are rejected, and a
// failed write comes back as {error} rather than a throw.
//
// db.js opens a Postgres pool and api.js an HTTP client at require time. Populating require.cache
// with a stub means neither file is ever executed.
function stubModule(relPath, exports) {
  const filename = require.resolve(relPath);
  require.cache[filename] = { id: filename, filename, loaded: true, exports, children: [], paths: [] };
}

const POSTED = [];
stubModule('../src/db', { query: async () => ({ rows: [] }) });
stubModule('../src/api', {
  apiGet: async () => [],
  apiPost: async (p, body) => { POSTED.push({ path: p, body }); return { ok: true }; },
  apiPut: async () => ({ ok: true }),
  apiDelete: async () => ({ ok: true }),
});

// Both exports fetch binary bodies directly rather than through apiPost.
const BYTES = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0xff, 0x10, 0x80]);
globalThis.fetch = async () => ({ ok: true, status: 200, arrayBuffer: async () => BYTES, text: async () => '' });

// The module imports zod; skip rather than fail where node_modules is absent, like the other suites.
let wc = null;
let scopeTools = null;
try {
  wc = require('../src/tools/wildcard');
  scopeTools = require('../src/tools/scope');
} catch (error) {
  if (error.code !== 'MODULE_NOT_FOUND') throw error;
}
const maybe = wc ? test : test.skip;

const ID = '00000000-0000-4000-8000-000000000001';
const tmp = (name) => fs.mkdtempSync(path.join(os.tmpdir(), `mcp-${name}-`));

maybe('export_scan_data writes a relative file_path into the export dir', async () => {
  const dir = tmp('exports');
  process.env.MCP_EXPORT_DIR = dir;
  const out = await wc.exportScanData({ target_id: ID, file_path: 'scan.zip' });
  assert.strictEqual(out.error, undefined);
  assert.strictEqual(out.saved_path, path.join(dir, 'scan.zip'));
  assert.ok(path.isAbsolute(out.saved_path));
  assert.deepStrictEqual(fs.readFileSync(out.saved_path), BYTES);
});

maybe('absolute paths outside exportDir and relative traversals are rejected', async () => {
  const dir = tmp('exports');
  process.env.MCP_EXPORT_DIR = dir;
  const elsewhere = path.join(tmp('abs'), 'scan.zip');

  const absExport = await wc.exportScanData({ target_id: ID, file_path: elsewhere });
  assert.match(absExport.error, /escapes export directory/);
  assert.strictEqual(fs.existsSync(elsewhere), false);

  const travExport = await wc.manageDatabaseBundle({ action: 'export', scope_target_ids: [ID], file_path: '../escape.rs0n' });
  assert.match(travExport.error, /escapes export directory/);

  const travImport = await wc.manageDatabaseBundle({ action: 'import_file', file_path: '../../etc/passwd' });
  assert.match(travImport.error, /escapes export directory/);

  const travInspect = await wc.manageDatabaseBundle({ action: 'inspect', file_path: '/etc/passwd' });
  assert.match(travInspect.error, /escapes export directory/);

  assert.throws(() => wc.resolveFilePath('.'), /escapes export directory/);
  assert.throws(() => wc.resolveFilePath('sub/../../escape.zip'), /escapes export directory/);
  assert.throws(() => wc.resolveFilePath('bad\0name.zip'), /non-empty relative path/);
});

maybe('a bundle exported to a relative path round-trips into import_file and inspect', async () => {
  const dir = tmp('exports');
  process.env.MCP_EXPORT_DIR = dir;
  const out = await wc.manageDatabaseBundle({ action: 'export', scope_target_ids: [ID], file_path: 't.rs0n' });
  assert.strictEqual(out.saved_path, path.join(dir, 't.rs0n'));
  assert.deepStrictEqual(fs.readFileSync(out.saved_path), BYTES);

  POSTED.length = 0;
  assert.deepStrictEqual(await wc.manageDatabaseBundle({ action: 'import_file', file_path: 't.rs0n' }), { ok: true });
  assert.deepStrictEqual(await wc.manageDatabaseBundle({ action: 'inspect', file_path: 't.rs0n' }), { ok: true });
  assert.deepStrictEqual(POSTED.map((p) => p.path), ['/api/database-import-base64', '/api/debug-export-file']);
  for (const p of POSTED) assert.strictEqual(p.body.data, BYTES.toString('base64'));
});

maybe('a write that fails comes back as an error, not a throw', async () => {
  process.env.MCP_EXPORT_DIR = tmp('exports');
  const out = await wc.exportScanData({ target_id: ID, file_path: path.join('missing-dir', 'scan.zip') });
  assert.match(out.error, /could not write file_path/);
  const bundle = await wc.manageDatabaseBundle({ action: 'export', scope_target_ids: [ID], file_path: 'missing-dir/t.rs0n' });
  assert.match(bundle.error, /could not write file_path/);
  const read = await wc.manageDatabaseBundle({ action: 'import_file', file_path: 'missing-dir/t.rs0n' });
  assert.match(read.error, /cannot read file_path/);
});

maybe('without MCP_EXPORT_DIR a relative path resolves to <package>/exports and outside paths throw', () => {
  delete process.env.MCP_EXPORT_DIR;
  assert.strictEqual(wc.resolveFilePath('x.zip'), path.join(__dirname, '..', 'exports', 'x.zip'));
  assert.throws(() => wc.resolveFilePath('/tmp/x.zip'), /escapes export directory/);
});

maybe('add_target defaults mode to Passive instead of invalid bb', async () => {
  POSTED.length = 0;
  await scopeTools.addTarget({ type: 'Wildcard', scope_target: '*.example.com' });
  assert.strictEqual(POSTED.length, 1);
  assert.strictEqual(POSTED[0].path, '/scopetarget/add');
  assert.strictEqual(POSTED[0].body.mode, 'Passive');
});
