const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const { createServer } = require('../src/index');
const { TOOL_SETS, TOOL_SET_NAMES, ALL_ONLY, toolSetFrom } = require('../src/toolSets');

const DOCS = path.join(__dirname, '..', '..', '..', 'server', 'docs');

async function connect(set) {
  const server = createServer(set);
  const [near, far] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test', version: '1.0.0' });
  await Promise.all([server.connect(near), client.connect(far)]);
  return client;
}

test('every tool is in a set or named as left out, and every name exists', async () => {
  const client = await connect();
  const names = (await client.listTools()).tools.map((t) => t.name);
  const placed = new Set([...Object.values(TOOL_SETS).flatMap((s) => [...s]), ...ALL_ONLY]);
  assert.deepEqual(names.filter((n) => !placed.has(n)), [], 'put a new tool in src/toolSets.js');
  assert.deepEqual([...placed].filter((n) => !names.includes(n)), []);
  assert.equal(client.getInstructions(), undefined, 'nothing changes for a connection without a set');
  await client.close();
});

test('a set applies to the list and to a tool called by name', async () => {
  const client = await connect('wildcard');
  const names = (await client.listTools()).tools.map((t) => t.name);
  assert.deepEqual(new Set(names), TOOL_SETS.wildcard);
  assert.ok(names.includes('run_wildcard_workflow') && names.includes('manage_goals') && names.includes('read_docs'));

  const refused = await client.callTool({ name: 'manage_xss', arguments: { action: 'eligibility' } });
  assert.equal(refused.isError, true);
  assert.match(refused.content[0].text, /manage_xss not found/);
  assert.match(client.getInstructions(), /only the "wildcard" tools/);
  await client.close();
});

test('the set comes from the address, and an unknown name is an error', () => {
  assert.deepEqual(toolSetFrom({ query: {} }), { name: 'all' });
  assert.deepEqual(toolSetFrom({ query: { tools: 'url' } }), { name: 'url' });
  assert.match(toolSetFrom({ query: { tools: 'urls' } }).error, /core, company, wildcard, url, all/);
  assert.ok(toolSetFrom({ query: { tools: ['url', 'core'] } }).error);
  assert.ok(toolSetFrom({ query: { tools: 'constructor' } }).error);
});

test('the docs give the real size of each set', async () => {
  const reference = fs.readFileSync(path.join(DOCS, 'reference', 'mcp-server.md'), 'utf8');
  const guide = fs.readFileSync(path.join(DOCS, 'assistants', 'connect-claude-code.md'), 'utf8');
  for (const set of TOOL_SET_NAMES) {
    const client = await connect(set);
    const list = await client.listTools();
    await client.close();
    const row = reference.match(new RegExp(`\\| \`${set}\` \\| (\\d+) \\| ([\\d,]+) \\|`));
    assert.ok(row, `${set} is in the table of mcp-server.md`);
    assert.equal(Number(row[1]), list.tools.length, `${set}: number of tools`);
    const size = JSON.stringify(list).length;
    const written = Number(row[2].replaceAll(',', ''));
    assert.ok(Math.abs(size - written) < size * 0.05, `${set} is ${size} characters, the docs say ${row[2]}`);
    assert.ok(guide.includes(row[2]), `connect-claude-code.md says ${row[2]} for ${set}`);
  }
});
