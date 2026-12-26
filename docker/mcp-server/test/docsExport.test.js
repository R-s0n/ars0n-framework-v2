const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { createServer } = require('../src/index');
const roles = require('../src/roles');
const { searchDocsSchema, readDocsSchema } = require('../src/tools/docs');

const OUT_FILE = path.resolve(__dirname, '..', '..', '..', 'server', 'docs', '_data', 'mcp-catalog.json');

test('search_docs and read_docs are registered on createServer() with bounded schemas', () => {
  const server = createServer();
  const registered = server._registeredTools || {};
  assert.ok(registered.search_docs, 'search_docs must be registered');
  assert.ok(registered.read_docs, 'read_docs must be registered');
  assert.match(registered.search_docs.description, /Knowledge base|search_knowledge_base/i);
  assert.match(registered.read_docs.description, /Knowledge base|read_knowledge_file/i);
  assert.ok(searchDocsSchema.shape.query);
  assert.ok(readDocsSchema.shape.path);
  assert.ok(!('full' in readDocsSchema.shape), 'read_docs must not expose unbounded full flag');
});

test('MCP docs catalog export matches server/docs/_data/mcp-catalog.json', () => {
  const server = createServer();
  const registered = server._registeredTools || {};
  const tools = Object.keys(registered)
    .sort()
    .map((name) => {
      const def = registered[name];
      const inputKeys = def?.inputSchema?.shape ? Object.keys(def.inputSchema.shape) : [];
      const firstSentence = String(def?.description || '')
        .replace(/\s+/g, ' ')
        .trim()
        .split(/(?<=[.!?])\s+/)[0] || '';
      return {
        name,
        inputs: inputKeys,
        summary: firstSentence.slice(0, 220),
      };
    });

  const roleList = roles.list().map((r) => {
    const full = roles.get(r.id);
    const handoffList = Array.isArray(full?.handoff)
      ? full.handoff.map((h) => (typeof h === 'string' ? h : (h.to || h.role || ''))).filter(Boolean)
      : [];
    return {
      id: r.id,
      title: r.title,
      pillar: r.pillar,
      primary_step: r.primary_step,
      scope_target_types: r.scope_target_types || [],
      mandate: String(r.mandate || '').replace(/\s+/g, ' ').trim(),
      handoff: handoffList,
    };
  });

  const payload = {
    total_tools: tools.length,
    total_roles: roleList.length,
    tools,
    roles: roleList,
  };

  const json = JSON.stringify(payload, null, 2) + '\n';
  if (process.env.UPDATE_DOCS === '1') {
    fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true });
    fs.writeFileSync(OUT_FILE, json, 'utf8');
    return;
  }
  assert.ok(fs.existsSync(OUT_FILE), `${OUT_FILE} missing; run UPDATE_DOCS=1 npm test in docker/mcp-server`);
  const existing = fs.readFileSync(OUT_FILE, 'utf8').replace(/\r\n/g, '\n');
  assert.equal(existing, json, 'mcp-catalog.json is out of date; run UPDATE_DOCS=1');
});
