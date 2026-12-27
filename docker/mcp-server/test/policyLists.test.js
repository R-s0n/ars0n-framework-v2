const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { createServer, HUNT_ACTIONS, ALWAYS_HUNT } = require('../src/index');
const security = require('../src/security');

// The policy lists name tools and actions as plain text. A name that matches nothing raises no error:
// the call is refused, or the traffic goes out ungated, and nobody sees why.
const tools = createServer()._registeredTools;

function unwrap(field) {
  let f = field;
  while (f && f._def && f._def.innerType) f = f._def.innerType;
  return f;
}
function actionsOf(name) {
  const action = unwrap(tools[name]?.inputSchema?.shape?.action);
  return action && action.options ? action.options : null;
}

test('every tool in a policy list exists', () => {
  const lists = {
    ALWAYS_HUNT, ALWAYS_WRITE_TOOLS: security.ALWAYS_WRITE_TOOLS,
    SECRET_OR_ADMIN_TOOLS: security.SECRET_OR_ADMIN_TOOLS, NO_TARGET_DATA_TOOLS: security.NO_TARGET_DATA_TOOLS,
    HUNT_ACTIONS: Object.keys(HUNT_ACTIONS), READ_ACTIONS: Object.keys(security.READ_ACTIONS),
  };
  for (const [list, names] of Object.entries(lists)) {
    for (const name of names) assert.ok(tools[name], `${list} names ${name}, which is not a tool`);
  }
});

test('every action in a policy list exists in the schema of its tool', () => {
  for (const [list, byTool] of Object.entries({ HUNT_ACTIONS, READ_ACTIONS: security.READ_ACTIONS })) {
    for (const [name, actions] of Object.entries(byTool)) {
      const known = actionsOf(name);
      assert.ok(known, `${list} lists actions for ${name}, which takes none`);
      for (const action of actions) assert.ok(known.includes(action), `${list}: ${name} has no action "${action}"`);
    }
  }
});

test('every tool with actions says which of them only read', () => {
  // Without an entry, a tool that is not called manage_ counts as reading whatever it does.
  const missing = Object.keys(tools).filter((name) => actionsOf(name) && !security.READ_ACTIONS[name]
    && !security.ALWAYS_WRITE_TOOLS.has(name) && !security.SECRET_OR_ADMIN_TOOLS.has(name));
  assert.deepEqual(missing, []);
});

test('an action that sends traffic never counts as reading', () => {
  const reader = { userId: 'u', isAdmin: false, scopes: ['mcp:read'] };
  for (const [name, actions] of Object.entries(HUNT_ACTIONS)) {
    for (const action of actions) {
      const call = { action, dry_run: false };
      assert.equal(security.checkToolCapability(reader, name, call).allowed, false, `${name} ${action}`);
    }
  }
});

test('what a target wrote is marked as data in every tool that returns it', () => {
  for (const name of ['manage_fuzz', 'manage_xss', 'query_dns_records', 'get_target_url_screenshot',
    'manage_threat_model', 'search_global', 'query_technologies', 'find_sensitive_files']) {
    assert.ok(tools[name], `${name} is not a tool`);
    assert.equal(security.isUntrustedReconTool(name), true, name);
  }
  assert.equal(security.isUntrustedReconTool('a_tool_added_tomorrow'), true, 'a new tool carries it by default');
});

const DOCS = path.join(__dirname, '../../../server/docs');

test('every tool the docs name exists', { skip: fs.existsSync(DOCS) ? false : 'the docs are not in this image' }, () => {
  // A tool name in the docs is code that starts with one of the verbs the tools start with, and is
  // not one of their parameters.
  const verbs = new Set(Object.keys(tools).map((name) => name.split('_')[0]));
  const parameters = new Set(Object.values(tools).flatMap((tool) => Object.keys(tool.inputSchema?.shape || {})));
  const unknown = [];
  for (const file of fs.readdirSync(DOCS, { recursive: true })) {
    if (!String(file).endsWith('.md')) continue;
    const text = fs.readFileSync(path.join(DOCS, String(file)), 'utf8');
    for (const [, name] of text.matchAll(/`([a-z]+(?:_[a-z0-9]+)+)`/g)) {
      if (verbs.has(name.split('_')[0]) && !tools[name] && !parameters.has(name)) unknown.push(`${file}: ${name}`);
    }
  }
  assert.deepEqual([...new Set(unknown)], []);
});

const ROLES = path.join(__dirname, '../../db/provision-roles.sh');
const MIGRATIONS = path.join(__dirname, '../../../server/migrations');

test('the read-only role may read every table the tools query', { skip: fs.existsSync(ROLES) ? false : 'not in this image' }, () => {
  const created = fs.readdirSync(MIGRATIONS).filter((f) => f.endsWith('.sql'))
    .map((f) => fs.readFileSync(path.join(MIGRATIONS, f), 'utf8')).join('\n');
  const tables = new Set([...created.matchAll(/CREATE TABLE IF NOT EXISTS (?:public\.)?(\w+)/g)].map((m) => m[1]));
  const granted = new Set([...fs.readFileSync(ROLES, 'utf8').matchAll(/^\s+'(\w+)',?\r?$/gm)].map((m) => m[1]));
  const { SCAN_TABLES_BY_TYPE } = require('../src/tools/targets');
  const asked = new Set(Object.values(SCAN_TABLES_BY_TYPE).flat());
  const src = path.join(__dirname, '../src');
  for (const file of fs.readdirSync(src, { recursive: true })) {
    if (!String(file).endsWith('.js')) continue;
    for (const [, table] of fs.readFileSync(path.join(src, String(file)), 'utf8').matchAll(/\b(?:FROM|JOIN)\s+(\w+)/g)) {
      asked.add(table);
    }
  }
  const refused = [...asked].filter((table) => tables.has(table) && !granted.has(table));
  assert.deepEqual(refused, []);
});
