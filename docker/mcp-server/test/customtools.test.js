const test = require('node:test');
const assert = require('node:assert/strict');
const { manageCustomToolsSchema } = require('../src/tools/customtools');
const { checkToolCapability, isUntrustedReconTool } = require('../src/security');

test('manage_custom_tools schema allows only list, run, runs, and get_run', () => {
  const actions = manageCustomToolsSchema.shape.action.options;
  assert.deepStrictEqual(actions, ['list', 'run', 'runs', 'get_run']);
  for (const forbidden of ['create', 'update', 'delete', 'lookup', 'test', 'add']) {
    assert.ok(!actions.includes(forbidden), `MCP must not expose ${forbidden} for custom tools`);
  }
});

test('manage_custom_tools capability policy enforces mcp:read vs mcp:hunt', () => {
  const readOnly = { userId: 'u1', isAdmin: false, scopes: ['mcp:read'] };
  const hunter = { userId: 'u1', isAdmin: false, scopes: ['mcp:read', 'mcp:hunt'] };

  assert.equal(checkToolCapability(readOnly, 'manage_custom_tools', { action: 'list' }).allowed, true);
  assert.equal(checkToolCapability(readOnly, 'manage_custom_tools', { action: 'runs' }).allowed, true);
  assert.equal(checkToolCapability(readOnly, 'manage_custom_tools', { action: 'get_run' }).allowed, true);
  assert.equal(checkToolCapability(readOnly, 'manage_custom_tools', { action: 'run' }).allowed, false);
  assert.equal(checkToolCapability(hunter, 'manage_custom_tools', { action: 'run' }).allowed, true);
  assert.equal(isUntrustedReconTool('manage_custom_tools'), true);
});
