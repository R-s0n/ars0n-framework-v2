const { test } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const express = require('express');
const { recordCalls, describeCall } = require('../src/assistantEvents');
const { runWithPrincipal } = require('../src/security');
const { registerOAuthRoutes } = require('../src/oauth');

const principal = { rawBearer: 'ars0n_mcp_test' };

test('a call is recorded when it starts and when it ends', async () => {
  const sent = [];
  const post = async (_headers, event) => { sent.push(event); };
  const run = recordCalls('run_scan', async () => ({ content: [] }), post);
  await runWithPrincipal(principal, () => run({ target_id: 't1', tool: 'katana' }, {}));
  await new Promise((r) => setImmediate(r));
  assert.deepStrictEqual(sent.map((e) => e.status), ['running', 'ok']);
  assert.strictEqual(sent[0].call_id, sent[1].call_id);
  assert.strictEqual(sent[0].scope_target_id, 't1');
  assert.strictEqual(sent[0].detail, 'katana');
  assert.strictEqual(typeof sent[1].duration_ms, 'number');
});

test('errors are recorded and still reach the assistant', async () => {
  const sent = [];
  const post = async (_headers, event) => { sent.push(event); };
  const refused = { isError: true, content: [{ type: 'text', text: '{"error":"X","message":"Not allowed."}' }] };
  const out = await runWithPrincipal(principal, () => recordCalls('run_scan', async () => refused, post)({}, {}));
  assert.strictEqual(out, refused);
  await assert.rejects(runWithPrincipal(principal, () => recordCalls('run_scan', async () => { throw new Error('boom'); }, post)({}, {})), /boom/);
  await new Promise((r) => setImmediate(r));
  assert.deepStrictEqual(sent.filter((e) => e.status === 'error').map((e) => e.error), ['Not allowed.', 'boom']);
});

test('a refusal without isError is no success, and reading a failed scan is no failure', async () => {
  const statusOf = async (body) => {
    const sent = [];
    const answer = { content: [{ type: 'text', text: typeof body === 'string' ? body : JSON.stringify(body) }] };
    await runWithPrincipal(principal, () => recordCalls('start_auto_scan', async () => answer, async (_h, e) => { sent.push(e); })({}, {}));
    await new Promise((r) => setImmediate(r));
    return [sent[1].status, sent[1].error];
  };
  assert.deepStrictEqual(await statusOf({ guidance: {}, error: 'NO_ACTIVE_GOAL', refusal: 'long text' }), ['error', 'This target has no active goal yet, so nothing was sent.']);
  assert.deepStrictEqual(await statusOf({ started: false, error: 'An auto scan is running.' }), ['error', 'An auto scan is running.']);
  for (const fine of [{ scan_id: 's', status: 'failed', error: 'Timed out.' }, { data: [{ error: 'x' }] }, { status: 'success', error: '' }, { error: null }, [], 'plain text', '{"cut": "of']) {
    assert.deepStrictEqual(await statusOf(fine), ['ok', '']);
  }
});

test('a recorder that hangs or fails never holds up the call', async () => {
  const never = () => new Promise(() => {});
  const fails = async () => { throw new Error('down'); };
  for (const post of [never, fails]) {
    const out = await runWithPrincipal(principal, () => recordCalls('list_targets', async () => 'result', post)({}, {}));
    assert.strictEqual(out, 'result');
  }
});

test('nothing is recorded without a token', async () => {
  const saved = process.env.MCP_API_BEARER_TOKEN;
  delete process.env.MCP_API_BEARER_TOKEN;
  try {
    await recordCalls('list_targets', async () => 'result', async () => assert.fail('recorded'))({}, {});
  } finally {
    if (saved !== undefined) process.env.MCP_API_BEARER_TOKEN = saved;
  }
});

test('the summary never holds secrets or free text', () => {
  const secret = 'eyJhbGciOiJIUzI1NiJ9.SECRET';
  const text = describeCall('replay_request', {
    url: `https://user:pw-SECRET@app.example/a/b?token=${secret}#${secret}`,
    raw_request: `GET / HTTP/1.1\r\nCookie: s=${secret}`, headers: { Authorization: secret }, value: secret, api_key: secret,
    cookie: secret, notes: secret, query: secret, name: secret, description: secret, status: `${secret}!`,
  });
  assert.strictEqual(text, 'app.example/a/b');
  assert.strictEqual(describeCall('manage_xss', { action: 'run', tool: 'dalfox' }), 'dalfox');
  assert.strictEqual(describeCall('search_docs', { query: 'time limits' }), 'time limits');
  assert.strictEqual(describeCall('run_url_workflow', { phases: ['a', 'b', 'c', 'd', 'e', 'f', 'g'] }), 'a, b, c, d, e and 2 more');
  assert.strictEqual(describeCall('list_targets', undefined), '');
});

test('sign-in metadata names the address the client connects to', async () => {
  const app = express();
  registerOAuthRoutes(app);
  const server = http.createServer(app).listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  try {
    for (const [path, resource] of [['', origin], ['/mcp', `${origin}/mcp`], ['/sse', `${origin}/sse`]]) {
      const res = await fetch(`${origin}/.well-known/oauth-protected-resource${path}`);
      assert.strictEqual((await res.json()).resource, resource);
    }
  } finally {
    server.close();
  }
});
