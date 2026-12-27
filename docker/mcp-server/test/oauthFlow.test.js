const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const express = require('express');
const { registerOAuthRoutes, _pendingAuthCodes } = require('../src/oauth');

const REDIRECT = 'http://127.0.0.1:53122/callback';

function listen(app) {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => resolve({ server, base: `http://127.0.0.1:${server.address().port}` }));
  });
}

// A stand-in for the Go API that records what the sign-in asks of it.
async function fakeApi(role) {
  const calls = [];
  const app = express();
  app.use(express.json());
  app.post('/auth/login', (req, res) => {
    calls.push(['login', req.body.password]);
    if (req.body.password !== 'right') return res.status(401).json({ message: 'Wrong email or password.' });
    res.setHeader('Set-Cookie', 'ars0n_session=s1; Path=/; HttpOnly');
    return res.json({ csrf_token: 'c1', user: { role } });
  });
  app.post('/auth/tokens', (req, res) => {
    calls.push(['token', req.headers.cookie, req.headers['x-csrf-token'], req.body.scopes]);
    res.status(201).json({ token: 'ars0n_mcp_demo', scopes: req.body.scopes });
  });
  app.post('/auth/logout', (req, res) => { calls.push(['logout', req.headers.cookie]); res.json({}); });
  return { calls, ...(await listen(app)) };
}

async function start(role) {
  const api = await fakeApi(role);
  process.env.API_URL = api.base;
  const app = express();
  registerOAuthRoutes(app);
  const mcp = await listen(app);
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
  const reg = await fetch(`${mcp.base}/oauth/register`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'Test <assistant>', redirect_uris: [REDIRECT] }),
  }).then((r) => r.json());
  const approve = (password, scopes = ['mcp:read', 'mcp:hunt', 'mcp:secrets']) => {
    const form = new URLSearchParams({
      client_id: reg.client_id, redirect_uri: REDIRECT, state: 'st', code_challenge: challenge, email: 'a@example.com', password,
    });
    scopes.forEach((s) => form.append('scopes', s));
    return fetch(`${mcp.base}/oauth/authorize`, { method: 'POST', body: form, redirect: 'manual' });
  };
  const exchange = (code, codeVerifier = verifier) => fetch(`${mcp.base}/oauth/token`, {
    method: 'POST',
    body: new URLSearchParams({ grant_type: 'authorization_code', code, client_id: reg.client_id, redirect_uri: REDIRECT, code_verifier: codeVerifier }),
  });
  const page = () => fetch(`${mcp.base}/oauth/authorize?${new URLSearchParams({
    client_id: reg.client_id, redirect_uri: REDIRECT, state: 'st', code_challenge: challenge, code_challenge_method: 'S256', scope: 'mcp:read mcp:hunt mcp:secrets',
  })}`);
  const stop = () => { api.server.close(); mcp.server.close(); _pendingAuthCodes.clear(); };
  return { api, approve, exchange, page, stop };
}

test('the consent page lets the browser follow the redirect back to the assistant', async () => {
  const s = await start('admin');
  try {
    for (const res of [await s.page(), await s.approve('wrong')]) {
      const csp = res.headers.get('content-security-policy');
      assert.match(csp, /form-action 'self' http:\/\/127\.0\.0\.1:53122$/);
      const html = await res.text();
      assert.ok(html.includes('Test &lt;assistant&gt;') && html.includes('127.0.0.1:53122'), 'names who asks and where the person goes');
    }
  } finally { s.stop(); }
});

test('a token exists only once the client has proved itself, and the sign-in session is closed', async () => {
  const s = await start('admin');
  try {
    const res = await s.approve('right');
    assert.strictEqual(res.status, 302);
    const back = new URL(res.headers.get('location'));
    assert.strictEqual(back.searchParams.get('state'), 'st');
    assert.ok(!s.api.calls.some(([c]) => c === 'token'), 'approving alone makes no token');

    const answer = await s.exchange(back.searchParams.get('code')).then((r) => r.json());
    assert.strictEqual(answer.access_token, 'ars0n_mcp_demo');
    assert.strictEqual(answer.scope, 'mcp:read mcp:hunt mcp:secrets');
    assert.deepStrictEqual(s.api.calls.find(([c]) => c === 'token').slice(1, 3), ['ars0n_session=s1', 'c1']);
    assert.strictEqual((await s.exchange(back.searchParams.get('code'))).status, 400, 'a code works once');
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(s.api.calls.some(([c]) => c === 'logout'));
  } finally { s.stop(); }
});

test('a wrong verifier gets no token', async () => {
  const s = await start('admin');
  try {
    const back = new URL((await s.approve('right')).headers.get('location'));
    assert.strictEqual((await s.exchange(back.searchParams.get('code'), 'x'.repeat(43))).status, 400);
    assert.ok(!s.api.calls.some(([c]) => c === 'token'));
  } finally { s.stop(); }
});

test('a member who leaves every box ticked still gets in, without mcp:secrets', async () => {
  const s = await start('member');
  try {
    const back = new URL((await s.approve('right')).headers.get('location'));
    const answer = await s.exchange(back.searchParams.get('code')).then((r) => r.json());
    assert.strictEqual(answer.scope, 'mcp:read mcp:hunt');
  } finally { s.stop(); }
});
