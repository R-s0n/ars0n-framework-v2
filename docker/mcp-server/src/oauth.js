const crypto = require('crypto');
const express = require('express');

const API_BASE = () => process.env.API_URL || 'http://api:8443';
const SUPPORTED_SCOPES = ['mcp:read', 'mcp:hunt', 'mcp:secrets'];
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;

const pendingAuthCodes = new Map();  // code -> { client, redirect_uri, code_challenge, scopes, session, expires_at }

const CLIENT_ID_PREFIX = 'ars0n_client_';

// The client_id carries the registration itself, so nothing is stored and a client keeps working after
// this container is updated; a stored list was lost on every restart. Registration is open to anyone,
// so a made-up client_id gives nothing that registering would not: the redirect URIs in it are checked
// again on every use, and the consent page names where the person is being sent.
function encodeClientId(client) {
  return CLIENT_ID_PREFIX + Buffer.from(JSON.stringify([client.client_name, ...client.redirect_uris])).toString('base64url');
}

function decodeClientId(clientId) {
  const raw = String(clientId || '');
  if (!raw.startsWith(CLIENT_ID_PREFIX) || raw.length > 4096) return null;
  try {
    const [name, ...redirectUris] = JSON.parse(Buffer.from(raw.slice(CLIENT_ID_PREFIX.length), 'base64url').toString('utf8'));
    if (typeof name !== 'string' || redirectUris.length === 0 || !redirectUris.every(isAllowedRedirectURI)) return null;
    return { client_id: raw, client_name: name, redirect_uris: redirectUris };
  } catch {
    return null;
  }
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function isAllowedRedirectURI(raw) {
  try {
    const u = new URL(String(raw || '').trim());
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:') {
      const h = u.hostname.toLowerCase();
      return h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
    }
    return false;
  } catch {
    return false;
  }
}

function getIssuerOrigin(req) {
  const configured = String(process.env.MCP_PUBLIC_URL || '').trim().replace(/\/+$/, '');
  if (configured) return configured;
  const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '127.0.0.1:3001').split(',')[0].trim();
  return `${proto}://${host}`;
}

function verifyPKCES256(verifier, challenge) {
  if (!verifier || !challenge || verifier.length < 43 || verifier.length > 128) return false;
  const digest = crypto
    .createHash('sha256')
    .update(verifier, 'ascii')
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  const a = Buffer.from(digest, 'utf8');
  const b = Buffer.from(String(challenge), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function pruneExpiredCodes() {
  const now = Date.now();
  for (const [k, v] of pendingAuthCodes.entries()) {
    if (v.expires_at <= now) {
      pendingAuthCodes.delete(k);
      endSession(v.session);
    }
  }
}

// The sign-in on the consent page opens an ordinary API session. It lives in memory until the client
// collects its token (five minutes at most), and is then closed.
function apiSessionHeaders(session) {
  return { 'Content-Type': 'application/json', Cookie: session.cookie, 'X-CSRF-Token': session.csrf };
}

function endSession(session) {
  fetch(`${API_BASE()}/auth/logout`, {
    method: 'POST',
    headers: apiSessionHeaders(session),
    signal: AbortSignal.timeout(5000),
  }).catch(() => {});
}

// Browsers check form-action against the redirect that follows the form too. With only 'self' in it,
// Chrome silently drops the redirect that carries the code, and Approve appears to do nothing.
function sendAuthorizePage(res, status, page) {
  res.status(status);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader(
    'Content-Security-Policy',
    `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self' ${new URL(page.redirectUri).origin}`
  );
  res.send(renderAuthorizePage(page));
}

const UNKNOWN_CLIENT =
  'This sign-in link is not valid any more. In your assistant, remove the Ars0n Framework connection, add it again, then sign in.';

const SCOPE_HELP = {
  'mcp:read': 'Read your targets, scans and findings',
  'mcp:hunt': 'Start scans and change data',
  'mcp:secrets': 'Read saved API keys and sessions (admins only)',
};

function renderAuthorizePage({ client, clientId, redirectUri, state, codeChallenge, scope, error }) {
  const scopes = scope
    .split(/\s+/)
    .filter((s) => SUPPORTED_SCOPES.includes(s));
  const effectiveScopes = scopes.length ? scopes : ['mcp:read', 'mcp:hunt'];

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Connect an assistant to Ars0n Framework</title>
  <style>
    body { background: #202020; color: #f2f2f2; font-family: system-ui, -apple-system, sans-serif; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: #272727; border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 10px; max-width: 440px; width: 100%; padding: 24px; }
    h1 { font-size: 1.25rem; font-weight: 600; margin: 0 0 8px; }
    p { color: #a6a6a6; font-size: 0.9rem; margin: 0 0 16px; }
    label { display: block; font-size: 0.82rem; color: #f2f2f2; margin: 10px 0 4px; }
    input[type="email"], input[type="password"], input[type="text"] { width: 100%; box-sizing: border-box; padding: 8px 10px; border-radius: 6px; border: 1px solid #707070; background: #202020; color: #f2f2f2; }
    .scopes { margin: 12px 0; padding: 10px; background: #202020; border-radius: 6px; font-size: 0.85rem; }
    .err { background: #3b2020; color: #ffb4b4; padding: 8px 10px; border-radius: 6px; font-size: 0.85rem; margin-bottom: 12px; }
    button { margin-top: 16px; width: 100%; padding: 10px; border: 0; border-radius: 6px; background: #f2f2f2; color: #202020; font-weight: 600; cursor: pointer; }
    input:focus-visible, button:focus-visible { outline: 2px solid #f2f2f2; outline-offset: 2px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Connect an assistant to Ars0n Framework</h1>
    <p><strong>${escapeHtml(client.client_name)}</strong> wants access. Sign in to allow it. You then go back to <strong>${escapeHtml(new URL(redirectUri).host)}</strong>. If you did not start this, close the page.</p>
    ${error ? `<div class="err">${escapeHtml(error)}</div>` : ''}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
      <input type="hidden" name="state" value="${escapeHtml(state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}" />
      <label for="email">Email</label>
      <input id="email" name="email" type="email" required autocomplete="username" />
      <label for="password">Password</label>
      <input id="password" name="password" type="password" required autocomplete="current-password" />
      <label for="totp_code">Two-factor code, if you use one</label>
      <input id="totp_code" name="totp_code" type="text" inputmode="numeric" autocomplete="one-time-code" />
      <div class="scopes">
        <div><strong>It may:</strong></div>
        ${effectiveScopes
          .map(
            (s) =>
              `<label style="display:flex;align-items:center;gap:6px;margin:6px 0;"><input type="checkbox" name="scopes" value="${escapeHtml(s)}" ${s === 'mcp:secrets' ? '' : 'checked'} /><span>${escapeHtml(SCOPE_HELP[s])}</span></label>`
          )
          .join('')}
      </div>
      <button type="submit">Sign in and allow</button>
    </form>
  </div>
</body>
</html>`;
}

function registerOAuthRoutes(app) {
  const jsonParser = express.json({ limit: '64kb' });
  const formParser = express.urlencoded({ extended: false, limit: '64kb' });

  // RFC 9728 OAuth 2.0 Protected Resource Metadata
  //
  // A client refuses to sign in when `resource` is not the address it connects to, and people connect
  // to either /mcp or /sse. So each address has its own document, and the plain one names the whole
  // server, which covers both.
  for (const path of ['', '/mcp', '/sse']) {
    app.get(`/.well-known/oauth-protected-resource${path}`, (req, res) => {
      const origin = getIssuerOrigin(req);
      res.json({
        resource: `${origin}${path}`,
        authorization_servers: [origin],
        scopes_supported: SUPPORTED_SCOPES,
        bearer_methods_supported: ['header'],
      });
    });
  }

  // RFC 8414 OAuth 2.0 Authorization Server Metadata
  app.get('/.well-known/oauth-authorization-server', (req, res) => {
    const origin = getIssuerOrigin(req);
    res.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      registration_endpoint: `${origin}/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: SUPPORTED_SCOPES,
    });
  });

  // RFC 7591 Dynamic Client Registration (public PKCE clients)
  app.post('/oauth/register', jsonParser, (req, res) => {
    const body = req.body || {};
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    if (redirectUris.length === 0 || !redirectUris.every(isAllowedRedirectURI)) {
      res.status(400).json({
        error: 'invalid_redirect_uri',
        error_description: 'redirect_uris must be a non-empty array of https:// or loopback http:// URIs',
      });
      return;
    }
    const client = {
      client_name: String(body.client_name || 'An assistant').slice(0, 120),
      redirect_uris: redirectUris.map(String),
    };
    const clientId = encodeClientId(client);
    if (!decodeClientId(clientId)) {
      res.status(400).json({ error: 'invalid_client_metadata', error_description: 'The redirect_uris are too long' });
      return;
    }
    const record = {
      client_id: clientId,
      ...client,
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code'],
      response_types: ['code'],
    };
    res.status(201).json(record);
  });

  // OAuth 2.1 Authorization Endpoint (GET consent form)
  app.get('/oauth/authorize', (req, res) => {
    const clientId = String(req.query.client_id || '').trim();
    const redirectUri = String(req.query.redirect_uri || '').trim();
    const state = String(req.query.state || '').trim();
    const codeChallenge = String(req.query.code_challenge || '').trim();
    const method = String(req.query.code_challenge_method || '').trim();
    const scope = String(req.query.scope || 'mcp:read mcp:hunt').trim();

    const client = decodeClientId(clientId);
    if (!client || !client.redirect_uris.includes(redirectUri)) {
      res.status(400).type('text/plain').send(UNKNOWN_CLIENT);
      return;
    }
    if (method !== 'S256' || !codeChallenge) {
      res.status(400).send('PKCE S256 code_challenge is required.');
      return;
    }
    sendAuthorizePage(res, 200, { client, clientId, redirectUri, state, codeChallenge, scope, error: '' });
  });

  // OAuth 2.1 Authorization Endpoint (POST: sign in and hand out a code)
  app.post('/oauth/authorize', formParser, async (req, res) => {
    const body = req.body || {};
    const clientId = String(body.client_id || '').trim();
    const redirectUri = String(body.redirect_uri || '').trim();
    const state = String(body.state || '').trim();
    const codeChallenge = String(body.code_challenge || '').trim();
    const email = String(body.email || '').trim();
    const password = String(body.password || '');
    const totpCode = String(body.totp_code || '').trim();
    const rawScopes = Array.isArray(body.scopes) ? body.scopes : body.scopes ? [body.scopes] : ['mcp:read'];
    let scopes = rawScopes.filter((s) => SUPPORTED_SCOPES.includes(s));
    if (!scopes.length) scopes = ['mcp:read'];

    const client = decodeClientId(clientId);
    if (!client || !client.redirect_uris.includes(redirectUri) || !codeChallenge) {
      res.status(400).type('text/plain').send(UNKNOWN_CLIENT);
      return;
    }

    const failPage = (msg) =>
      sendAuthorizePage(res, 401, { client, clientId, redirectUri, state, codeChallenge, scope: scopes.join(' '), error: msg });

    try {
      const loginRes = await fetch(`${API_BASE()}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, totp_code: totpCode }),
        signal: AbortSignal.timeout(15000),
      });
      const loginData = await loginRes.json().catch(() => ({}));
      if (!loginRes.ok) {
        failPage(loginData.message || 'Authentication failed.');
        return;
      }

      const setCookies =
        typeof loginRes.headers.getSetCookie === 'function'
          ? loginRes.headers.getSetCookie()
          : [loginRes.headers.get('set-cookie') || ''];
      const cookiePairs = setCookies
        .map((c) => String(c || '').split(';')[0].trim())
        .filter(Boolean)
        .join('; ');
      // Only an admin may hold mcp:secrets. Asking for less is allowed by OAuth, and the token answer
      // says what was granted; refusing made the person fill in the form again.
      if (loginData.user && loginData.user.role !== 'admin') {
        scopes = scopes.filter((s) => s !== 'mcp:secrets');
        if (!scopes.length) scopes = ['mcp:read'];
      }

      pruneExpiredCodes();
      const authCode = crypto.randomBytes(32).toString('base64url');
      pendingAuthCodes.set(authCode, {
        client,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        scopes,
        session: { cookie: cookiePairs, csrf: loginData.csrf_token || '' },
        expires_at: Date.now() + AUTH_CODE_TTL_MS,
      });

      const redir = new URL(redirectUri);
      redir.searchParams.set('code', authCode);
      if (state) redir.searchParams.set('state', state);
      res.redirect(302, redir.toString());
    } catch (err) {
      failPage('The framework did not answer. Check that it is running, then try again.');
    }
  });

  // OAuth 2.1 Token Endpoint (Authorization Code + PKCE S256)
  app.post('/oauth/token', formParser, jsonParser, async (req, res) => {
    pruneExpiredCodes();
    const body = req.body || {};
    if (body.grant_type !== 'authorization_code') {
      res.status(400).json({ error: 'unsupported_grant_type' });
      return;
    }
    const code = String(body.code || '').trim();
    const clientId = String(body.client_id || '').trim();
    const redirectUri = String(body.redirect_uri || '').trim();
    const codeVerifier = String(body.code_verifier || '').trim();

    const record = pendingAuthCodes.get(code);
    if (!record) {
      res.status(400).json({ error: 'invalid_grant', error_description: 'Authorization code invalid or expired' });
      return;
    }
    // Single-use code: consume immediately.
    pendingAuthCodes.delete(code);

    if (record.client.client_id !== clientId || record.redirect_uri !== redirectUri) {
      endSession(record.session);
      res.status(400).json({ error: 'invalid_grant', error_description: 'client_id or redirect_uri mismatch' });
      return;
    }
    if (!verifyPKCES256(codeVerifier, record.code_challenge)) {
      endSession(record.session);
      res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE code_verifier mismatch' });
      return;
    }

    // The token is made here, not when the person approves: a sign-in the client never finishes used
    // to leave a 90-day token nobody holds.
    const expiresInDays = 90;
    let tokenData = {};
    let ok = false;
    try {
      const tokenRes = await fetch(`${API_BASE()}/auth/tokens`, {
        method: 'POST',
        headers: apiSessionHeaders(record.session),
        body: JSON.stringify({
          name: `OAuth MCP (${record.client.client_name})`,
          client_type: 'mcp',
          scopes: record.scopes,
          expires_in_days: expiresInDays,
        }),
        signal: AbortSignal.timeout(15000),
      });
      tokenData = await tokenRes.json().catch(() => ({}));
      ok = tokenRes.ok && Boolean(tokenData.token);
    } catch {
      ok = false;
    }
    endSession(record.session);
    if (!ok) {
      res.status(400).json({ error: 'invalid_grant', error_description: tokenData.message || 'The framework could not create a token' });
      return;
    }

    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    res.json({
      access_token: tokenData.token,
      token_type: 'Bearer',
      expires_in: expiresInDays * 24 * 60 * 60,
      scope: (tokenData.scopes || record.scopes).join(' '),
    });
  });
}

module.exports = {
  registerOAuthRoutes,
  isAllowedRedirectURI,
  verifyPKCES256,
  decodeClientId,
  _pendingAuthCodes: pendingAuthCodes,
};
