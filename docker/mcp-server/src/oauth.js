const crypto = require('crypto');
const express = require('express');

const API_BASE = () => process.env.API_URL || 'http://api:8443';
const SUPPORTED_SCOPES = ['mcp:read', 'mcp:hunt', 'mcp:secrets'];
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;

const registeredClients = new Map(); // client_id -> { client_id, client_name, redirect_uris, created_at }
const pendingAuthCodes = new Map();  // code -> { client_id, redirect_uri, code_challenge, scope, access_token, expires_at }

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
    if (v.expires_at <= now) pendingAuthCodes.delete(k);
  }
}

function renderAuthorizePage({ clientId, redirectUri, state, codeChallenge, scope, error }) {
  const scopes = scope
    .split(/\s+/)
    .filter((s) => SUPPORTED_SCOPES.includes(s));
  const effectiveScopes = scopes.length ? scopes : ['mcp:read', 'mcp:hunt'];

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize Ars0n Framework MCP</title>
  <style>
    body { background: #0b0b0c; color: #f2f2f2; font-family: system-ui, -apple-system, sans-serif; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 16px; }
    .card { background: #151518; border: 1px solid #2c2c34; border-radius: 10px; max-width: 440px; width: 100%; padding: 24px; }
    h1 { color: #dc3545; font-size: 1.25rem; margin: 0 0 8px; }
    p { color: #a7a7b3; font-size: 0.9rem; margin: 0 0 16px; }
    label { display: block; font-size: 0.82rem; color: #c7c7d1; margin: 10px 0 4px; }
    input[type="email"], input[type="password"], input[type="text"] { width: 100%; box-sizing: border-box; padding: 8px 10px; border-radius: 6px; border: 1px solid #353540; background: #0e0e11; color: #fff; }
    .scopes { margin: 12px 0; padding: 10px; background: #0e0e11; border-radius: 6px; border: 1px solid #2b2b33; font-size: 0.85rem; }
    .err { background: rgba(220,53,69,0.15); border: 1px solid #dc3545; color: #ff8b94; padding: 8px 10px; border-radius: 6px; font-size: 0.85rem; margin-bottom: 12px; }
    button { margin-top: 16px; width: 100%; padding: 10px; border: 0; border-radius: 6px; background: #dc3545; color: #fff; font-weight: 600; cursor: pointer; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize Ars0n Framework MCP</h1>
    <p>Sign in with your Ars0n Framework account to grant this MCP client scoped access.</p>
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
      <label for="totp_code">6-Digit TOTP Code (if MFA enabled)</label>
      <input id="totp_code" name="totp_code" type="text" inputmode="numeric" autocomplete="one-time-code" />
      <div class="scopes">
        <div><strong>Requested Scopes:</strong></div>
        ${effectiveScopes
          .map(
            (s) =>
              `<label style="display:flex;align-items:center;gap:6px;margin:6px 0;"><input type="checkbox" name="scopes" value="${escapeHtml(s)}" checked /><code>${escapeHtml(s)}</code></label>`
          )
          .join('')}
      </div>
      <button type="submit">Approve &amp; Authorize Client</button>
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
    if (registeredClients.size > 500) {
      const oldest = registeredClients.keys().next().value;
      registeredClients.delete(oldest);
    }
    const clientId = 'ars0n_client_' + crypto.randomBytes(16).toString('hex');
    const record = {
      client_id: clientId,
      client_name: String(body.client_name || 'MCP Client').slice(0, 120),
      redirect_uris: redirectUris,
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code'],
      response_types: ['code'],
      created_at: Date.now(),
    };
    registeredClients.set(clientId, record);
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

    const client = registeredClients.get(clientId);
    if (!client || !client.redirect_uris.includes(redirectUri)) {
      res.status(400).send('Invalid client_id or redirect_uri.');
      return;
    }
    if (method !== 'S256' || !codeChallenge) {
      res.status(400).send('PKCE S256 code_challenge is required.');
      return;
    }
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'");
    res.send(renderAuthorizePage({ clientId, redirectUri, state, codeChallenge, scope, error: '' }));
  });

  // OAuth 2.1 Authorization Endpoint (POST login + scoped token mint via Go API)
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
    const scopes = rawScopes.filter((s) => SUPPORTED_SCOPES.includes(s));

    const client = registeredClients.get(clientId);
    if (!client || !client.redirect_uris.includes(redirectUri) || !codeChallenge) {
      res.status(400).send('Invalid OAuth authorization request.');
      return;
    }

    const failPage = (msg) => {
      res.status(401).setHeader('Content-Type', 'text/html; charset=utf-8');
      res.send(
        renderAuthorizePage({
          clientId,
          redirectUri,
          state,
          codeChallenge,
          scope: scopes.join(' ') || 'mcp:read',
          error: msg,
        })
      );
    };

    try {
      // 1. Authenticate operator credentials against Go API /auth/login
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

      // Extract Set-Cookie session cookie and CSRF token to mint a real scoped MCP token.
      const setCookies =
        typeof loginRes.headers.getSetCookie === 'function'
          ? loginRes.headers.getSetCookie()
          : [loginRes.headers.get('set-cookie') || ''];
      const cookiePairs = setCookies
        .map((c) => String(c || '').split(';')[0].trim())
        .filter(Boolean)
        .join('; ');
      const csrfToken = loginData.csrf_token || '';

      // 2. Mint scoped personal MCP token bound to this user via Go API /auth/tokens
      const tokenRes = await fetch(`${API_BASE()}/auth/tokens`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookiePairs,
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify({
          name: `OAuth MCP (${client.client_name})`,
          client_type: 'mcp',
          scopes: scopes.length ? scopes : ['mcp:read'],
          expires_in_days: 90,
        }),
        signal: AbortSignal.timeout(15000),
      });
      const tokenData = await tokenRes.json().catch(() => ({}));
      // Immediately revoke the temporary login browser session.
      fetch(`${API_BASE()}/auth/logout`, {
        method: 'POST',
        headers: { Cookie: cookiePairs, 'X-CSRF-Token': csrfToken },
        signal: AbortSignal.timeout(5000),
      }).catch(() => {});

      if (!tokenRes.ok || !tokenData.token) {
        failPage(tokenData.message || 'Could not issue scoped MCP token.');
        return;
      }

      pruneExpiredCodes();
      const authCode = crypto.randomBytes(32).toString('base64url');
      pendingAuthCodes.set(authCode, {
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: codeChallenge,
        scope: (tokenData.scopes || scopes).join(' '),
        access_token: tokenData.token,
        expires_at: Date.now() + AUTH_CODE_TTL_MS,
      });

      const redir = new URL(redirectUri);
      redir.searchParams.set('code', authCode);
      if (state) redir.searchParams.set('state', state);
      res.redirect(302, redir.toString());
    } catch (err) {
      failPage('Internal error contacting Ars0n API during authorization.');
    }
  });

  // OAuth 2.1 Token Endpoint (Authorization Code + PKCE S256)
  app.post('/oauth/token', formParser, jsonParser, (req, res) => {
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

    if (record.client_id !== clientId || record.redirect_uri !== redirectUri) {
      res.status(400).json({ error: 'invalid_grant', error_description: 'client_id or redirect_uri mismatch' });
      return;
    }
    if (!verifyPKCES256(codeVerifier, record.code_challenge)) {
      res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE code_verifier mismatch' });
      return;
    }

    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    res.json({
      access_token: record.access_token,
      token_type: 'Bearer',
      scope: record.scope,
    });
  });
}

module.exports = {
  registerOAuthRoutes,
  isAllowedRedirectURI,
  verifyPKCES256,
  _registeredClients: registeredClients,
  _pendingAuthCodes: pendingAuthCodes,
};
