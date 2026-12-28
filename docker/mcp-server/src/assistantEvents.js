// Records each tool call for the Activity page and AI mode: which tool, on which target, how long it
// took and whether it failed. It never records arguments or results in full, because they can hold
// tokens, cookies and request bodies. describeCall lists the only arguments that may be shown.
//
// Recording is best effort. It runs beside the call, never delays it, and a failure is ignored.
const crypto = require('crypto');
const { getAuthHeaders } = require('./api');

const API_BASE = process.env.API_URL || 'http://api:8443';
const POST_TIMEOUT_MS = 4000;

// Short words that say what a call does. Their values come from fixed lists, not from free text.
const LABEL_KEYS = ['tool', 'tools', 'kind', 'category', 'workflow', 'step', 'phase', 'phases', 'severity', 'min_severity', 'section', 'type', 'status', 'provider'];
// Where a call points. Only the address is kept.
const PLACE_KEYS = ['url', 'base_url', 'scope_target', 'domain', 'host', 'endpoint'];
// What a call that changes the scope decides, and about which hosts, rule or domain. The user has to be
// able to see that afterwards. A rule given only by its id is looked up by the server.
function describeScopeChange(toolName, p) {
  const call = `${toolName} ${p.action || ''}`.trim();
  const domain = typeof p.confirm_whole_domain === 'string' ? placeOnly(p.confirm_whole_domain) : '';
  const wholeDomain = [domain, `whole domain ${p.whole_domain ? 'on' : 'off'}`];
  if (call === 'add_target') return p.whole_domain === undefined ? [] : wholeDomain;
  if (call === 'manage_scope_rules set_whole_domain') return wholeDomain;
  if (/^manage_scope_rules (add|remove|enable|disable)$/.test(call)) {
    return [p.typed || p.confirm_wide].filter((v) => typeof v === 'string').map((v) => v.slice(0, 120));
  }
  if (!/^manage_manual_crawl (set_host_scope|promote_hosts)$/.test(call)) return [];
  const hosts = (Array.isArray(p.hosts) ? p.hosts : []).filter((h) => typeof h === 'string')
    .map((h) => placeOnly(h).split('/')[0]).filter(Boolean);
  const named = hosts.slice(0, 4).join(', ') + (hosts.length > 4 ? ` and ${hosts.length - 4} more` : '');
  const decision = [];
  if (p.action === 'promote_hosts') decision.push('added as targets');
  if (p.clear) decision.push('decision forgotten');
  if (p.in_scope !== undefined) decision.push(p.in_scope ? 'allowed' : 'tools keep away');
  if (p.auth_host !== undefined) decision.push(p.auth_host ? 'for signing in' : 'not for signing in');
  return [named, ...decision];
}

// What someone looked up in the documentation, the knowledge base or the methodology.
const LOOKUP_TOOLS = /^(search_docs|read_docs|search_knowledge_base|read_knowledge_file|browse_knowledge_base|get_attack_playbook|get_workflow)$/;
const LOOKUP_KEYS = ['query', 'path', 'id', 'name'];

const LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,47}$/;

function placeOnly(raw) {
  const text = String(raw).trim();
  if (!text || text.length > 2000) return '';
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
    if (!/^(https?|wss?):$/.test(u.protocol) || !u.hostname) return '';
    const path = u.pathname === '/' ? '' : u.pathname;
    return `${u.host}${path}`.slice(0, 120);
  } catch {
    return '';
  }
}

function describeCall(toolName, params) {
  const p = params && typeof params === 'object' ? params : {};
  const parts = [];
  for (const key of LABEL_KEYS) {
    const values = (Array.isArray(p[key]) ? p[key] : [p[key]]).filter((v) => typeof v === 'string' && LABEL_RE.test(v));
    if (values.length) parts.push(values.slice(0, 5).join(', ') + (values.length > 5 ? ` and ${values.length - 5} more` : ''));
  }
  for (const key of PLACE_KEYS) {
    const place = typeof p[key] === 'string' ? placeOnly(p[key]) : '';
    if (place) { parts.push(place); break; }
  }
  parts.push(...describeScopeChange(toolName, p).filter(Boolean));
  if (LOOKUP_TOOLS.test(toolName)) {
    for (const key of LOOKUP_KEYS) {
      if (typeof p[key] === 'string' && p[key].trim()) { parts.push(p[key].trim().slice(0, 100)); break; }
    }
  }
  return [...new Set(parts)].join(' · ').slice(0, 200);
}

// Why a call did nothing, or '' when it worked. Tools answer with { error, message } as JSON, or plain
// text. A refusal is an ordinary answer without isError, so it is recognised by its error. A body with a
// status of its own is a scan or a record that was read, and its error is not one of this call.
function errorOf(envelope) {
  const flagged = Boolean(envelope && envelope.isError);
  const text = envelope && Array.isArray(envelope.content) && envelope.content[0] && envelope.content[0].text;
  const unknown = flagged ? 'The tool reported an error.' : '';
  if (typeof text !== 'string') return unknown;
  let body;
  try { body = JSON.parse(text); } catch { return flagged ? text.slice(0, 300) || unknown : ''; }
  if (!body || typeof body !== 'object') return unknown;
  if (body.needs_confirmation === true) return 'Nothing was changed. The assistant has to ask you first.';
  if (body.failed === true) return String(body.message || unknown).slice(0, 300);
  if (!flagged && (typeof body.error !== 'string' || typeof body.status === 'string')) return '';
  if (body.error === 'NO_ACTIVE_GOAL') return 'This target has no active goal yet, so nothing was sent.';
  return String(body.message || body.error || unknown).slice(0, 300);
}

async function send(headers, event) {
  try {
    await fetch(`${API_BASE}/assistant/events`, {
      method: 'POST',
      headers,
      body: JSON.stringify(event),
      signal: AbortSignal.timeout(POST_TIMEOUT_MS),
    });
  } catch {
    // Best effort.
  }
}

function recordCalls(toolName, handler, post = send) {
  return async (params, extra) => {
    const headers = getAuthHeaders({ 'Content-Type': 'application/json' });
    if (!headers.Authorization) return handler(params, extra);
    const target = params && (params.target_id || params.targetId || params.scope_target_id);
    const event = {
      call_id: crypto.randomUUID(),
      tool: toolName,
      action: params && typeof params.action === 'string' && LABEL_RE.test(params.action) ? params.action : '',
      detail: describeCall(toolName, params),
      scope_target_id: typeof target === 'string' ? target : '',
      rule_id: params && typeof params.rule_id === 'string' ? params.rule_id : undefined,
    };
    const startedAt = Date.now();
    const started = post(headers, { ...event, status: 'running' });
    // The server reads what the rule says from the rule, so the call that deletes it has to wait.
    if (event.rule_id) await Promise.resolve(started).catch(() => {});
    const finish = (status, error = '') => {
      const done = { ...event, status, error, duration_ms: Date.now() - startedAt };
      Promise.resolve(started).then(() => post(headers, done)).catch(() => {});
    };
    try {
      const envelope = await handler(params, extra);
      const error = errorOf(envelope);
      finish(error ? 'error' : 'ok', error);
      return envelope;
    } catch (err) {
      finish('error', String((err && err.message) || err).slice(0, 300));
      throw err;
    }
  };
}

module.exports = { recordCalls, describeCall };
