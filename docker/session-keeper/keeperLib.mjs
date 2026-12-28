// Pure helpers for the session keeper, free of puppeteer and the filesystem so they can be unit
// tested with plain node. keeper.mjs imports these; the egress match and the cookie/token shaping are
// the parts most worth pinning, since a bug in the egress match is a scope-safety failure.

// hostMatches is the fail-closed egress predicate, the same as hostAllowed in sessionKeeper.go:
// "app.example.com" is that one host, "*.example.com" is what is below example.com and not example.com
// itself. A label-boundary test, never a bare suffix, so "notexample.com" is not inside "*.example.com".
export function hostMatches(host, entries) {
  host = String(host || '').toLowerCase();
  if (!host) return false;
  return (entries || []).some((entry) => {
    entry = String(entry || '').toLowerCase();
    return entry.startsWith('*.') ? entry.length > 2 && host.endsWith(entry.slice(1)) : host === entry;
  });
}

// cookieAllowed reports whether a browser cookie belongs to an allowed host. The cookie of a parent domain
// (Domain=example.com, which the browser writes as ".example.com") is sent to app.example.com, so it is
// part of the session also when only app.example.com is allowed.
export function cookieAllowed(domain, entries) {
  domain = String(domain || '').toLowerCase();
  if (!domain.startsWith('.')) return hostMatches(domain, entries);
  return domain.length > 1 && (hostMatches(domain.slice(1), entries) ||
    (entries || []).some((entry) => ('.' + String(entry || '').toLowerCase().replace(/^\*\./, '')).endsWith(domain)));
}

// deniedByScope reports whether a scope rule shuts an address out. The pattern comes from the server and
// starts with (?i), which JavaScript writes as a flag. A pattern that cannot be read shuts out everything.
let denyRule = { pattern: '', test: () => false };
export function deniedByScope(address, pattern) {
  pattern = String(pattern || '');
  if (denyRule.pattern !== pattern) {
    denyRule = { pattern, test: () => pattern !== '' };
    try {
      const re = new RegExp(pattern.replace(/^\(\?i\)/, ''), 'i');
      denyRule.test = (a) => re.test(a);
    } catch { /* stays closed */ }
  }
  return pattern !== '' && denyRule.test(String(address || ''));
}

export function hostOf(u) {
  try { return new URL(u).hostname.toLowerCase(); } catch { return ''; }
}

// toPuppeteerCookie maps a stored cookie into puppeteer's setCookie shape. A domain with a leading dot
// covers its subdomains. A plain host is passed as a url, because Chromium keeps a cookie on that one
// host only when no domain is given. Omits sameSite unless it is a value Chromium accepts.
export function toPuppeteerCookie(c, targetURL) {
  const out = { name: c.name, value: c.value, path: c.path || '/' };
  const domain = String(c.domain || '');
  if (domain.startsWith('.')) out.domain = domain;
  else {
    try {
      const target = new URL(targetURL);
      // Chromium refuses a Secure cookie on an http url.
      const scheme = c.secure ? 'https:' : target.protocol;
      out.url = `${scheme}//${domain || target.hostname}/`;
    } catch { /* no url */ }
  }
  if (c.secure) out.secure = true;
  if (c.httpOnly) out.httpOnly = true;
  const ss = String(c.sameSite || '').toLowerCase();
  if (ss === 'strict') out.sameSite = 'Strict';
  else if (ss === 'lax') out.sameSite = 'Lax';
  else if (ss === 'none') out.sameSite = 'None';
  return out;
}

// accessTokenFromBody pulls the access-token value from a token-endpoint JSON body, for dedup.
export function accessTokenFromBody(body) {
  try {
    const j = JSON.parse(body);
    if (j && typeof j.access_token === 'string' && j.access_token) return j.access_token;
  } catch { /* not json */ }
  return '';
}

// stripBearer returns the raw token from an Authorization header value, or '' if it is not a bearer.
export function stripBearer(auth) {
  const a = String(auth || '');
  if (!/^bearer\s+/i.test(a)) return '';
  return a.replace(/^bearer\s+/i, '').trim();
}

export function hashInt(s) {
  let h = 0;
  for (let i = 0; i < String(s).length; i++) h = (h * 31 + String(s).charCodeAt(i)) | 0;
  return Math.abs(h);
}

// reloadIntervalMs is the time between two reloads: the cadence plus up to 5% per keeper, so several
// keepers do not all reload in the same second.
export function reloadIntervalMs(id, cadenceSeconds) {
  const cadence = Math.max(120, cadenceSeconds || 600) * 1000;
  return cadence + Math.floor(((hashInt(id) % 1000) / 1000) * cadence * 0.05);
}

// setCookieLine writes a browser cookie as the Set-Cookie header that would create it, so its domain,
// path and flags reach the framework together with the value.
export function setCookieLine(c) {
  const parts = [`${c.name}=${c.value}`, `Path=${c.path || '/'}`];
  if (String(c.domain || '').startsWith('.')) parts.push(`Domain=${c.domain.slice(1)}`);
  if (Number.isFinite(c.expires) && c.expires > 0) parts.push(`Expires=${new Date(c.expires * 1000).toUTCString()}`);
  if (c.secure) parts.push('Secure');
  if (c.httpOnly) parts.push('HttpOnly');
  if (c.sameSite) parts.push(`SameSite=${c.sameSite}`);
  return 'Set-Cookie: ' + parts.join('; ');
}

// needsReseed reports whether a new desired state holds a session the running browser does not have.
// Only then is the profile thrown away. Cookies the keeper harvested itself came out of that browser,
// so they are never a reason, or every auto-login would restart the keeper.
export function needsReseed(prev, next) {
  if (prev.target_url !== next.target_url) return true;
  const before = prev.cookies || [];
  const after = next.cookies || [];
  const isNew = (c) => !before.some((p) => p.name === c.name && p.value === c.value && p.domain === c.domain);
  if (after.some((c) => !c.harvested && isNew(c))) return true;
  // After its first own harvest a keeper is no longer sent the pasted cookies, so they may go missing
  // without anyone having removed them.
  if (after.some((c) => c.harvested)) return false;
  return before.some((p) => !after.some((c) => c.name === p.name));
}

/* ------------------------------------------------------------------ is the session alive */

const LOGIN_PATH_RE = /^(log-?_?in|log-?_?on|sign-?_?in|signin-oidc|sso|authorize)(\.\w+)?$/i;

// isLoginURL tells a login page by its address: the configured login URL, or a path segment such as
// /login. The configured URL is ignored when it is also the page the keeper loads, because then the
// address says nothing.
export function isLoginURL(pageURL, loginURL, targetURL) {
  let page;
  try { page = new URL(pageURL); } catch { return false; }
  const place = (raw) => {
    try { const u = new URL(raw); return u.origin + u.pathname.replace(/\/+$/, ''); } catch { return ''; }
  };
  const login = place(loginURL);
  if (login && login !== place(targetURL) && login === place(pageURL)) return true;
  return (page.pathname + page.hash.split('?')[0]).split(/[/#]/).some((part) => LOGIN_PATH_RE.test(part));
}

// onOwnDomain covers what the target scans and the rest of its own domain. The page needs its API there and
// sends it the bearer token, although nothing scans that host.
export function onOwnDomain(host, desired) {
  return hostMatches(host, desired.in_scope_hosts) || hostMatches(host, desired.page_hosts);
}

// getsProgramHeader: only what the target scans gets the header, and never a login host among it.
export function getsProgramHeader(host, desired) {
  return hostMatches(host, desired.in_scope_hosts) && !hostMatches(host, desired.auth_hosts);
}

// isAppHost reports whether a host is the application rather than its login provider. A login host can
// be a subdomain of an in-scope domain, so the auth side is excluded unless the keeper loads it itself.
export function isAppHost(host, desired) {
  if (host && host === hostOf(desired.target_url)) return true;
  return onOwnDomain(host, desired) && !hostMatches(host, desired.auth_hosts);
}

// blockedNote names the pages the keeper was not allowed to open, because a sign-in that needs one of them
// looks like an expired session otherwise.
export function blockedNote(hosts) {
  const names = [...(hosts || [])].filter(Boolean).slice(0, 3).join(', ');
  return names && ` The keeper did not open ${names}, because the scope of this target does not allow it. ` +
    'If signing in needs it, mark the host for signing in.';
}

// judgeReload decides what one reload showed: live, dead (log in again or re-capture), waiting (nothing
// proven yet) or error (the page itself failed). A bearer token is required only from an app that has
// been seen to send one, because most server-rendered apps never do.
export function judgeReload(seen) {
  const { httpStatus = 0, blocked = false, finalHost = '', onAppHost = false, onLoginURL = false,
    passwordField = false, sawBearer = false, usesBearer = false, missedBearers = 0, probePassed = false } = seen;
  if (blocked) {
    return { state: 'error', detail: 'The keeper blocked this address. A private address needs ' +
      'ARS0N_ALLOW_PRIVATE_TARGETS=true, and any other host has to be allowed for this target.' };
  }
  if (httpStatus === 401) return { state: 'dead', detail: 'The page answered 401.' };
  if (httpStatus >= 400) return { state: 'error', detail: `The page answered ${httpStatus}, so no session could be checked.` };
  if (!onAppHost) return { state: 'dead', detail: `The reload ended on ${finalHost || 'an empty page'}, outside the app.` };
  if (onLoginURL) return { state: 'dead', detail: 'The reload ended on the login page.' };
  if (sawBearer) return { state: 'live', detail: 'The app loaded and sent its bearer token.' };
  if (probePassed) return { state: 'live', detail: 'The app loaded and the success probe passed.' };
  if (passwordField) return { state: 'dead', detail: 'The reload ended on a page that asks for a password.' };
  if (usesBearer) {
    return missedBearers >= NO_BEARER_DEADLINE
      ? { state: 'dead', detail: `The app sent no bearer token in ${missedBearers} reloads.` }
      : { state: 'waiting', detail: 'The page loaded, but no session is confirmed yet. The app sent no bearer token.' };
  }
  return { state: 'live', detail: 'The app loaded without asking for a login.' };
}
const NO_BEARER_DEADLINE = 2;

/* ------------------------------------------------------------------ auto-login (headless) */
// The keeper's standard job is to re-mint the short-lived bearer from the IdP refresh token. When the
// refresh token itself expires (its hard TTL), the operator can opt the keeper into logging in again
// on its own with stored credentials - the authenticated-scan login-sequence feature every DAST tool
// has. The login is driven by an operator-configured FORM FILL SEQUENCE, so it is generic (any app's
// login form) and never specific to one IdP. These helpers are the PURE half: config validation, the
// sequence interpreter, per-step value resolution, and the fail-closed egress check for the login
// page. keeper.mjs supplies the impure executor (page.type / page.click / waitForSelector).

export const LOGIN_ACTIONS = ['type', 'click', 'waitFor', 'submit'];
export const LOGIN_VALUE_REFS = ['username', 'password', 'literal'];
export const LOGIN_SUCCESS_KINDS = ['url', 'selector', 'cookie', 'bearer'];

// validateLoginConfig checks a login config is complete enough to execute, returning { ok, errors }.
// Pure and network-free, so keeper.mjs can refuse a half-configured login (and park) rather than
// typing undefined into a form. It reads no credential, so nothing secret is ever in an error string.
export function validateLoginConfig(cfg) {
  const errors = [];
  if (!cfg || typeof cfg !== 'object') return { ok: false, errors: ['no login config'] };
  if (!hostOf(cfg.login_url)) errors.push('login_url is missing or not a valid URL');
  const steps = Array.isArray(cfg.steps) ? cfg.steps : [];
  if (steps.length === 0) errors.push('login has no fill steps');
  steps.forEach((s, i) => {
    const n = i + 1;
    if (!s || typeof s !== 'object') { errors.push(`step ${n} is not an object`); return; }
    if (!LOGIN_ACTIONS.includes(s.action)) errors.push(`step ${n} has an unknown action`);
    if ((s.action === 'type' || s.action === 'click' || s.action === 'waitFor') &&
        !String(s.selector || '').trim()) {
      errors.push(`step ${n} (${s.action || 'step'}) needs a selector`);
    }
    if (s.action === 'type') {
      if (!LOGIN_VALUE_REFS.includes(s.value_ref)) {
        errors.push(`step ${n} type needs value_ref username|password|literal`);
      } else if (s.value_ref === 'literal' && typeof s.literal !== 'string') {
        errors.push(`step ${n} literal needs a literal value`);
      }
    }
  });
  const probe = cfg.success || {};
  if (!LOGIN_SUCCESS_KINDS.includes(probe.kind)) {
    errors.push('success probe kind must be url|selector|cookie|bearer');
  } else if (probe.kind !== 'bearer' && !String(probe.value || '').trim()) {
    errors.push(`success probe of kind ${probe.kind} needs a value`);
  }
  return { ok: errors.length === 0, errors };
}

// resolveStepValue maps a type step's value_ref to the actual string using creds. Returns '' for a
// missing credential (never undefined), so the executor types a known-empty value rather than the
// literal string "undefined". Pure.
export function resolveStepValue(step, creds) {
  const c = creds || {};
  switch (step && step.value_ref) {
    case 'username': return String(c.username || '');
    case 'password': return String(c.password || '');
    case 'literal':  return String((step && step.literal) || '');
    default:         return '';
  }
}

// isSecretLoginStep is true for the step that types the password, so the executor knows which
// instruction's value must never reach a log, status file, harvest file, or error message.
export function isSecretLoginStep(step) {
  return !!step && step.action === 'type' && step.value_ref === 'password';
}

// loginStepLabel is a LOG-SAFE one-line description of a step. It names the field and the value_ref
// (username/password/literal) but NEVER a resolved value, so it is safe to put in a log line or an
// error message even for the password step.
export function loginStepLabel(step, i) {
  const n = (i == null) ? '' : `step ${i + 1}: `;
  if (!step || typeof step !== 'object') return `${n}invalid step`;
  if (step.action === 'type') return `${n}type ${step.value_ref || '?'} into ${step.selector || '?'}`;
  return `${n}${step.action || '?'}${step.selector ? ' ' + step.selector : ''}`;
}

// buildLoginPlan is the sequence INTERPRETER: it turns a config + creds into an ordered list of
// executable instructions { op, selector, value?, secret, label, timeout_ms? }. It resolves each value
// here (so the executor is a dumb runner) and marks the password step secret. Pure: it never touches a
// page, which is what lets it be unit-tested without a browser. label is always value-free.
export function buildLoginPlan(cfg, creds) {
  const steps = Array.isArray(cfg && cfg.steps) ? cfg.steps : [];
  return steps.map((s, i) => {
    const instr = {
      op: s && s.action,
      selector: String((s && s.selector) || ''),
      secret: isSecretLoginStep(s),
      label: loginStepLabel(s, i),
    };
    if (s && s.action === 'type') instr.value = resolveStepValue(s, creds);
    if (s && s.action === 'waitFor' && Number.isFinite(s.timeout_ms)) instr.timeout_ms = s.timeout_ms;
    return instr;
  });
}

// loginAllowedAt caps auto-logins per hour, the successful ones included. A session that dies right
// after every login would otherwise submit the password again on each reload. Returns 0 when a login
// may run now, otherwise the time in ms from which one may.
export const MAX_LOGINS_PER_HOUR = 4;
export function loginAllowedAt(times, now) {
  const hour = 60 * 60 * 1000;
  const recent = (times || []).filter((t) => now - t < hour).sort((a, b) => a - b);
  return recent.length < MAX_LOGINS_PER_HOUR ? 0 : recent[recent.length - MAX_LOGINS_PER_HOUR] + hour;
}

// loginUrlAllowed is the fail-closed egress check for the login navigation: the login_url host must be
// on the SAME allowlist that bounds every other keeper request, so the keeper can never be pointed at a
// credential-stealing page off scope. Pure; reuses hostMatches.
export function loginUrlAllowed(cfg, allowlist) {
  return hostMatches(hostOf(cfg && cfg.login_url), allowlist || []);
}
