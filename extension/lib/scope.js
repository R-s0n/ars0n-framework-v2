// Pure helpers for scope matching, endpoint naming, and body parsing.
//
// Deliberately free of chrome.* so it can be unit tested with plain node.

import { decide, normalizeAuthority, normalizePath, parseRule } from './scoperules.js';

export const STATIC_MEDIA_EXTENSIONS = [
  '.jpg', '.jpeg', '.png', '.gif', '.svg', '.ico', '.bmp', '.webp', '.avif',
  '.woff', '.woff2', '.ttf', '.eot', '.otf', '.mp4', '.webm', '.mp3', '.wav',
];

export function normalizeTargetUrl(raw) {
  if (!raw) return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : 'https://' + trimmed;
  try {
    return new URL(withScheme);
  } catch (error) {
    return null;
  }
}

/* ------------------------------------------------------------------ what a target covers */

// The framework decides what a target covers, and this file only reads its answer. There is no fallback:
// a recording with a guessed scope either misses the application or stores what nobody asked for.

const UPDATE_FRAMEWORK = 'Update the framework. It is older than this extension and does not say what this target covers.';

const plainHost = (host) => String(host || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
const isWithin = (host, domain) => Boolean(domain) && (host === domain || host.endsWith('.' + domain));

function whyUnreadable({ status, body }) {
  if (status === 401) return 'The extension is not paired. Pair it again in the connection settings.';
  if (body && body.message) return body.message;
  if (status === 404) return UPDATE_FRAMEWORK;
  return `The framework did not say what this target covers (HTTP ${status}).`;
}

// Turns the answers of GET /manual-crawl/hosts/{id} and GET /scope-rules/{id} into what the recording goes
// by. Throws with a sentence for the popup when they do not hold the whole scope.
export function readTargetScope(hosts, rules) {
  const refused = [hosts, rules].find((answer) => !answer.ok);
  if (refused) throw new Error(whyUnreadable(refused));
  const { boundary, scope_version: version } = hosts.body;
  if (!boundary) throw new Error(UPDATE_FRAMEWORK);

  const known = (hosts.body.hosts || []).filter((h) => h && h.host);
  const names = (list) => list.map((h) => plainHost(h.host));
  // The rules of the targets above this one hold here too.
  const rows = [...(rules.body.rules || []), ...(rules.body.inherited_rules || [])]
    .filter((row) => row.enabled !== false);
  return {
    host: plainHost(boundary.host),
    wwwHost: plainHost(boundary.www_host),
    others: (boundary.other_hosts || []).map(plainHost), // more addresses of the same server
    domain: plainHost(boundary.domain),
    allowed: names(known.filter((h) => h.state === 'allowed')),
    // Those a rule marks are in the rules.
    signIn: names(known.filter((h) => h.auth_host && h.decided)),
    off: names(known.filter((h) => h.state === 'off')),
    rules: rows.map((row) => {
      const rule = parseRule(row.canonical);
      if (rule.error) {
        throw new Error(`This extension cannot read the scope rule "${row.canonical}". ` +
          'Update the extension or change the rule.');
      }
      return { ...rule, id: row.id, level: row.level || 0 };
    }),
    version: version || '',
  };
}

// Wider than what is in scope, on purpose: the whole domain of the target is recorded, so allowing a host
// later needs no second recording. No tool sends a host anything because it was recorded.
function isRecordedHost(scope, host) {
  return isOwnHost(scope, host) || isWithin(host, scope.domain) || scope.allowed.includes(host);
}

function isOwnHost(scope, host) {
  // A recording that was started before an update has no others.
  return host === scope.host || host === scope.wwwHost || (scope.others || []).includes(host);
}

// As on the server: a host that was switched off takes what is below it along, but never the target itself.
function isSwitchedOff(scope, host) {
  return scope.off.some((off) => host === off || (isWithin(host, off) && !isWithin(scope.host, off)));
}

// As on the server: on the target's own domain a sign-in mark is about that one host, elsewhere also about
// what is below it.
function isSignInHost(scope, host) {
  return scope.signIn.some((known) => host === known ||
    (isWithin(host, known) && !isWithin(known, scope.domain)));
}

function judge(scope, rules, subject, host) {
  const verdict = decide(rules, subject, { boundary: () => isRecordedHost(scope, host) });
  if (verdict.allowed && !isSwitchedOff(scope, host)) return { capture: true };
  // A sign-in host is recorded so that the session it gives out can be refreshed. A deny rule still wins.
  if (verdict.auth || (verdict.reason !== 'rule_deny' && isSignInHost(scope, host))) {
    return { capture: true, authHost: true };
  }
  // The user excluded this host, which is more than not having said anything about it.
  return { capture: false, refused: verdict.reason === 'rule_deny' || isSwitchedOff(scope, host) };
}

// Whether anything on a host is recorded. A rule about a path says nothing against the rest of the host.
export function judgeHost(scope, hostname) {
  const host = plainHost(hostname);
  const aboutHosts = scope.rules
    .filter((r) => !(r.effect === 'deny' && r.path))
    .map((r) => (r.path ? { ...r, path: '' } : r));
  const url = `https://${host.includes(':') ? `[${host}]` : host}/`;
  return judge(scope, aboutHosts, subjectOf(scope, url, host), host);
}

// Whether an address is recorded. outOfScopeHost names a host that nothing is recorded from.
export function judgeCapture(scope, url) {
  const host = plainHost(new URL(url).hostname);
  const verdict = judge(scope, scope.rules, subjectOf(scope, url, host), host);
  if (verdict.capture || judgeHost(scope, host).capture) return verdict;
  return { capture: false, outOfScopeHost: host };
}

// The hosts to ask about, of those nothing is recorded from. The rest was switched off or denied, so asking
// again would only be noise.
export function undecidedHosts(scope, observed) {
  return Object.fromEntries(Object.entries(observed).filter(([host]) => !isSwitchedOff(scope, host) &&
    decide(scope.rules, normalizeAuthority(host), {}).reason !== 'rule_deny'));
}

// No rule can be written about a name such as localhost. It still counts when it is the target itself, so
// that the rules about paths are asked.
function subjectOf(scope, url, host) {
  const subject = normalizeAuthority(url);
  if (subject || !isRecordedHost(scope, host)) return subject;
  const { port, protocol, pathname } = new URL(url);
  const secure = protocol === 'https:' || protocol === 'wss:';
  return { host, port: Number(port) || (secure ? 443 : 80), isIP: false, path: normalizePath(pathname) };
}

// The hosts the page hook reads bodies on. It only compares names and what is below them, so this list may
// be wider than the scope. The worker judges each record again.
export function hookHosts(scope) {
  const named = scope.rules
    .filter((r) => r.effect !== 'deny' && ['host', 'subtree', 'subdomains'].includes(r.kind))
    .map((r) => r.value);
  const all = [scope.host, scope.wwwHost, ...(scope.others || []), scope.domain, ...scope.allowed, ...scope.signIn, ...named]
    .filter(Boolean);
  return Array.from(new Set(all.map((h) => (h.includes(':') ? `[${h}]` : h))));
}

/* ------------------------------------------------------------------ the scope in the popup */

// What the popup shows, from the answer of GET /manual-crawl/hosts/{id}.
export function describeTargetScope(answer) {
  const { boundary } = answer;
  const hosts = (answer.hosts || []).filter((h) => h && h.host);
  // Covered by the line itself: the target, its rules, and with the whole domain every host below it.
  const listed = hosts.filter((h) => h.in_scope && h.state !== 'own' && !boundary.rules_decide &&
    !(boundary.whole_domain && h.same_domain));

  let covers = 'what the allow rules cover';
  if (!boundary.rules_decide) {
    const names = boundary.whole_domain
      ? [`every host of ${boundary.domain}`]
      : [boundary.host, boundary.www_host, ...(boundary.other_hosts || [])].filter(Boolean);
    if (listed.length) names.push(`${listed.length} more host${listed.length === 1 ? '' : 's'}`);
    const last = names.pop();
    covers = names.length ? `${names.join(', ')} and ${last}` : last;
  }

  return {
    version: answer.scope_version || '',
    line: `In scope: ${covers}`,
    recorded: boundary.rules_decide || boundary.whole_domain || !boundary.domain
      ? ''
      : `All of ${boundary.domain} is recorded, but tools only use the hosts in scope.`,
    // Only a decision can be taken back. A host the user opened, or a rule marks, has none.
    inScope: listed.map((h) => ({ host: h.host, undo: h.state === 'allowed' })),
    signIn: hosts.filter((h) => h.state === 'sign_in').map((h) => ({ host: h.host, undo: Boolean(h.decided) })),
    waiting: hosts.filter((h) => h.state === 'waiting' && h.same_domain)
      .map((h) => ({ host: h.host, count: h.requests || 0 })),
  };
}

// What each button of the popup sends to POST /manual-crawl/hosts/{id}.
export const HOST_DECISIONS = {
  allow: { in_scope: true },
  signIn: { in_scope: false, auth_host: true, auth_reason: 'marked in the browser extension' },
  undo: { clear: true },
};

// Says what a decision did not change, or '' when it did what the button says.
export function decisionNote(decision, outcome) {
  const { host, state, in_scope: inScope, reason } = outcome;
  if (decision === 'undo') {
    if (!inScope) return '';
    return state === 'visited' ? `${host} stays in scope because you opened a page there.` : `${host} stays in scope.`;
  }
  if (decision === 'signIn' && inScope) return `${host} stays in scope because it is the target itself.`;
  if (inScope || state === 'sign_in') return '';
  return `${host} is still not in scope${reason ? `, because ${reason}` : ''}.`;
}

/* ------------------------------------------------------------------ the way a tab took */

// The hosts of the URL targets, which the popup writes down each time it reads them.
export const TARGET_HOSTS_KEY = 'targetHosts';
export const TRAILS_KEY = 'tabTrails';
const TRAIL_LIMIT = 8;

// The hosts a tab went through since it was on a target, the newest last. A tab that was on none has no
// trail, so what else a user opens is not written down.
export function followTab(trail, host, targetHosts) {
  const known = trail || [];
  if (!host || known.at(-1) === host) return known;
  if (!known.length && !(targetHosts || []).includes(host)) return known;
  return [...known, host].slice(-TRAIL_LIMIT);
}

const SIGN_IN_PLACE = /saml|sso|\bidp\b|adfs|oauth|openid|authorize|log-?[io]n|sign-?in|\bauth/i;

// Whether an address looks like a place to sign in on.
export function isSignInPlace(url) {
  try {
    const { hostname, pathname, searchParams } = new URL(url);
    return SIGN_IN_PLACE.test(hostname + pathname) || searchParams.has('SAMLRequest') || searchParams.has('client_id');
  } catch (error) {
    return false;
  }
}

// Whether the target just sent the browser to another host to sign in, and nobody decided about that host.
// A page the user opens puts its host in scope, but nobody chose to open this one.
export function sentToSignIn(scope, trail, url) {
  const host = plainHost(new URL(url).hostname);
  return Boolean(trail.length) && isOwnHost(scope, plainHost(trail.at(-1))) && !isOwnHost(scope, host) &&
    ![scope.allowed, scope.signIn, scope.off].some((decided) => decided.includes(host)) && isSignInPlace(url);
}

/* ------------------------------------------------------------------ hosts of older versions */

// An older version kept the hosts a user added in the browser, by target. The framework gets them once.
export const EXTRA_HOSTS_BY_TARGET_KEY = 'extraHostsByTarget';

// The kept hosts the framework knows nothing about yet. A decision that was made there is newer.
export function unsentExtraHosts(kept, knownHosts) {
  const settled = new Set((knownHosts || [])
    .filter((h) => h && (h.decided || h.state === 'own')).map((h) => plainHost(h.host)));
  return (Array.isArray(kept) ? kept : []).filter((host) => !settled.has(plainHost(host)));
}

/* ------------------------------------------------------------------ auth-host hints */

// Auth hosts are the third host class: a host the application contacts to ESTABLISH or REFRESH a
// session (an OAuth/SSO/IdP/token-mint host) that must be RECORDED so the session can be renewed, but
// never scanned. The capturer normally refuses an out-of-scope host; a host the operator has
// classified as auth is rescued and recorded instead, tagged so nothing downstream treats it as an
// attack target. The classification itself is owned by the server (a scope_target_scope_hosts row),
// loaded into the worker's session state at start and updated live, so there is no per-target store
// to keep here - only the suggestion patterns below.

// Well-known third-party identity-provider host patterns, used ONLY to SUGGEST that an observed
// out-of-scope host might be an auth host. This never auto-classifies and never sends traffic; it
// only puts an "(IdP?)" hint on a row so the operator can confirm in one click. The list is a
// convenience, not a boundary: an auth service not listed here still works, it just gets no hint.
//
// A "*." prefix means the domain and any subdomain. A "*" elsewhere matches exactly one DNS label,
// which is what the regional AWS endpoints need (cognito-idp.<region>.amazonaws.com).
export const AUTH_HOST_HINT_PATTERNS = [
  // AWS Cognito
  'cognito-idp.*.amazonaws.com', 'cognito-identity.*.amazonaws.com', '*.amazoncognito.com',
  // Google / Firebase
  'accounts.google.com', 'oauth2.googleapis.com', 'identitytoolkit.googleapis.com',
  'securetoken.googleapis.com',
  // Microsoft / Entra / Azure AD B2C
  'login.microsoftonline.com', 'login.microsoft.com', 'login.live.com', '*.b2clogin.com',
  // Okta
  '*.okta.com', '*.oktapreview.com', '*.okta-emea.com',
  // Auth0
  '*.auth0.com',
  // Ping, OneLogin
  '*.pingone.com', '*.pingidentity.com', '*.onelogin.com',
  // Apple
  'appleid.apple.com',
  // Social / developer OAuth
  'www.facebook.com', 'graph.facebook.com', 'github.com', 'gitlab.com',
  'login.salesforce.com', 'test.salesforce.com', '*.my.salesforce.com',
  // Newer IdP-as-a-service
  '*.clerk.accounts.dev', '*.supabase.co', '*.supabase.in', 'api.stytch.com', '*.stytch.com',
  'api.workos.com', '*.frontegg.com', '*.fusionauth.io', '*.descope.com',
  // MFA
  '*.duosecurity.com',
];

function escapeAuthHintRegex(s) {
  return String(s).replace(/[.+?^${}()|[\]\\]/g, '\\$&');
}

// Does the host match a seed IdP pattern? Suggestion only.
export function looksLikeAuthHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.+$/, '').split(':')[0];
  if (!host) return false;
  return AUTH_HOST_HINT_PATTERNS.some((pattern) => {
    if (pattern.startsWith('*.')) {
      const base = pattern.slice(2);
      return host === base || host.endsWith('.' + base);
    }
    if (pattern.includes('*')) {
      const rx = new RegExp('^' + pattern.split('*').map(escapeAuthHintRegex).join('[^.]+') + '$');
      return rx.test(host);
    }
    return host === pattern || host.endsWith('.' + pattern);
  });
}

export function isStaticMedia(pathname) {
  const lower = String(pathname).toLowerCase();
  return STATIC_MEDIA_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

/* ------------------------------------------------------------------ endpoint naming */

// Collapses volatile path segments so /api/users/12 and /api/users/98 are one endpoint. Operating
// on the path alone is not enough for modern apps: see deriveGraphQLOperation.
export function extractEndpoint(url) {
  try {
    const urlObj = new URL(url);
    let endpoint = urlObj.pathname;

    endpoint = endpoint.replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}');
    endpoint = endpoint.replace(/\/[0-9a-f]{24}(?=\/|$)/gi, '/{objectid}');
    endpoint = endpoint.replace(/\/\d+(?=\/|$)/g, '/{id}');

    const params = Array.from(urlObj.searchParams.keys());
    if (params.length > 0) {
      endpoint += '?' + params.sort().map((p) => `${p}={value}`).join('&');
    }

    return endpoint;
  } catch (error) {
    return url;
  }
}

// A GraphQL app sends every operation to the same path, so endpoint naming by path alone collapses
// an entire API into a single row. Splitting on the operation makes each one testable separately.
export function deriveGraphQLOperation(url, rawBody) {
  const looksLikeGraphQLPath = /graphql|\/gql(\/|$)/i.test(url || '');

  let parsed = null;
  if (rawBody) {
    try {
      parsed = JSON.parse(rawBody);
    } catch (error) {
      parsed = null;
    }
  }

  const fromBody = (entry) => {
    if (!entry || typeof entry !== 'object') return null;
    if (typeof entry.operationName === 'string' && entry.operationName) return entry.operationName;
    if (typeof entry.query === 'string') {
      // Falls back to the operation name in the document text: `query Foo(...)`, `mutation Bar {`.
      const match = entry.query.match(/\b(query|mutation|subscription)\s+([A-Za-z0-9_]+)/);
      if (match) return match[2];
      const shorthand = entry.query.trim().match(/^\{\s*([A-Za-z0-9_]+)/);
      if (shorthand) return shorthand[1];
    }
    return null;
  };

  // A GraphQL document always contains a selection set. Requiring one keeps an ordinary REST call
  // like POST /api/search {"query":"shoes"} from being misread as an anonymous GraphQL operation.
  const looksLikeGraphQLDocument = (value) =>
    typeof value === 'string' && value.includes('{') && value.includes('}');

  if (Array.isArray(parsed)) {
    // Batched GraphQL: name the batch by its members so it stays one request but is still readable.
    const names = parsed.map(fromBody).filter(Boolean);
    if (names.length) return names.join('+');
  } else if (parsed) {
    const name = fromBody(parsed);
    if (name) return name;
    if (looksLikeGraphQLDocument(parsed.query) || looksLikeGraphQLDocument(parsed.mutation)) {
      return 'anonymous';
    }
    if (looksLikeGraphQLPath && (parsed.query || parsed.mutation)) return 'anonymous';
  }

  // GET-style GraphQL puts the query in the URL.
  try {
    const urlObj = new URL(url);
    const query = urlObj.searchParams.get('query');
    const opName = urlObj.searchParams.get('operationName');
    if (opName) return opName;
    if (query) {
      const match = query.match(/\b(query|mutation|subscription)\s+([A-Za-z0-9_]+)/);
      if (match) return match[2];
      return 'anonymous';
    }
  } catch (error) {
    /* not a parseable url */
  }

  return null;
}

export function buildEndpointName(url, method, rawBody) {
  const base = extractEndpoint(url);
  const operation = deriveGraphQLOperation(url, rawBody);
  return operation ? `${base}#${operation}` : base;
}

/* ------------------------------------------------------------------ bodies and headers */

// Repeated header names keep every value, as an array. Last-wins used to be the rule here, and the
// header that pays for it is Set-Cookie: a login response routinely sets several at once and the
// session is rarely the last of them, so the one header a session-fixation or IDOR write-up needs
// was the one guaranteed to be thrown away. A single-valued header is still a plain string, so
// every reader that expects one keeps working.
export function lowerHeaderMap(headerArray) {
  const map = {};
  (headerArray || []).forEach((header) => {
    if (!header || !header.name) return;
    const key = header.name.toLowerCase();
    const value = header.value !== undefined ? header.value : (header.binaryValue || '');
    if (map[key] === undefined) map[key] = value;
    else if (Array.isArray(map[key])) map[key].push(value);
    else map[key] = [map[key], value];
  });
  return map;
}

export function headerValue(map, name) {
  if (!map) return '';
  const key = String(name).toLowerCase();
  if (map[key] !== undefined) return flattenHeaderValue(map[key]);
  // Sources other than webRequest (CDP, the page hook) may not be pre-normalized.
  const found = Object.keys(map).find((k) => k.toLowerCase() === key);
  return found ? flattenHeaderValue(map[found]) : '';
}

// Callers of headerValue want one string to test or to serialize. The stored map keeps the array.
function flattenHeaderValue(value) {
  if (Array.isArray(value)) return value.filter((item) => item !== undefined && item !== null).join(', ');
  return value === undefined || value === null ? '' : value;
}

export function parseParams(rawBody, contentType) {
  if (!rawBody) return null;
  const type = String(contentType || '').toLowerCase();

  if (type.includes('json') || (!type && looksLikeJSON(rawBody))) {
    try {
      const parsed = JSON.parse(rawBody);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
      return { _body: parsed };
    } catch (error) {
      return null;
    }
  }

  if (type.includes('application/x-www-form-urlencoded')) {
    try {
      const params = new URLSearchParams(rawBody);
      const result = {};
      params.forEach((value, key) => {
        if (result[key] === undefined) result[key] = value;
        else if (Array.isArray(result[key])) result[key].push(value);
        else result[key] = [result[key], value];
      });
      return Object.keys(result).length ? result : null;
    } catch (error) {
      return null;
    }
  }

  if (type.includes('multipart/form-data')) {
    try {
      return JSON.parse(rawBody);
    } catch (error) {
      return parseMultipartBody(rawBody);
    }
  }

  return null;
}

function looksLikeJSON(body) {
  const trimmed = String(body).trim();
  return trimmed.startsWith('{') || trimmed.startsWith('[');
}

// Field extraction from a raw multipart body, VALUES INCLUDED.
//
// This used to record every field name against an empty string, on the grounds that knowing which
// fields exist was the point. It is not: post_params is what attack-vector discovery and the
// parameter tooling read, and a parameter with no baseline value cannot be fuzzed from, while a
// password submitted through a multipart form was stored as "". The bytes were in post_data all
// along, so nothing was unrecoverable, but the map that everything downstream reads was blank.
//
// A file part keeps its filename and the file's own content, when the capture source managed to
// read it. The leading boundary in the name pattern is what keeps `filename="..."` from being read
// as a second field called "name".
export function parseMultipartBody(rawBody) {
  const text = String(rawBody);
  const result = {};

  // Parts are delimited by the boundary line, which always begins with "--" at the start of a line.
  const boundaryMatch = text.match(/^--[^\r\n]+/);
  if (!boundaryMatch) return null;
  const boundary = boundaryMatch[0];

  text.split(boundary).forEach((part) => {
    const split = part.search(/\r?\n\r?\n/);
    const headerBlock = split === -1 ? part : part.slice(0, split);
    const nameMatch = /(?:^|[;\s])name="([^"]*)"/.exec(headerBlock);
    if (!nameMatch) return;

    const fileMatch = /;\s*filename="([^"]*)"/.exec(headerBlock);
    let value = '';
    if (split !== -1) {
      value = part
        .slice(split)
        .replace(/^\r?\n\r?\n/, '')
        .replace(/\r?\n--$/, '')
        .replace(/\r?\n$/, '');
    }

    const stored = fileMatch ? { filename: fileMatch[1], content: value } : value;
    const key = nameMatch[1];
    if (result[key] === undefined) result[key] = stored;
    else if (Array.isArray(result[key])) result[key].push(stored);
    else result[key] = [result[key], stored];
  });

  return Object.keys(result).length ? result : null;
}

/* ------------------------------------------------------------------ webRequest bodies */

// chrome.webRequest hands over a PARSED form (details.requestBody.formData) rather than the bytes
// that were on the wire, and it does so for BOTH application/x-www-form-urlencoded and
// multipart/form-data. It hands it over at onBeforeRequest, the one stage where the request headers
// are not yet available, so the content type is genuinely unknown at that moment.
//
// The old code resolved that ambiguity by picking a format: JSON.stringify(formData). The result
// was a body that was never sent. A urlencoded login POST was recorded as
// {"csrf":"...","username":"rs0n"}, and parseParams then ran URLSearchParams over that string,
// which contains no '&' and whose only '=' is inside a quoted value, so it returned exactly ONE
// parameter whose NAME was the entire JSON blob and whose value was empty. Every form POST was
// stored wrong, no body parameter was ever discovered from one, and rebuilding the request for an
// auth flow produced something the application rejects.
//
// The fix is to keep the structure and encode it LATER, at the point the content type is known.
// These helpers are pure so both the popup-facing tests and the worker can exercise them.

export function normalizeFormData(formData) {
  if (!formData || typeof formData !== 'object') return null;

  const out = {};
  Object.keys(formData).forEach((key) => {
    const values = formData[key];
    const clean = (value) => (value === undefined || value === null ? '' : String(value));
    if (!Array.isArray(values)) {
      out[key] = clean(values);
      return;
    }
    const mapped = values.map(clean);
    // Collapse the single-value case so the shape matches what parseParams' urlencoded branch
    // produces, keeping the two paths interchangeable downstream.
    out[key] = mapped.length === 1 ? mapped[0] : mapped;
  });

  return Object.keys(out).length ? out : null;
}

// Encodes a parsed form back into the body the application actually expects.
//
// URLSearchParams.toString() is the browser's own x-www-form-urlencoded serializer, so '&', '=',
// '+', '%', spaces and unicode are escaped exactly the way a real form submission escapes them.
// Hand-rolling it with encodeURIComponent is subtly different: that emits %20 for a space where a
// form sends '+', and leaves ! and ' unescaped.
//
// A multipart body cannot be rebuilt at all, because chrome gives neither the boundary nor the file
// bytes. It keeps the JSON shape, which is what the page hook already produces for a FormData body
// and what parseParams' multipart branch already reads.
export function encodeFormBody(formData, contentType) {
  const normalized = normalizeFormData(formData);
  if (!normalized) return '';

  if (String(contentType || '').toLowerCase().includes('multipart/form-data')) {
    return JSON.stringify(normalized);
  }

  const params = new URLSearchParams();
  Object.keys(normalized).forEach((key) => {
    const value = normalized[key];
    // Repeated keys are appended separately so tag=a&tag=b round trips as a repeated key rather
    // than collapsing to tag=a,b.
    if (Array.isArray(value)) value.forEach((entry) => params.append(key, entry));
    else params.append(key, value);
  });
  return params.toString();
}

// Pulls out what chrome gave us WITHOUT deciding a wire format yet. Returns the structured form
// when there is one, so the caller can encode it once the content type is in hand.
// Marks a stored body that is base64 of the wire bytes rather than the bytes themselves. The page
// hook and deep capture use the same spelling, so a reader never has to know which source produced
// a given capture.
export const BASE64_BODY_PREFIX = 'base64,';

export function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

// Turns wire bytes into something storable without losing any of them. A strict UTF-8 decode
// either reproduces exactly what was sent or throws; on a throw the bytes are base64-encoded. The
// old non-strict decode replaced every undecodable byte with U+FFFD, which is unrecoverable: a
// binary upload came back as a field of replacement characters and the real bytes were gone.
export function decodeBytesLossless(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch (error) {
    return BASE64_BODY_PREFIX + bytesToBase64(bytes);
  }
}

export function extractWebRequestBody(requestBody) {
  const empty = { text: '', formData: null };
  if (!requestBody) return empty;

  if (requestBody.formData) {
    return { text: '', formData: normalizeFormData(requestBody.formData) };
  }

  if (Array.isArray(requestBody.raw) && requestBody.raw.length > 0) {
    try {
      // Concatenated before decoding, not decoded chunk by chunk: chrome splits raw bodies at
      // arbitrary byte offsets, so a multi-byte character straddling two chunks would otherwise
      // decode as two broken ones.
      const parts = [];
      requestBody.raw.forEach((chunk) => {
        if (!chunk) return;
        if (chunk.bytes) {
          parts.push(new Uint8Array(chunk.bytes));
          return;
        }
        // An uploaded file arrives as a PATH, never as bytes. This is a chrome limitation, not a
        // choice: webRequest does not carry the file's contents. The page hook reads the real
        // bytes when the upload goes through fetch or XHR, and its record wins the merge.
        if (chunk.file) parts.push(new TextEncoder().encode(`[file:${chunk.file}]`));
      });

      let total = 0;
      parts.forEach((part) => { total += part.length; });
      const joined = new Uint8Array(total);
      let offset = 0;
      parts.forEach((part) => { joined.set(part, offset); offset += part.length; });

      return { text: decodeBytesLossless(joined), formData: null };
    } catch (error) {
      return empty;
    }
  }

  return empty;
}

export function parseQueryParams(url) {
  try {
    const urlObj = new URL(url);
    const collected = {};
    urlObj.searchParams.forEach((value, key) => {
      if (collected[key] === undefined) collected[key] = value;
      else if (Array.isArray(collected[key])) collected[key].push(value);
      else collected[key] = [collected[key], value];
    });
    return Object.keys(collected).length ? collected : null;
  } catch (error) {
    return null;
  }
}

// Response bodies are the reason deep capture exists, but they are also the thing most likely to
// blow the storage quota, so everything is capped and the truncation is recorded rather than
// silently hidden.
export function truncateBody(body, maxBytes) {
  if (body === null || body === undefined) return { body: '', truncated: false };
  const text = typeof body === 'string' ? body : String(body);
  if (text.length <= maxBytes) return { body: text, truncated: false };
  return { body: text.slice(0, maxBytes), truncated: true };
}

// Only rendered media is skipped. application/octet-stream, pdf, zip, gzip and wasm used to be on
// this list and they are exactly the content types an export endpoint answers with, so a report
// that dumped another account's records came back with an empty body and no way to get it again.
// The bytes of a non-UTF-8 payload still reach storage base64-encoded rather than not at all.
const NON_TEXT_MIME_PREFIXES = ['image/', 'video/', 'audio/', 'font/'];
// SVG carries an image/ type but IS text, and an SVG is a place script hides, so it has to stay
// greppable rather than becoming an opaque blob nobody can search.
const TEXTUAL_MEDIA_MIMES = ['image/svg+xml', 'image/svg'];

export function isTextualMime(mimeType) {
  const mime = String(mimeType || '').toLowerCase().split(';')[0].trim();
  if (!mime) return true;
  if (TEXTUAL_MEDIA_MIMES.includes(mime)) return true;
  if (NON_TEXT_MIME_PREFIXES.some((prefix) => mime.startsWith(prefix))) return false;
  return true;
}

// Rendered media. These have no text form, which is why they were skipped; they are now stored as
// bytes, content addressed, because an IDOR that returns another user's uploaded photo cannot be
// proved from a capture table that threw the photo away.
export function isMediaMime(mimeType) {
  return !isTextualMime(mimeType);
}

// 2 MB of stored bytes per media object. Measured against a real 8,411-capture corpus: 161 of the
// 163 distinct media objects in it fit under this, and the two that do not are videos. A capped
// body is marked capped on its row, so it is never mistaken for a complete one.
export const MEDIA_BODY_MAX_BYTES = 2 * 1024 * 1024;

export function base64ToBytes(base64) {
  const binary = atob(String(base64 || ''));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// Packages media bytes for storage. `bytes` is the size ON THE WIRE, which stays on the record even
// when the stored copy is a prefix, so a reader can see that a 40 MB video was kept as its first
// 2 MB rather than being told it was 2 MB long.
export function buildMediaBlob(bytes, mimeType, maxBytes) {
  const cap = typeof maxBytes === 'number' && maxBytes > 0 ? maxBytes : MEDIA_BODY_MAX_BYTES;
  const wireBytes = bytes.length;
  const capped = wireBytes > cap;
  const stored = capped ? bytes.subarray(0, cap) : bytes;
  return {
    bytes: wireBytes,
    capped,
    mimeType: String(mimeType || ''),
    base64: bytesToBase64(stored),
  };
}

// The digest of the bytes actually stored, which is both the dedupe key and the identity. Two
// responses with the same digest are byte for byte the same response, which is how you show that
// user B's endpoint returned user A's avatar. The framework recomputes it from what arrives, so a
// wrong value here is caught rather than trusted.
export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// Correlation key for merging records that describe the same HTTP request but arrive from
// different capture sources (webRequest metadata, the page hook's bodies, the debugger's full
// record). Method plus URL is sufficient because merging is also time-bounded.
export function mergeKey(method, url) {
  return `${String(method || 'GET').toUpperCase()} ${url}`;
}
