// Scope rules: parsing, normalisation and matching.
//
// This file and server/utils/scopeRules.go are two implementations of ONE algorithm. They are kept
// in agreement by scope/vectors.json, which both sides run as a test. If you change behaviour here,
// regenerate the vectors and the Go test will fail until Go agrees.
//
// Go is authoritative. This implementation exists so the extension can decide whether to record a
// request without a round trip. Its verdict is never authorization: the server stores what the extension
// sends without judging it again, and decides for itself before a tool sends a host anything.
//
// THE PROPERTY THAT MAKES TWO HAND-WRITTEN EVALUATORS SAFE:
// deny wins unconditionally, with no precedence, no ordering and no specificity override. The only
// thing the two implementations can disagree about is WHICH rule to name in the explanation, never
// whether a host is in scope. A divergence costs a wrong sentence, not a wrong boundary.
//
// Deliberately free of chrome.* so it runs under plain node in the .mjs tests.

/* ------------------------------------------------------------------ grammar */

// Every sigil is a character that cannot appear in a hostname, so a bare host is unambiguous and
// keeps meaning exactly what it meant before this file existed.
//
//   example.com            host and every subdomain      (subtree)
//   *.example.com          subdomains only, NOT the apex (subdomains)
//   =api.example.com       that exact host only          (host)
//   =app.example.com:8443  that host on that port only
//   app.example.com/shop   only this path and everything below it, on any of the forms above
//   !/logout               that path on every host of the target (deny only)
//   ~jivo                  any host containing "jivo"    (contains)
//   ~jivo within acme.io   contains, bounded to a subtree
//   re:PATTERN             full-match regex              (regex)
//   !<any of the above>    deny
//
// `*.example.com` is subdomains-only on purpose. That is what a DNS wildcard and a TLS certificate
// wildcard both mean, and it is the narrower reading, so an operator who guesses wrong is under-
// scoped rather than over-scoped. The apex is one keystroke away: drop the `*.`.

export const RULE_KINDS = ['host', 'subtree', 'subdomains', 'contains', 'regex', 'any'];
// `auth` is the third effect: capture-but-never-scan. A host matched by an auth rule is RECORDED (so
// the session it mints can be refreshed) and is reachable by the refresh path, but it is never put in
// scan scope and never receives attack traffic. It is the pattern-based twin of the per-host
// auth_host flag, so an operator can classify an IdP/token endpoint right where they author rules.
export const RULE_EFFECTS = ['allow', 'deny', 'auth'];

// A rule that can admit hosts nobody has seen yet is "wide" and is inert until confirmed.
export const BLAST = { NARROW: 'narrow', BOUNDED: 'bounded', WIDE: 'wide' };

// A `contains` value shorter than this, or equal to one of these, admits most of the internet.
const CONTAINS_MIN_LENGTH = 4;
const CONTAINS_HAZARDS = [
  'www', 'api', 'app', 'dev', 'cdn', 'cloud', 'aws', 'static', 'assets',
  'com', 'net', 'org', 'io', 'co', 'test', 'local',
];

const REGEX_MAX_LENGTH = 200;
const REGEX_MAX_REPEAT = 64;

/* ------------------------------------------------------------------ step A: normalise */

// Turns a URL or an authority into the {host, port, path} every decision is made about. The path is ''
// for a host alone.
//
// Returns null for anything it cannot make sense of. null is a DENY, never an "unknown" and never
// an "allow": a subject we cannot name is a subject we cannot authorize.
export function normalizeAuthority(input, schemeHint) {
  if (input === null || input === undefined) return null;
  let raw = String(input).trim();
  if (!raw) return null;

  let scheme = String(schemeHint || '').toLowerCase().replace(/:$/, '');
  let authority = raw;
  let path = '';

  // A1. Split a full URL into scheme + authority without using URL(), which is lenient in ways
  // that differ from Go's net/url and would put the two evaluators out of step.
  const schemeSplit = raw.indexOf('://');
  if (schemeSplit > 0) {
    scheme = raw.slice(0, schemeSplit).toLowerCase();
    if (!/^[a-z][a-z0-9+.-]*$/.test(scheme)) return null;
    authority = raw.slice(schemeSplit + 3);
    // Everything from the first path, query or fragment separator onward is not the authority.
    const end = authority.search(/[/?#]/);
    path = '/';
    if (end !== -1) {
      path = normalizePath(untilQuery(authority.slice(end)));
      authority = authority.slice(0, end);
    }
  }
  if (!authority) return null;

  // A2. Discard userinfo, up to and including the LAST '@'.
  //
  // capture_host in SQL does not do this: "https://user@host/x" yields "user@host". A `contains`
  // rule evaluated against that string is a rule matched against text the attacker chose, because
  // anyone can put anything in front of an '@'. Stripping it is a prerequisite, not a nicety.
  const at = authority.lastIndexOf('@');
  if (at !== -1) authority = authority.slice(at + 1);
  if (!authority) return null;

  // A3. Separate host from port, honouring bracketed IPv6.
  let host;
  let portText = '';
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close === -1) return null;
    host = authority.slice(1, close);
    const rest = authority.slice(close + 1);
    if (rest) {
      if (!rest.startsWith(':')) return null;
      portText = rest.slice(1);
    }
  } else {
    const colon = authority.indexOf(':');
    if (colon === -1) {
      host = authority;
    } else {
      host = authority.slice(0, colon);
      portText = authority.slice(colon + 1);
      // A bare IPv6 with no brackets is ambiguous against host:port. Refuse rather than guess.
      if (portText.indexOf(':') !== -1) return null;
    }
  }

  // A4. Lowercase, and strip leading and trailing dots. A trailing dot is the DNS root and
  // "example.com." must not be a different subject from "example.com".
  host = host.toLowerCase().replace(/^\.+/, '').replace(/\.+$/, '');
  if (!host) return null;

  // A5. ASCII only. See the IDNA note: adding a punycode library here would create a fourth
  // artifact that has to agree with the other three.
  for (let i = 0; i < host.length; i += 1) {
    const c = host.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return null;
  }

  // A6. Address or name.
  const isIP = looksLikeIP(host);
  if (isIP) {
    host = canonicalizeIP(host);
    if (!host) return null;
  } else if (!isValidHostname(host)) {
    return null;
  }

  // A7. Port: explicit, else derived from the scheme, else 0 meaning unknown.
  let port = 0;
  if (portText) {
    if (!/^[0-9]{1,5}$/.test(portText)) return null;
    port = parseInt(portText, 10);
    if (port < 1 || port > 65535) return null;
  } else if (scheme === 'https' || scheme === 'wss') {
    port = 443;
  } else if (scheme === 'http' || scheme === 'ws') {
    port = 80;
  }

  return { host, port, isIP, path };
}

function untilQuery(address) {
  const end = address.search(/[?#]/);
  return end === -1 ? address : address.slice(0, end);
}

// Makes every spelling of a path one path, so a rule about /logout also holds for //logout, /%6Cogout,
// /a/../logout, /logout;x=1 and /logout/.
export function normalizePath(input) {
  let path = String(input);
  for (;;) {
    const decoded = decodePath(path);
    if (decoded === path) break;
    path = decoded;
  }
  const kept = [];
  for (const part of path.split('/')) {
    const segment = part.split(';')[0];
    if (segment === '' || segment === '.') continue;
    if (segment === '..') kept.pop();
    else kept.push(segment);
  }
  return '/' + kept.join('/');
}

// Undoes one round of percent encoding, byte by byte like the Go side. What a rule cannot be typed with
// (a space, ?, # and everything that is not ASCII) stays encoded, in one spelling.
function decodePath(path) {
  const bytes = new TextEncoder().encode(path);
  const hex = (i) => i < bytes.length && /[0-9a-fA-F]/.test(String.fromCharCode(bytes[i]));
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    let c = bytes[i];
    if (c === 0x25 && hex(i + 1) && hex(i + 2)) {
      // %25 is an encoded percent sign, so %2541 is %41. Read here and not in the next round, or a long
      // chain of them takes a round each.
      while (bytes[i + 1] === 0x32 && bytes[i + 2] === 0x35 && hex(i + 3) && hex(i + 4)) i += 2;
      c = parseInt(String.fromCharCode(bytes[i + 1], bytes[i + 2]), 16);
      i += 2;
    }
    if (c === 0x5c) out += '/';
    else if (c > 0x20 && c < 0x7f && c !== 0x3f && c !== 0x23) out += String.fromCharCode(c);
    else out += '%' + c.toString(16).toUpperCase().padStart(2, '0');
  }
  return out;
}

export function isValidHostname(host) {
  if (!host || host.length > 253) return false;
  const labels = host.split('.');
  // Two labels minimum: a single label is a search-domain-relative name, never a scope subject.
  if (labels.length < 2) return false;
  return labels.every((label) => (
    label.length >= 1 && label.length <= 63
    // Underscores are permitted: _dmarc.example.com and svc_internal.example.com are real hosts.
    // They are safe because no rule value is ever interpolated into SQL or into a LIKE pattern.
    && /^[a-z0-9_-]+$/.test(label)
    && !label.startsWith('-') && !label.endsWith('-')
  ));
}

export function looksLikeIP(host) {
  if (/^[0-9.]+$/.test(host)) return /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
  return host.indexOf(':') !== -1;
}

// Canonicalises so 010.0.0.1 and 10.0.0.1 cannot be two different subjects, and so an IPv6 written
// three different ways is one subject. Returns '' for anything that is not actually an address.
export function canonicalizeIP(host) {
  if (host.indexOf(':') === -1) {
    const parts = host.split('.');
    if (parts.length !== 4) return '';
    const nums = [];
    for (const part of parts) {
      if (!/^[0-9]{1,3}$/.test(part)) return '';
      const n = parseInt(part, 10);
      if (n > 255) return '';
      nums.push(String(n));
    }
    return nums.join('.');
  }
  return canonicalizeIPv6(host);
}

function canonicalizeIPv6(host) {
  const text = host.toLowerCase();
  if (!/^[0-9a-f:.]+$/.test(text)) return '';
  const halves = text.split('::');
  if (halves.length > 2) return '';

  const expand = (chunk) => {
    if (!chunk) return [];
    const out = [];
    for (const piece of chunk.split(':')) {
      if (piece === '') return null;
      if (piece.indexOf('.') !== -1) {
        const v4 = canonicalizeIP(piece);
        if (!v4) return null;
        const o = v4.split('.').map((n) => parseInt(n, 10));
        out.push(((o[0] << 8) | o[1]).toString(16), ((o[2] << 8) | o[3]).toString(16));
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/.test(piece)) return null;
      out.push(parseInt(piece, 16).toString(16));
    }
    return out;
  };

  const head = expand(halves[0]);
  const tail = halves.length === 2 ? expand(halves[1]) : [];
  if (head === null || tail === null) return '';

  let groups;
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return '';
    groups = head.concat(new Array(fill).fill('0'), tail);
  } else {
    groups = head;
  }
  if (groups.length !== 8) return '';
  return groups.join(':');
}

/* ------------------------------------------------------------------ parsing */

// Parses one typed line into a rule, or returns {error} explaining why not.
//
// Parsing never throws: the popup calls this on every keystroke.
export function parseRule(line) {
  const raw = String(line === null || line === undefined ? '' : line).trim();
  if (!raw) return { error: 'empty' };

  let rest = raw;
  let effect = 'allow';
  if (rest.startsWith('!')) {
    effect = 'deny';
    rest = rest.slice(1).trim();
    if (!rest) return { error: 'a deny needs something to deny' };
  } else if (rest.startsWith('@')) {
    effect = 'auth';
    rest = rest.slice(1).trim();
    if (!rest) return { error: 'an auth rule needs a host (the IdP or token endpoint to record for refresh)' };
  }

  // `within` binds a contains or regex rule to a subtree. Split it off before anything else so the
  // value cannot swallow it.
  let within = null;
  const withinMatch = rest.match(/\s+within\s+(\S+)\s*$/i);
  if (withinMatch) {
    within = withinMatch[1].toLowerCase().replace(/^\.+/, '').replace(/\.+$/, '');
    rest = rest.slice(0, withinMatch.index).trim();
    if (!isValidHostname(within)) return { error: `"within ${withinMatch[1]}" is not a valid domain` };
  }

  if (rest.startsWith('re:') || rest.toLowerCase().startsWith('regex:')) {
    const pattern = rest.slice(rest.indexOf(':') + 1).trim();
    const bad = validateRegex(pattern);
    if (bad) return { error: bad };
    return finish({ effect, kind: 'regex', value: stripAnchors(pattern), within });
  }

  if (rest.startsWith('~') || rest.toLowerCase().startsWith('contains:')) {
    const value = (rest.startsWith('~') ? rest.slice(1) : rest.slice(rest.indexOf(':') + 1))
      .trim().toLowerCase();
    const bad = validateContains(value);
    if (bad) return { error: bad };
    return finish({ effect, kind: 'contains', value, within });
  }

  if (within) return { error: '"within" applies only to ~contains and re: rules' };

  if (rest.startsWith('=')) {
    return hostShaped(effect, 'host', rest.slice(1));
  }
  if (rest.startsWith('*.')) {
    return hostShaped(effect, 'subdomains', rest.slice(2));
  }
  if (rest.startsWith('/') && !rest.startsWith('//')) {
    return hostShaped(effect, 'any', rest);
  }
  // Bare host. Unchanged meaning: this host and every subdomain of it.
  return hostShaped(effect, 'subtree', rest);
}

// Cuts a typed host, address or URL into its authority and its path. The path is empty for a whole host,
// which is also what a URL that ends in a slash means.
function splitRuleAddress(typed) {
  let text = typed;
  if (/^[0-9.]+\/[0-9]{1,2}$/.test(text)) {
    return {
      error: 'an address range cannot be a rule; add the addresses one by one, such as ='
        + text.slice(0, text.indexOf('/')),
    };
  }
  const scheme = text.indexOf('://');
  if (scheme > 0) text = text.slice(scheme + 3);
  if (text.startsWith('//')) text = text.slice(2);
  const end = text.search(/[/?#]/);
  if (end === -1) return { authority: text, path: '' };

  const authority = text.slice(0, end);
  let path = untilQuery(text.slice(end));
  const query = text.slice(end + path.length).replace(/^[?#/]+|[?#/]+$/g, '');
  if (path.endsWith('/*')) path = path.slice(0, -2);
  if (path.includes('*')) {
    return { error: 'a path cannot contain "*"; a rule already covers everything below its path' };
  }
  path = normalizePath(path);
  if (path !== '/') return { authority, path };
  if (query) {
    return { error: 'a rule cannot look at what comes after "?" or "#"; add a path, or only the host' };
  }
  return { authority, path: '' };
}

function hostShaped(effect, kind, text) {
  const trimmed = String(text).trim();
  if (!trimmed) return { error: 'missing host' };

  const address = splitRuleAddress(trimmed);
  if (address.error) return address;
  if (kind === 'any') {
    if (effect !== 'deny') {
      return { error: `a path alone can only be denied; put a host in front of it, such as app.example.com${trimmed}` };
    }
    if (!address.path) return { error: 'this would deny every address; add a path, such as !/logout' };
    return finish({ effect, kind, value: '*', path: address.path });
  }

  // Reuse the subject normaliser so a rule value and a subject can never be normalised differently. Only a
  // port that was typed counts: https:// in front of a host does not mean port 443 only.
  const parsed = normalizeAuthority(address.authority);
  if (!parsed) return { error: `"${trimmed}" is not a valid host` };

  if (parsed.isIP && kind !== 'host') {
    // An address has no subdomains and no subtree. Silently treating *.10.0.0.18 as something
    // meaningful is how "10.0.0.18" once became "0.18".
    return { error: 'an IP address has no subdomains; use =' + parsed.host };
  }
  return finish({
    effect,
    kind,
    value: parsed.host,
    port: parsed.port || null,
    isIP: parsed.isIP,
    within: null,
    // An auth rule only says which host may keep a session alive, and that is always a whole host.
    path: effect === 'auth' ? '' : address.path,
  });
}

function finish(rule) {
  const out = {
    effect: rule.effect,
    kind: rule.kind,
    value: rule.value,
    port: rule.port || null,
    within: rule.within || null,
    isIP: !!rule.isIP,
    path: rule.path || '',
  };
  out.blast = classifyBlast(out);
  return out;
}

// How much of the internet could this rule admit that nobody has seen yet?
//
// A deny is always narrow: narrowing the boundary is always permitted, and an emergency exclusion
// must never be held up behind a confirmation step.
export function classifyBlast(rule) {
  if (rule.effect === 'deny') return BLAST.NARROW;
  if (rule.kind === 'host') return BLAST.NARROW;
  if (rule.kind === 'contains' || rule.kind === 'regex') {
    return rule.within ? BLAST.BOUNDED : BLAST.WIDE;
  }
  return BLAST.BOUNDED;
}

export function validateContains(value) {
  if (!value) return 'contains needs a value';
  if (value.length < CONTAINS_MIN_LENGTH) {
    return `"${value}" is too short; a contains rule needs at least ${CONTAINS_MIN_LENGTH} characters`;
  }
  if (!/^[a-z0-9.-]+$/.test(value)) return 'contains allows only letters, digits, dot and hyphen';
  if (!/[a-z0-9]/.test(value)) return 'contains needs at least one letter or digit';
  if (CONTAINS_HAZARDS.includes(value)) {
    return `"${value}" appears in a large share of all hostnames; narrow it or add "within <domain>"`;
  }
  return '';
}

// A whitelist, not a blacklist. Anything not named here is refused, so a construct nobody thought
// about cannot arrive by default.
export function validateRegex(pattern) {
  if (!pattern) return 'regex needs a pattern';
  if (pattern.length > REGEX_MAX_LENGTH) return `regex is longer than ${REGEX_MAX_LENGTH} characters`;

  const body = stripAnchors(pattern);

  if (/[A-Z]/.test(body)) {
    return 'regex must be lowercase; the host is lowercased before matching';
  }
  // \s and \S differ between V8 and Go's RE2: V8 matches U+00A0 and U+3000, RE2 does not. A rule
  // that means different things in the two evaluators is the exact failure this design exists to
  // prevent, so the construct is refused rather than approximated.
  if (/\\[sSbBpPk]/.test(body)) return 'regex may not use \\s, \\S, \\b, \\B, \\p or \\k';
  if (/\(\?[=!<]/.test(body)) return 'regex may not use lookahead or lookbehind';
  if (/\(\?P?</.test(body)) return 'regex may not use named groups';
  if (/\(\?[a-z]*[):]/.test(body) && !/\(\?:/.test(body)) return 'regex may not set inline flags';
  if (/\\[1-9]/.test(body)) return 'regex may not use backreferences';
  if (/[^\\]\$|^\$/.test(body) || /[^\\]\^|^\^/.test(body)) {
    return 'regex is always a full match; remove the ^ and $';
  }

  const repeat = body.match(/\{(\d+)(?:,(\d*))?\}/g) || [];
  for (const token of repeat) {
    const m = token.match(/\{(\d+)(?:,(\d*))?\}/);
    const hi = m[2] === undefined || m[2] === '' ? parseInt(m[1], 10) : parseInt(m[2], 10);
    if (hi > REGEX_MAX_REPEAT) return `regex repetition {..${hi}} exceeds the limit of ${REGEX_MAX_REPEAT}`;
  }

  if (hasNestedQuantifier(body)) {
    // Measured: (?:[a-z0-9-]{1,15}){1,15}\.example\.com takes over 100 seconds in V8 against a
    // 60-character non-matching host. shouldCapture runs on every request and the popup runs the
    // same evaluator on every keystroke, so this has to be a syntactic refusal, not a timeout.
    return 'regex nests a quantifier inside a quantified group, which can hang the matcher';
  }

  try {
    // eslint-disable-next-line no-new
    new RegExp('^(?:' + body + ')$');
  } catch (e) {
    return 'regex does not compile: ' + e.message;
  }
  return '';
}

export function stripAnchors(pattern) {
  let out = String(pattern);
  if (out.startsWith('^')) out = out.slice(1);
  if (out.endsWith('$') && !out.endsWith('\\$')) out = out.slice(0, -1);
  return out;
}

// True when any quantifier appears inside a group that is itself quantified. Scans with a stack
// rather than a regex, because detecting nesting is not something a regex can do.
export function hasNestedQuantifier(body) {
  const stack = [];
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (ch === '\\') { i += 1; continue; }
    if (ch === '[') {
      while (i < body.length && body[i] !== ']') {
        if (body[i] === '\\') i += 1;
        i += 1;
      }
      continue;
    }
    if (ch === '(') { stack.push({ sawQuantifier: false }); continue; }
    if (ch === ')') {
      const frame = stack.pop();
      const next = body[i + 1];
      const quantified = next === '*' || next === '+' || next === '?' || next === '{';
      if (frame && frame.sawQuantifier && quantified) return true;
      continue;
    }
    if (ch === '*' || ch === '+' || ch === '{') {
      if (stack.length) stack[stack.length - 1].sawQuantifier = true;
    }
  }
  return false;
}

/* ------------------------------------------------------------------ step B: one rule */

export function withinDomain(host, domain) {
  // Label boundary, never a bare suffix: notexample.com is outside example.com.
  return host === domain || host.endsWith('.' + domain);
}

export function ruleMatches(rule, subject) {
  if (!rule || !subject) return false;
  if (rule.enabled === false) return false;

  // B2. An unknown port never satisfies a port constraint, for EITHER effect. Letting it satisfy an
  // allow widens; letting it satisfy a deny over-denies. Both directions fail closed.
  if (rule.port) {
    if (!subject.port) return false;
    if (subject.port !== rule.port) return false;
  }

  if (rule.within && !withinDomain(subject.host, rule.within)) return false;

  if (rule.path && !pathMatches(rule, subject.path)) return false;
  if (rule.kind === 'any') return true;

  // B5. An address is never subjected to label arithmetic, and a name never matches an address
  // rule. This makes the "10.0.0.18 becomes 0.18" class structurally impossible.
  if (subject.isIP && rule.kind !== 'host') return false;
  if (rule.isIP && rule.kind === 'host' && !subject.isIP) return false;

  switch (rule.kind) {
    case 'host':       return subject.host === rule.value;
    case 'subtree':    return withinDomain(subject.host, rule.value);
    case 'subdomains': return subject.host.endsWith('.' + rule.value);
    case 'contains':   return subject.host.indexOf(rule.value) !== -1;
    case 'regex':      return compileRegex(rule).test(subject.host);
    default:           return false;
  }
}

// Like a port, a path nobody named satisfies no rule: a deny of /logout says nothing about the host, and
// an allow of /shop does not open the rest of it. A deny ignores upper and lower case because many servers
// do too. An allow does not, so it never covers more than was typed.
function pathMatches(rule, subjectPath) {
  if (!subjectPath) return false;
  const deny = rule.effect === 'deny';
  const want = deny ? rule.path.toLowerCase() : rule.path;
  const got = deny ? subjectPath.toLowerCase() : subjectPath;
  return got === want || got.startsWith(want + '/');
}

const regexCache = new Map();

function compileRegex(rule) {
  const key = rule.value;
  let re = regexCache.get(key);
  if (!re) {
    re = new RegExp('^(?:' + rule.value + ')$');
    regexCache.set(key, re);
  }
  re.lastIndex = 0;
  return re;
}

/* ------------------------------------------------------------------ step C: the verdict */

// Ranking used only to decide WHICH rule to name in the explanation. It never decides whether a
// host is in scope, which is why two hand-written implementations can coexist: a divergence here
// costs a wrong sentence, not a wrong boundary.
const KIND_RANK = { host: 6, subdomains: 4, subtree: 3, regex: 2, contains: 1 };

function pick(matching) {
  let best = null;
  for (const rule of matching) {
    if (!best) { best = rule; continue; }
    const a = KIND_RANK[rule.kind] || 0;
    const b = KIND_RANK[best.kind] || 0;
    if (a !== b) { if (a > b) best = rule; continue; }
    if (rule.value.length !== best.value.length) {
      if (rule.value.length > best.value.length) best = rule;
      continue;
    }
    if ((rule.path || '').length !== (best.path || '').length) {
      if ((rule.path || '').length > (best.path || '').length) best = rule;
      continue;
    }
    if (String(rule.id || '') < String(best.id || '')) best = rule;
  }
  return best;
}

// The whole decision. `observed` is the set of "host:port" authorities this target's own crawl has
// already recorded, admitted only when admitObserved is on.
//
// `boundary` answers for a host when the target has no allow rule of its own, so a target with only deny
// rules keeps the hosts it had, less what the rules deny.
//
// A parent target's rules (level 1 and up) count too. Its denies count everywhere, and when it has allow
// rules, one of them has to match as well: an allow rule on a target never opens what its parent keeps shut.
export function decide(rules, subject, options) {
  const opts = options || {};
  if (!subject) return { allowed: false, rule: null, reason: 'unnormalisable', auth: false };

  const active = (rules || []).filter((r) => r && r.enabled !== false);

  // Deny wins over everything, including auth: an explicit "never here" is a stronger statement than
  // "record this for refresh", so a denied host is neither scanned, captured, nor auth-reachable.
  const denies = active.filter((r) => r.effect === 'deny' && ruleMatches(r, subject));
  if (denies.length) return { allowed: false, rule: pick(denies), reason: 'rule_deny', auth: false };

  // auth is computed before the allow/observed branches so a host that is BOTH allowed and auth
  // (a first-party SSO host you scan and also refresh through) reports auth:true alongside allowed.
  const auths = active.filter((r) => r.effect === 'auth' && ruleMatches(r, subject));
  const authMatched = auths.length > 0;

  const allowRules = active.filter((r) => r.effect === 'allow');
  const allows = allowRules.filter((r) => ruleMatches(r, subject));
  const level = (r) => r.level || 0;
  const parentsAllow = allowRules.every((r) => level(r) === 0
    || allows.some((a) => level(a) === level(r)));
  const hasOwnAllows = allowRules.some((r) => level(r) === 0);
  const inBoundary = !hasOwnAllows && !!opts.boundary && opts.boundary(subject.host);
  if (parentsAllow && (inBoundary || allows.some((r) => level(r) === 0))) {
    const reason = inBoundary ? 'target_boundary' : 'rule_allow';
    return { allowed: true, rule: pick(allows), reason, auth: authMatched };
  }

  if (opts.admitObserved && opts.observed && parentsAllow) {
    const key = subject.host + ':' + (subject.port || 0);
    const seen = opts.observed instanceof Set
      ? opts.observed.has(key) || opts.observed.has(subject.host)
      : !!opts.observed[key] || !!opts.observed[subject.host];
    if (seen) return { allowed: true, rule: null, reason: 'observed', auth: authMatched };
  }

  // An auth rule on its own does NOT put the host in scan scope: it stays out of scope for every
  // scanner (allowed:false) while being marked an auth host, so it is captured for refresh and
  // reachable by the refresh path but never attacked.
  if (authMatched) return { allowed: false, rule: pick(auths), reason: 'rule_auth', auth: true };

  return { allowed: false, rule: null, reason: 'default_deny', auth: false };
}

// Convenience for the capture path, which holds a URL rather than a parsed authority.
export function urlInScope(url, rules, options) {
  return decide(rules, normalizeAuthority(url), options).allowed;
}

/* ------------------------------------------------------------------ display */

// A chip reading "example.com" silently means "and every subdomain", which is precisely the kind of
// thing an operator misreads at 2am. Every surface renders a sentence instead, from here.
export function renderRule(rule) {
  if (!rule) return '';
  const verb = (rule.effect === 'deny' ? 'DENY' : rule.effect === 'auth' ? 'AUTH' : 'Allow')
    + (rule.path ? ` ${rule.path} and everything below it on` : '');
  const note = rule.effect === 'auth' ? ' (recorded for session refresh, never scanned)' : '';
  const port = rule.port ? ` on port ${rule.port} only` : '';
  const within = rule.within ? ` under ${rule.within}` : '';

  let base;
  switch (rule.kind) {
    case 'host':
      base = `${verb} ${rule.value} exactly, not its subdomains${port}`;
      break;
    case 'subtree':
      base = `${verb} ${rule.value} and every subdomain of it${port}`;
      break;
    case 'subdomains':
      base = `${verb} every subdomain of ${rule.value}, but not ${rule.value} itself${port}`;
      break;
    case 'contains':
      base = `${verb} any host${within || ' anywhere'} whose name contains "${rule.value}"`;
      break;
    case 'regex':
      base = `${verb} any host${within} matching /${rule.value}/`;
      break;
    case 'any':
      base = `${verb} every host of this target`;
      break;
    default:
      base = `${verb} ${rule.value}`;
  }
  return base + note;
}

// The adjacent rule an operator probably also wants, offered next to the sentence. This is what
// makes the narrower and wider forms discoverable without documentation.
export function reciprocalSuggestion(rule) {
  // An auth rule has no natural narrower/wider twin to offer: it is already the "capture, never scan"
  // classification, and the apex/subdomain reciprocals would only confuse what it does.
  if (rule && rule.effect === 'auth') return null;
  if (rule && rule.path) return null;
  if (!rule || rule.effect === 'deny') {
    if (rule && rule.effect === 'deny' && rule.kind === 'subtree') {
      return { label: 'deny only this host, not the subtree', text: '!=' + rule.value };
    }
    return null;
  }
  switch (rule.kind) {
    case 'subtree':
      return { label: 'exclude the apex', text: '*.' + rule.value };
    case 'subdomains':
      return { label: 'include the apex too', text: rule.value };
    case 'host':
      return { label: 'include subdomains too', text: rule.value };
    case 'contains':
      return rule.within ? null : { label: 'bound it to one domain', text: `~${rule.value} within ` };
    default:
      return null;
  }
}

export function canonicalText(rule) {
  if (!rule) return '';
  const prefix = rule.effect === 'deny' ? '!' : rule.effect === 'auth' ? '@' : '';
  const within = rule.within ? ` within ${rule.within}` : '';
  const port = rule.port ? ':' + rule.port : '';
  const path = rule.path || '';
  switch (rule.kind) {
    case 'host':       return `${prefix}=${rule.value}${port}${path}`;
    case 'subtree':    return `${prefix}${rule.value}${port}${path}`;
    case 'subdomains': return `${prefix}*.${rule.value}${port}${path}`;
    case 'any':        return `${prefix}${path}`;
    case 'contains':   return `${prefix}~${rule.value}${within}`;
    case 'regex':      return `${prefix}re:${rule.value}${within}`;
    default:           return `${prefix}${rule.value}`;
  }
}
