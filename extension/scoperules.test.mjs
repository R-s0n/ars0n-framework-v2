// Tests for the scope rule language, and the generator for the shared Go/JS vectors.
//
// Run with:            node scoperules.test.mjs
// Regenerate vectors:  node scoperules.test.mjs --emit
//
// The vectors written to ../scope/vectors.json are executed by TestScopeRuleVectors in
// server/utils/scopeRules_test.go. Any behaviour change here that is not mirrored in Go fails that
// test, which is the mechanism that stops the two evaluators drifting apart. Divergence between
// them is a security bug, not a tidiness one: the extension would record a host the scanner refuses,
// or the scanner would contact a host the operator believes is excluded.

import { writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import {
  normalizeAuthority, normalizePath, parseRule, ruleMatches, decide, renderRule,
  canonicalText, reciprocalSuggestion, hasNestedQuantifier, validateRegex,
  BLAST, withinDomain,
} from './lib/scoperules.js';

const here = dirname(fileURLToPath(import.meta.url));

let pass = 0;
let fail = 0;
const failures = [];

function check(label, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (ok) pass++;
  else {
    fail++;
    failures.push(`${label}\n    got:  ${JSON.stringify(got)}\n    want: ${JSON.stringify(want)}`);
  }
}

// Vectors accumulate as the tests run, so a case can never be asserted here and forgotten in Go.
const vectors = { authorities: [], paths: [], rules: [], decisions: [] };

function authority(input, scheme, want) {
  const got = normalizeAuthority(input, scheme);
  check(`normalizeAuthority(${JSON.stringify(input)}, ${JSON.stringify(scheme || '')})`,
    got && { host: got.host, port: got.port, isIP: got.isIP }, want);
  vectors.authorities.push({ input, scheme: scheme || '', expect: got });
}

function path(input, want) {
  const got = normalizePath(input);
  check(`normalizePath(${JSON.stringify(input)})`, got, want);
  check(`normalizePath twice (${JSON.stringify(input)})`, normalizePath(got), got);
  vectors.paths.push({ input, expect: got });
}

function rule(typed, want) {
  const got = parseRule(typed);
  const slim = got.error ? { error: true } : {
    effect: got.effect, kind: got.kind, value: got.value,
    port: got.port, within: got.within, blast: got.blast,
    ...(got.path ? { path: got.path } : {}),
  };
  check(`parseRule(${JSON.stringify(typed)})`, slim, want);
  vectors.rules.push({ typed, expect: slim });
}

// Asserts the full verdict for a subject against a set of typed rules. opts.expectAuth is the
// expected auth flag (an auth-effect rule matched and the host was not denied); it defaults to false
// so every pre-existing decision keeps asserting auth:false, which is what allow/deny-only rules give.
// opts.parentRules are the rules of the parent target, and opts.boundary the domains the target covers
// without any rule.
function verdict(typedRules, subjectUrl, wantAllowed, wantReason, opts) {
  const o = opts || {};
  const parse = (level) => (t) => {
    const r = parseRule(t);
    if (r.error) throw new Error(`test bug: rule ${JSON.stringify(t)} did not parse: ${r.error}`);
    return { ...r, level };
  };
  const parsed = typedRules.map(parse(0)).concat((o.parentRules || []).map(parse(1)));
  const subject = normalizeAuthority(subjectUrl);
  const got = decide(parsed, subject, {
    ...o,
    boundary: o.boundary && ((host) => o.boundary.some((d) => withinDomain(host, d))),
  });
  const wantAuth = !!o.expectAuth;
  check(`decide(${JSON.stringify(typedRules)}, ${JSON.stringify(subjectUrl)})`,
    { allowed: got.allowed, reason: got.reason, auth: !!got.auth },
    { allowed: wantAllowed, reason: wantReason, auth: wantAuth });
  vectors.decisions.push({
    rules: typedRules,
    ...(o.parentRules ? { parentRules: o.parentRules } : {}),
    ...(o.boundary ? { boundary: o.boundary } : {}),
    subject: subjectUrl,
    admitObserved: !!o.admitObserved,
    observed: o.observed ? Array.from(o.observed) : [],
    expect: { allowed: wantAllowed, reason: wantReason, auth: wantAuth },
  });
}

/* ================================================================= normalisation */

authority('https://app.example.com/path?q=1', '', { host: 'app.example.com', port: 443, isIP: false });
authority('http://app.example.com/', '', { host: 'app.example.com', port: 80, isIP: false });
authority('app.example.com', '', { host: 'app.example.com', port: 0, isIP: false });
authority('app.example.com', 'https', { host: 'app.example.com', port: 443, isIP: false });
authority('https://app.example.com:8443/x', '', { host: 'app.example.com', port: 8443, isIP: false });

// Case and the DNS root dot must not create two subjects out of one host.
authority('HTTPS://APP.Example.COM/', '', { host: 'app.example.com', port: 443, isIP: false });
authority('https://app.example.com./', '', { host: 'app.example.com', port: 443, isIP: false });

// INV-4. Userinfo is attacker-chosen text. capture_host leaves it on, which would let a
// `contains` rule match a string the attacker picked. It is stripped before any rule sees it.
authority('https://user@evil.test/x', '', { host: 'evil.test', port: 443, isIP: false });
authority('https://user:pass@evil.test/x', '', { host: 'evil.test', port: 443, isIP: false });
authority('https://jivo@attacker.test/', '', { host: 'attacker.test', port: 443, isIP: false });
authority('https://a@b@real.test/', '', { host: 'real.test', port: 443, isIP: false });

// Addresses are canonicalised so one address is never two subjects.
authority('http://10.0.0.18:8891/x', '', { host: '10.0.0.18', port: 8891, isIP: true });
authority('https://[2001:db8::5]:9443/', '', { host: '2001:db8:0:0:0:0:0:5', port: 9443, isIP: true });
authority('https://[2001:0db8:0000::0005]/', '', { host: '2001:db8:0:0:0:0:0:5', port: 443, isIP: true });

// Things that cannot be named are denied, never "unknown".
authority('', '', null);
authority('https:///path', '', null);
authority('https://exa mple.com/', '', null);
authority('https://exämple.com/', '', null);      // non-ASCII: IDNA is out of scope
authority('https://2001:db8::5/', '', null);            // unbracketed IPv6 is ambiguous
authority('https://app.example.com:99999/', '', null);
authority('https://app.example.com:0/', '', null);
authority('localhost', '', null);                       // single label is not a scope subject
authority('https://-lead.example.com/', '', null);
authority('https://trail-.example.com/', '', null);

/* ================================================================= parsing */

rule('example.com', { effect: 'allow', kind: 'subtree', value: 'example.com', port: null, within: null, blast: BLAST.BOUNDED });
rule('*.example.com', { effect: 'allow', kind: 'subdomains', value: 'example.com', port: null, within: null, blast: BLAST.BOUNDED });
rule('=api.example.com', { effect: 'allow', kind: 'host', value: 'api.example.com', port: null, within: null, blast: BLAST.NARROW });
rule('=app.example.com:8443', { effect: 'allow', kind: 'host', value: 'app.example.com', port: 8443, within: null, blast: BLAST.NARROW });
rule('~jivo', { effect: 'allow', kind: 'contains', value: 'jivo', port: null, within: null, blast: BLAST.WIDE });
rule('~jivo within acme.io', { effect: 'allow', kind: 'contains', value: 'jivo', port: null, within: 'acme.io', blast: BLAST.BOUNDED });
rule('contains:jivo', { effect: 'allow', kind: 'contains', value: 'jivo', port: null, within: null, blast: BLAST.WIDE });
rule('re:(prod|stage)-api-[0-9]{1,3}\\.acme-edge\\.net', { effect: 'allow', kind: 'regex', value: '(prod|stage)-api-[0-9]{1,3}\\.acme-edge\\.net', port: null, within: null, blast: BLAST.WIDE });
rule('!cdn.example.com', { effect: 'deny', kind: 'subtree', value: 'cdn.example.com', port: null, within: null, blast: BLAST.NARROW });
rule('!=cdn.example.com', { effect: 'deny', kind: 'host', value: 'cdn.example.com', port: null, within: null, blast: BLAST.NARROW });
rule('!*.cdn.example.com', { effect: 'deny', kind: 'subdomains', value: 'cdn.example.com', port: null, within: null, blast: BLAST.NARROW });
rule('=10.0.0.18', { effect: 'allow', kind: 'host', value: '10.0.0.18', port: null, within: null, blast: BLAST.NARROW });
rule('  example.com  ', { effect: 'allow', kind: 'subtree', value: 'example.com', port: null, within: null, blast: BLAST.BOUNDED });

// auth effect: the @ prefix combines with every kind, and blast is classified exactly as an allow of
// the same kind (auth never widens the scan boundary, but a wide auth pattern still records broadly).
rule('@cognito-idp.us-east-1.amazonaws.com', { effect: 'auth', kind: 'subtree', value: 'cognito-idp.us-east-1.amazonaws.com', port: null, within: null, blast: BLAST.BOUNDED });
rule('@=authx.staging-v2.northwind.example', { effect: 'auth', kind: 'host', value: 'authx.staging-v2.northwind.example', port: null, within: null, blast: BLAST.NARROW });
rule('@*.okta.com', { effect: 'auth', kind: 'subdomains', value: 'okta.com', port: null, within: null, blast: BLAST.BOUNDED });
rule('@~amazoncognito', { effect: 'auth', kind: 'contains', value: 'amazoncognito', port: null, within: null, blast: BLAST.WIDE });
rule('@', { error: true });

// Rejected input.
rule('', { error: true });
rule('!', { error: true });
rule('~ab', { error: true });                    // below the 4-character floor
rule('~www', { error: true });                   // hazard word
rule('~....', { error: true });                  // no alphanumeric
rule('*.10.0.0.18', { error: true });            // an address has no subdomains
rule('=not a host', { error: true });
rule('re:(?:[a-z0-9-]{1,15}){1,15}\\.example\\.com', { error: true });  // nested quantifier
rule('re:[a-z]+\\s+', { error: true });          // \s differs between V8 and RE2
rule('re:(?=x)y', { error: true });              // lookahead
rule('re:[A-Z]+\\.example\\.com', { error: true });  // uppercase
rule('example.com within acme.io', { error: true }); // within only applies to contains/regex

// Anchors are accepted and normalised away rather than rejected, so a regex-literate operator's
// first attempt works.
rule('re:^prod-[0-9]+\\.acme\\.io$', { effect: 'allow', kind: 'regex', value: 'prod-[0-9]+\\.acme\\.io', port: null, within: null, blast: BLAST.WIDE });

// A path limits a rule to that path and what is below it. A URL with a path is never the whole host.
const pathRule = (effect, kind, value, path, more) => ({
  effect, kind, value, port: null, within: null,
  blast: effect === 'deny' || kind === 'host' ? BLAST.NARROW : BLAST.BOUNDED, path, ...more,
});
rule('!https://app.example.com/logout', pathRule('deny', 'subtree', 'app.example.com', '/logout'));
rule('!=app.example.com:8443/admin/', pathRule('deny', 'host', 'app.example.com', '/admin', { port: 8443 }));
rule('*.example.com/shop/*', pathRule('allow', 'subdomains', 'example.com', '/shop'));
rule('app.example.com/shop?tab=1#top', pathRule('allow', 'subtree', 'app.example.com', '/shop'));
rule('!//app.example.com/a//b/../%6Cogout;x=1', pathRule('deny', 'subtree', 'app.example.com', '/a/logout'));
rule('!/logout', pathRule('deny', 'any', '*', '/logout'));
rule('=10.0.0.18/admin', pathRule('allow', 'host', '10.0.0.18', '/admin'));

// Without a path, or with only a slash, a URL is the host. Its scheme does not limit the rule to a port.
const wholeHost = { kind: 'subtree', value: 'app.example.com', port: null, within: null };
rule('https://app.example.com', { effect: 'allow', ...wholeHost, blast: BLAST.BOUNDED });
rule('!https://app.example.com/', { effect: 'deny', ...wholeHost, blast: BLAST.NARROW });
rule('!http://app.example.com/*', { effect: 'deny', ...wholeHost, blast: BLAST.NARROW });
rule('=https://app.example.com:8443/', { effect: 'allow', kind: 'host', value: 'app.example.com', port: 8443, within: null, blast: BLAST.NARROW });
rule('@https://login.example.com/oauth/token', { effect: 'auth', kind: 'subtree', value: 'login.example.com', port: null, within: null, blast: BLAST.BOUNDED });

rule('/shop', { error: true });                              // an allow needs a host
rule('@/oauth', { error: true });
rule('!/', { error: true });                                 // would deny everything
rule('!app.example.com/user/*/delete', { error: true });     // only the start of a path
rule('!app.example.com/log*', { error: true });
rule('!https://app.example.com/?page=logout', { error: true }); // would deny the whole host
rule('!https://app.example.com/#/logout', { error: true });
rule('!10.0.0.0/24', { error: true });                       // a range, not the path /24
rule('app.example.com/logout within example.com', { error: true });

/* ================================================================= one path, one spelling */

path('', '/');
path('/', '/');
path('/logout', '/logout');
path('/logout/', '/logout');
path('//logout', '/logout');
path('/./a//b/../logout', '/a/logout');
path('/../../logout', '/logout');
path('/%6Cogout', '/logout');
path('/%6cog%6Fut', '/logout');
path('/%256Cogout', '/logout');
path('/%25252525256Cogout', '/logout');
path('/%%36cogout', '/logout');
path('/a%2F..%2Flogout', '/logout');
path('/a/%2e%2e/logout', '/logout');
path('/a/..;/logout', '/logout');
path('/logout;jsessionid=1', '/logout');
path('/logout%3Bx', '/logout');
path('/a\\logout', '/a/logout');
path('/100%25', '/100%');
path('/100%', '/100%');
path('/a b', '/a%20b');
path('/a%20b', '/a%20b');
path('/what%3f%23', '/what%3F%23');
path('/caf\u00e9', '/caf%C3%A9');
path('/caf%c3%a9', '/caf%C3%A9');
path('/Logout', '/Logout');

/* ================================================================= paths */

const target = { boundary: ['example.com'] };
for (const spelling of ['/logout', '/logout/', '/logout?next=/', '/logout/all', '//logout', '/%6Cogout',
  '/a/../logout', '/logout;x=1', '/LogOut', '/a%2F..%2Flogout']) {
  verdict(['!app.example.com/logout'], 'https://app.example.com' + spelling, false, 'rule_deny', target);
  verdict(['!/logout'], 'http://other.example.com:8080' + spelling, false, 'rule_deny', target);
}
verdict(['!app.example.com/logout'], 'https://app.example.com/', true, 'target_boundary', target);
verdict(['!app.example.com/logout'], 'https://app.example.com/logouts', true, 'target_boundary', target);
verdict(['!app.example.com/logout'], 'https://api.example.com/logout', true, 'target_boundary', target);
verdict(['!https://app.example.com/logout'], 'http://app.example.com/logout', false, 'rule_deny', target);
// A question about the host alone is not a question about the path.
verdict(['!app.example.com/logout'], 'app.example.com', true, 'target_boundary', target);
// Deny beats allow, on a path as on a host.
verdict(['app.example.com', '!app.example.com/logout'], 'https://app.example.com/logout', false, 'rule_deny');
verdict(['app.example.com/shop', '!app.example.com'], 'https://app.example.com/shop', false, 'rule_deny');
// An allow with a path opens that path and nothing else, not even for a question about the host.
verdict(['app.example.com/shop'], 'https://app.example.com/shop/1', true, 'rule_allow', target);
verdict(['app.example.com/shop'], 'https://app.example.com/', false, 'default_deny', target);
verdict(['app.example.com/shop'], 'https://app.example.com/shopping', false, 'default_deny', target);
verdict(['app.example.com/shop'], 'https://app.example.com/Shop', false, 'default_deny', target);
verdict(['app.example.com/shop'], 'https://app.example.com/shop/../admin', false, 'default_deny', target);
verdict(['app.example.com/shop'], 'https://app.example.com/shop/..;/admin', false, 'default_deny', target);
verdict(['app.example.com/shop'], 'app.example.com', false, 'default_deny', target);

/* ================================================================= the target's own boundary */

// Only deny rules: the target keeps what it had, less what is denied.
verdict(['!cdn.example.com'], 'https://app.example.com/', true, 'target_boundary', target);
verdict(['!cdn.example.com'], 'https://cdn.example.com/', false, 'rule_deny', target);
verdict(['!cdn.example.com'], 'https://other.test/', false, 'default_deny', target);
verdict(['@idp.test'], 'https://app.example.com/', true, 'target_boundary', target);
verdict(['@idp.test'], 'https://idp.test/', false, 'rule_auth', { ...target, expectAuth: true });
// An allow rule takes the boundary's place.
verdict(['=api.example.com'], 'https://app.example.com/', false, 'default_deny', target);
verdict(['=api.partner.test'], 'https://api.partner.test/', true, 'rule_allow', target);

/* ================================================================= rules of a parent target */

verdict([], 'https://cdn.example.com/', false, 'rule_deny', { ...target, parentRules: ['!cdn.example.com'] });
verdict(['cdn.example.com'], 'https://cdn.example.com/', false, 'rule_deny', { ...target, parentRules: ['!cdn.example.com'] });
verdict([], 'https://app.example.com/', true, 'target_boundary', { ...target, parentRules: ['!cdn.example.com'] });
// When the parent has allow rules, they have to agree as well.
verdict([], 'https://app.example.com/', true, 'target_boundary', { ...target, parentRules: ['example.com'] });
verdict([], 'https://app.example.com/', false, 'default_deny', { ...target, parentRules: ['=api.example.com'] });
verdict(['app.example.com'], 'https://app.example.com/', false, 'default_deny', { ...target, parentRules: ['=api.example.com'] });
verdict(['app.example.com'], 'https://app.example.com/', true, 'rule_allow', { ...target, parentRules: ['example.com'] });
// They do not open anything the target itself does not cover.
verdict([], 'https://partner.test/', false, 'default_deny', { ...target, parentRules: ['partner.test'] });

/* ================================================================= INV-1: deny beats allow */

// Order must not matter, at any breadth. These are the same two rules in both orders.
verdict(['example.com', '!cdn.example.com'], 'https://cdn.example.com/', false, 'rule_deny');
verdict(['!cdn.example.com', 'example.com'], 'https://cdn.example.com/', false, 'rule_deny');
verdict(['example.com', '!cdn.example.com'], 'https://eu.cdn.example.com/', false, 'rule_deny');
verdict(['example.com', '!cdn.example.com'], 'https://api.example.com/', true, 'rule_allow');

// A narrow deny beats the widest possible allow.
verdict(['~jivo', '!=analytics.jivosite.com'], 'https://analytics.jivosite.com/', false, 'rule_deny');
verdict(['~jivo', '!=analytics.jivosite.com'], 'https://api.jivosite.com/', true, 'rule_allow');

/* ================================================================= INV-2: lookalikes */

// The suffix-match bug this whole model exists to prevent.
verdict(['example.com'], 'https://notexample.com/', false, 'default_deny');
verdict(['example.com'], 'https://example.com.evil.test/', false, 'default_deny');
verdict(['example.com'], 'https://xexample.com/', false, 'default_deny');
verdict(['*.example.com'], 'https://notexample.com/', false, 'default_deny');
verdict(['=api.example.com'], 'https://api.example.com.evil.test/', false, 'default_deny');
verdict(['=api.example.com'], 'https://notapi.example.com/', false, 'default_deny');

// A regex is always a full match, so there is no way to write an unanchored pattern that a
// suffixed lookalike could satisfy.
verdict(['re:prod-[0-9]{1,3}\\.acme\\.io'], 'https://prod-7.acme.io/', true, 'rule_allow');
verdict(['re:prod-[0-9]{1,3}\\.acme\\.io'], 'https://prod-7.acme.io.evil.test/', false, 'default_deny');
verdict(['re:prod-[0-9]{1,3}\\.acme\\.io'], 'https://x.prod-7.acme.io/', false, 'default_deny');

// `contains` genuinely does match a lookalike. Asserted so the behaviour is documented rather than
// discovered: this is why the rule is classified wide and why `within` exists.
verdict(['~jivo'], 'https://myjivo-clone.attacker.test/', true, 'rule_allow');
verdict(['~jivo within acme.io'], 'https://myjivo-clone.attacker.test/', false, 'default_deny');
verdict(['~jivo within acme.io'], 'https://jivo-widget.acme.io/', true, 'rule_allow');

/* ================================================================= the * semantics */

// *.example.com is subdomains-only. The apex is excluded, matching DNS and TLS wildcards.
verdict(['*.example.com'], 'https://example.com/', false, 'default_deny');
verdict(['*.example.com'], 'https://api.example.com/', true, 'rule_allow');
verdict(['*.example.com'], 'https://eu.api.example.com/', true, 'rule_allow');

// A bare host keeps its old meaning: apex included.
verdict(['example.com'], 'https://example.com/', true, 'rule_allow');
verdict(['example.com'], 'https://api.example.com/', true, 'rule_allow');

/* ================================================================= INV-3: default deny */

verdict([], 'https://anything.test/', false, 'default_deny');
verdict(['example.com'], 'https://exämple.com/', false, 'unnormalisable');
verdict(['example.com'], '', false, 'unnormalisable');

// admitObserved admits only what this target's own crawl already recorded.
verdict(['example.com'], 'https://seen.other.test/', true, 'observed',
  { admitObserved: true, observed: new Set(['seen.other.test:443']) });
verdict(['example.com'], 'https://unseen.other.test/', false, 'default_deny',
  { admitObserved: true, observed: new Set(['seen.other.test:443']) });
// A deny still beats an observed admission.
verdict(['!seen.other.test'], 'https://seen.other.test/', false, 'rule_deny',
  { admitObserved: true, observed: new Set(['seen.other.test:443']) });

/* ================================================================= INV-5: ports */

verdict(['=app.example.com:8443'], 'https://app.example.com:8443/', true, 'rule_allow');
verdict(['=app.example.com:8443'], 'https://app.example.com/', false, 'default_deny');       // 443
verdict(['=app.example.com:8443'], 'http://app.example.com/', false, 'default_deny');        // 80
verdict(['=app.example.com:8443'], 'https://app.example.com:8080/', false, 'default_deny');
// An unknown port satisfies no port constraint, in either direction.
verdict(['=app.example.com:8443'], 'app.example.com', false, 'default_deny');
verdict(['example.com', '!=app.example.com:9444'], 'app.example.com', true, 'rule_allow');
verdict(['example.com', '!=app.example.com:9444'], 'https://app.example.com:9444/', false, 'rule_deny');

/* ================================================================= INV-6: addresses vs names */

verdict(['=10.0.0.18'], 'http://10.0.0.18:8891/', true, 'rule_allow');
verdict(['=10.0.0.18'], 'http://10.0.0.180/', false, 'default_deny');
verdict(['=10.0.0.18'], 'https://host-10.0.0.18.example.com/', false, 'default_deny');
// A name rule never matches an address, and label arithmetic is never applied to one.
verdict(['example.com'], 'http://10.0.0.18/', false, 'default_deny');
verdict(['~0.18'], 'http://10.0.0.18/', false, 'default_deny');
// An IPv6 rule must bracket its address, exactly as a URL does. Unbracketed, the ':' is
// ambiguous against host:port and the parser refuses rather than guessing which was meant.
verdict(['=[2001:db8::5]'], 'https://[2001:0db8::0005]/', true, 'rule_allow');
verdict(['=[2001:db8::5]:9443'], 'https://[2001:db8::5]:9443/', true, 'rule_allow');
verdict(['=[2001:db8::5]:9443'], 'https://[2001:db8::5]/', false, 'default_deny');
rule('=2001:db8::5', { error: true });

/* ================================================================= INV-8: the auth effect */

// An auth rule records a host for refresh but never scans it: out of scope for every scanner
// (allowed:false) yet marked an auth host (auth:true, reason rule_auth).
verdict(['app.example.com', '@cognito-idp.us-east-1.amazonaws.com'], 'https://cognito-idp.us-east-1.amazonaws.com/', false, 'rule_auth', { expectAuth: true });
verdict(['@cognito-idp.us-east-1.amazonaws.com'], 'https://x.cognito-idp.us-east-1.amazonaws.com/', false, 'rule_auth', { expectAuth: true });
verdict(['@*.okta.com'], 'https://login.okta.com/', false, 'rule_auth', { expectAuth: true });
verdict(['@*.okta.com'], 'https://okta.com/', false, 'default_deny');          // subdomains-only, not the apex
verdict(['@=authx.staging-v2.northwind.example'], 'https://authx.staging-v2.northwind.example/', false, 'rule_auth', { expectAuth: true });

// Deny beats auth: an explicit "never here" is stronger than "record for refresh", so the host is
// neither scanned nor auth-reachable.
verdict(['@cognito-idp.us-east-1.amazonaws.com', '!cognito-idp.us-east-1.amazonaws.com'], 'https://cognito-idp.us-east-1.amazonaws.com/', false, 'rule_deny');

// Allow and auth together: a first-party SSO host that is both scanned and refreshed through is
// allowed AND auth at once.
verdict(['@idp.example.com', 'idp.example.com'], 'https://idp.example.com/', true, 'rule_allow', { expectAuth: true });

// An auth rule does not admit a host it does not match.
verdict(['@cognito-idp.us-east-1.amazonaws.com'], 'https://app.example.com/', false, 'default_deny');

// auth + observed: the host was seen by the crawl so it is admitted for scan as observed, and it is
// also an auth host.
verdict(['@idp.example.com'], 'https://idp.example.com/', true, 'observed', { admitObserved: true, observed: new Set(['idp.example.com:443']), expectAuth: true });

/* ================================================================= INV-7: regex guards */

check('hasNestedQuantifier flat', hasNestedQuantifier('[a-z]+\\.example\\.com'), false);
check('hasNestedQuantifier nested', hasNestedQuantifier('(?:[a-z0-9-]{1,15}){1,15}'), true);
check('hasNestedQuantifier nested +', hasNestedQuantifier('([a-z]+)+'), true);
check('hasNestedQuantifier group unquantified', hasNestedQuantifier('(?:[a-z]+)\\.io'), false);
check('hasNestedQuantifier in class', hasNestedQuantifier('[+*{]+'), false);
check('regex repeat cap', validateRegex('[a-z]{1,200}\\.io') !== '', true);

/* ================================================================= display */

check('render subtree', renderRule(parseRule('example.com')),
  'Allow example.com and every subdomain of it');
check('render subdomains', renderRule(parseRule('*.partner-cdn.net')),
  'Allow every subdomain of partner-cdn.net, but not partner-cdn.net itself');
check('render host', renderRule(parseRule('=api.example.com')),
  'Allow api.example.com exactly, not its subdomains');
check('render deny', renderRule(parseRule('!cdn.acme.io')),
  'DENY cdn.acme.io and every subdomain of it');
check('render contains bounded', renderRule(parseRule('~tracking within acme.io')),
  'DENY'.slice(0, 0) + 'Allow any host under acme.io whose name contains "tracking"');
check('render path', renderRule(parseRule('!=app.example.com/logout')),
  'DENY /logout and everything below it on app.example.com exactly, not its subdomains');
check('render path on every host', renderRule(parseRule('!/logout')),
  'DENY /logout and everything below it on every host of this target');
check('render port', renderRule(parseRule('=10.0.0.18:8443')),
  'Allow 10.0.0.18 exactly, not its subdomains on port 8443 only');

// Canonical text must round-trip through the parser unchanged, or the stored form and the typed
// form drift and the UI shows something the engine did not agree to.
for (const typed of ['example.com', '*.example.com', '=api.example.com', '=app.example.com:8443',
                     '~jivo', '~jivo within acme.io', '!cdn.example.com', '!=cdn.example.com',
                     '!*.cdn.example.com', 're:prod-[0-9]+\\.acme\\.io', '!/logout',
                     '!https://app.example.com/a%20b/', '=app.example.com:8443/shop', '*.example.com/shop']) {
  const once = parseRule(typed);
  const text = canonicalText(once);
  const twice = parseRule(text);
  check(`canonical round-trip ${typed}`, canonicalText(twice), text);
}

check('reciprocal subtree', reciprocalSuggestion(parseRule('partner-cdn.net')).text, '*.partner-cdn.net');
check('reciprocal subdomains', reciprocalSuggestion(parseRule('*.partner-cdn.net')).text, 'partner-cdn.net');
check('reciprocal host', reciprocalSuggestion(parseRule('=api.example.com')).text, 'api.example.com');

/* ================================================================= emit + report */

if (process.argv.includes('--emit')) {
  const dir = join(here, '..', 'scope');
  mkdirSync(dir, { recursive: true });
  const file = join(dir, 'vectors.json');
  writeFileSync(file, JSON.stringify(vectors, null, 2) + '\n', 'utf8');
  console.log(`wrote ${file}: ${vectors.authorities.length} authorities, `
    + `${vectors.rules.length} rules, ${vectors.decisions.length} decisions`);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) {
  console.log('\nFAILURES:\n' + failures.join('\n\n'));
  process.exit(1);
}
