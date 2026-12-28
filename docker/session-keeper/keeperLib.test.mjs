// Unit tests for the keeper's pure helpers. Run: node keeperLib.test.mjs
// The egress match is scope-safety-critical, so it is tested hardest: a bug here sends the operator's
// session somewhere it should not go.

import assert from 'assert';
import {
  hostMatches, hostOf, toPuppeteerCookie, accessTokenFromBody, stripBearer, validateLoginConfig,
  buildLoginPlan, loginUrlAllowed, reloadIntervalMs, setCookieLine, needsReseed, isLoginURL, isAppHost,
  judgeReload, loginAllowedAt, MAX_LOGINS_PER_HOUR, deniedByScope, cookieAllowed, onOwnDomain,
  getsProgramHeader, blockedNote,
} from './keeperLib.mjs';

let pass = 0;
const ok = (label, cond) => { assert.ok(cond, label); pass++; };

// --- egress allowlist match ---
const allow = ['app.staging-v2.northwind.example', '*.northwind.example', 'cognito-idp.us-east-1.amazonaws.com'];
ok('exact in-scope host allowed', hostMatches('app.staging-v2.northwind.example', allow));
ok('a "*." entry allows what is below the name', hostMatches('x.northwind.example', allow) && hostMatches('a.b.northwind.example', allow));
ok('and not the name itself', !hostMatches('northwind.example', allow));
ok('exact auth host allowed', hostMatches('cognito-idp.us-east-1.amazonaws.com', allow));
ok('a single host allows nothing below it', !hostMatches('x.cognito-idp.us-east-1.amazonaws.com', allow));
ok('an entry without a name allows nothing', !hostMatches('a.test', ['*', '*.', '']));
ok('unrelated host REFUSED', !hostMatches('evil.example.com', allow));
ok('label-boundary: notnorthwind.example is NOT inside northwind.example', !hostMatches('notnorthwind.example', allow));
ok('a lookalike suffix is refused', !hostMatches('northwind.example.evil.com', allow));
ok('empty allowlist refuses everything (fail closed)', !hostMatches('app.staging-v2.northwind.example', []));
ok('empty host refused', !hostMatches('', allow));
ok('case-insensitive match', hostMatches('APP.Staging-v2.northwind.example', allow));

// --- deny rules, as the server writes them for !/logout and !cdn.example.com ---
const deny = String.raw`(?i)^[a-z]+://(?:[^/?#@]*@)?(?:(?:[^/?#:]+|\[[0-9a-f:.]+\])(?::[0-9]+)?/+logout(?:[/?#;]|$)|cdn\.example\.com(?::[0-9]+)?(?:[/?#]|$))`;
ok('a denied path is shut out on an allowed host', deniedByScope('https://app.example.com/Logout?x=1', deny));
ok('a denied host is shut out below an allowed domain', deniedByScope('https://cdn.example.com/a.js', deny));
ok('the rest of the host stays open', !deniedByScope('https://app.example.com/logouts', deny));
ok('no rule shuts nothing out', !deniedByScope('https://app.example.com/logout', '') && !deniedByScope('https://app.example.com/', undefined));
ok('a rule that cannot be read shuts everything out', deniedByScope('https://app.example.com/', '(?i)('));

// --- hostOf ---
ok('hostOf parses a url', hostOf('https://app.example.com/x?y=1') === 'app.example.com');
ok('hostOf on junk is empty', hostOf('not a url') === '');

// --- stripBearer ---
ok('stripBearer pulls the token', stripBearer('Bearer abc.def.ghi') === 'abc.def.ghi');
ok('stripBearer is case-insensitive', stripBearer('bearer xyz') === 'xyz');
ok('stripBearer ignores a non-bearer', stripBearer('Basic abc') === '');
ok('stripBearer on empty is empty', stripBearer('') === '');

// --- accessTokenFromBody ---
ok('accessTokenFromBody reads a token response', accessTokenFromBody('{"access_token":"T","expires_in":900}') === 'T');
ok('accessTokenFromBody on a non-token body is empty', accessTokenFromBody('{"foo":"bar"}') === '');
ok('accessTokenFromBody on non-json is empty', accessTokenFromBody('<html>') === '');

// --- toPuppeteerCookie ---
const c1 = toPuppeteerCookie({ name: 'sid', value: 'v', domain: '.example.com', path: '/', secure: true, httpOnly: true, sameSite: 'None' }, 'https://app.example.com');
ok('cookie keeps name/value/path', c1.name === 'sid' && c1.value === 'v' && c1.path === '/');
ok('a domain cookie keeps its dot, so subdomains get it', c1.domain === '.example.com' && c1.url === undefined);
ok('secure + httpOnly carried', c1.secure === true && c1.httpOnly === true);
ok('sameSite normalised to Chromium casing', c1.sameSite === 'None');
const c2 = toPuppeteerCookie({ name: 'a', value: 'b', sameSite: 'weird' }, 'https://app.example.com');
ok('domainless cookie gets a url fallback', c2.url === 'https://app.example.com/' && c2.domain === undefined);
const c3 = toPuppeteerCookie({ name: 'a', value: 'b', domain: 'idp.example.com' }, 'http://app.example.com:8080/x');
ok('a host-only cookie stays on its own host', c3.url === 'http://idp.example.com/' && c3.domain === undefined);
const c4 = toPuppeteerCookie({ name: '__Host-a', value: 'b', domain: 'app.example.com', secure: true }, 'http://app.example.com');
ok('a Secure cookie gets an https url', c4.url === 'https://app.example.com/');
ok('unrecognised sameSite omitted', c2.sameSite === undefined);

// --- login config validation (the sequence interpreter, no network) ---
const goodLogin = {
  login_url: 'https://app.staging-v2.northwind.example/login',
  steps: [
    { selector: '#username', action: 'type', value_ref: 'username' },
    { selector: '#password', action: 'type', value_ref: 'password' },
    { selector: '#remember', action: 'click' },
    { selector: 'button[type=submit]', action: 'submit' },
  ],
  success: { kind: 'bearer' },
  username: 'u', password: 'p',
};
ok('a complete login config validates', validateLoginConfig(goodLogin).ok);
ok('a login config with no url is rejected', !validateLoginConfig({ ...goodLogin, login_url: '' }).ok);
ok('a login config with no steps is rejected', !validateLoginConfig({ ...goodLogin, steps: [] }).ok);
ok('a type step with no value_ref is rejected',
  !validateLoginConfig({ ...goodLogin, steps: [{ selector: '#u', action: 'type' }] }).ok);
ok('a literal type step with no literal is rejected',
  !validateLoginConfig({ ...goodLogin, steps: [{ selector: '#u', action: 'type', value_ref: 'literal' }] }).ok);
ok('an unknown action is rejected',
  !validateLoginConfig({ ...goodLogin, steps: [{ selector: '#u', action: 'frobnicate' }] }).ok);
ok('a type step with no selector is rejected',
  !validateLoginConfig({ ...goodLogin, steps: [{ action: 'type', value_ref: 'username' }] }).ok);
ok('a url success probe with no value is rejected',
  !validateLoginConfig({ ...goodLogin, success: { kind: 'url' } }).ok);
ok('a bearer success probe needs no value', validateLoginConfig({ ...goodLogin, success: { kind: 'bearer' } }).ok);
ok('an unknown success probe kind is rejected',
  !validateLoginConfig({ ...goodLogin, success: { kind: 'telepathy' } }).ok);

// --- the fill-sequence interpreter resolves creds and never exposes the password in a label ---
const plan = buildLoginPlan(goodLogin, { username: 'alice', password: 's3cr3t-pw' });
ok('plan has one instruction per step', plan.length === goodLogin.steps.length);
ok('username step resolves to the stored username', plan[0].value === 'alice');
ok('password step resolves to the stored password', plan[1].value === 's3cr3t-pw');
ok('the password step is marked secret', plan[1].secret === true);
ok('a non-password step is not marked secret', plan[0].secret === false);
ok('NO plan label contains the password value', plan.every((i) => !String(i.label).includes('s3cr3t-pw')));
ok('a literal step resolves to its literal, not a credential',
  buildLoginPlan({ steps: [{ selector: '#x', action: 'type', value_ref: 'literal', literal: 'LIT' }] },
    { username: 'a', password: 'b' })[0].value === 'LIT');
ok('a missing credential resolves to empty, never undefined',
  buildLoginPlan({ steps: [{ selector: '#u', action: 'type', value_ref: 'username' }] }, {})[0].value === '');

// --- login_url egress is fail-closed, reusing the same allowlist match ---
ok('login_url on an allowed in-scope host passes', loginUrlAllowed(goodLogin, allow));
ok('login_url on an allowed auth host passes',
  loginUrlAllowed({ login_url: 'https://cognito-idp.us-east-1.amazonaws.com/' }, allow));
ok('login_url on an off-scope host is REFUSED', !loginUrlAllowed({ login_url: 'https://evil.example.com/login' }, allow));
ok('login_url against an empty allowlist is refused (fail closed)', !loginUrlAllowed(goodLogin, []));
ok('a junk login_url is refused', !loginUrlAllowed({ login_url: 'not a url' }, allow));

// --- reload interval ---
for (const cadence of [120, 600, 3600]) {
  const spread = Array.from({ length: 500 }, (_, i) => reloadIntervalMs(`keeper-${i}`, cadence));
  ok(`a ${cadence} s keeper reloads within 5% of its cadence`,
    spread.every((ms) => ms >= cadence * 1000 && ms <= cadence * 1050));
}

// --- harvested cookies keep their scope ---
const line = setCookieLine({ name: 'sid', value: 'v', domain: '.example.com', path: '/app', expires: 1893456000, secure: true, httpOnly: true, sameSite: 'Lax' });
ok('a domain cookie is written with its domain, path and flags',
  line === 'Set-Cookie: sid=v; Path=/app; Domain=example.com; Expires=Tue, 01 Jan 2030 00:00:00 GMT; Secure; HttpOnly; SameSite=Lax');
ok('a host-only session cookie is written without a domain or an expiry',
  setCookieLine({ name: 'sid', value: 'v', domain: 'app.example.com', path: '/', expires: -1 }) === 'Set-Cookie: sid=v; Path=/');

// --- when a running browser is thrown away ---
const pasted = { name: 'sid', value: 'v1', domain: 'app.example.com' };
const mine = { name: 'sid', value: 'v2', domain: 'app.example.com', harvested: true };
const app = (...cookies) => ({ target_url: 'https://app.example.com', cookies });
ok('nothing changed', !needsReseed(app(pasted), app(pasted)));
ok('its own login does not restart the keeper', !needsReseed(app(pasted), app(mine)));
ok('its own login does not restart it when other pasted cookies drop out',
  !needsReseed(app(pasted, { name: 'lang', value: 'en', domain: 'app.example.com' }), app(mine)));
ok('a rotated harvest does not restart it', !needsReseed(app(mine), app({ ...mine, value: 'v3' })));
ok('a newly pasted session does', needsReseed(app(mine), app(mine, { ...pasted, value: 'v9' })));
ok('a removed pasted cookie does', needsReseed(app(pasted, { name: 'b', value: '1' }), app(pasted)));
ok('another target does', needsReseed(app(pasted), { ...app(pasted), target_url: 'https://b.example.com' }));

// --- login page and app host ---
ok('the configured login URL is a login page', isLoginURL('https://app.example.com/start/?x=1', 'https://app.example.com/start', 'https://app.example.com/me'));
ok('a /login path is a login page', isLoginURL('https://app.example.com/login?next=/me', '', 'https://app.example.com/me'));
ok('a hash route is a login page', isLoginURL('https://app.example.com/#/sign-in', '', 'https://app.example.com/'));
ok('a normal page is not', !isLoginURL('https://app.example.com/catalogin/loginhistory', '', 'https://app.example.com/me'));
ok('a login form on the page the keeper loads is not told by its address',
  !isLoginURL('https://app.example.com/', 'https://app.example.com/', 'https://app.example.com/'));
const desired = {
  target_url: 'https://app.example.com', in_scope_hosts: ['app.example.com', 'shop.example.com', 'login.example.com'],
  page_hosts: ['*.example.com', 'example.com'], auth_hosts: ['login.example.com', 'login.other.test'],
};
ok('the app host', isAppHost('api.example.com', desired) && !isAppHost('login.example.com', desired) && !isAppHost('', desired));

// --- the target's own domain, which the page needs and nothing scans ---
ok('a bearer sent to the API next to the target is the app\'s own', onOwnDomain('api.example.com', desired));
ok('one sent to a login service on another domain is not', !onOwnDomain('login.other.test', desired));
ok('the program header goes to what the target scans', getsProgramHeader('app.example.com', desired) && getsProgramHeader('shop.example.com', desired));
ok('and not to the rest of its domain or a login host',
  !['api.example.com', 'example.com', 'login.example.com', 'login.other.test'].some((h) => getsProgramHeader(h, desired)));

// --- cookies of a parent domain ---
const single = ['app.example.com', 'login.other.test'];
ok('a cookie for the whole domain belongs to the allowed host below it', cookieAllowed('.example.com', single) && cookieAllowed('.other.test', single));
ok('so does one for the host itself', cookieAllowed('.app.example.com', single) && cookieAllowed('app.example.com', single));
ok('a cookie that never reaches an allowed host does not',
  !['example.com', 'api.example.com', '.api.example.com', '.ample.com', '.example.org', '.', ''].some((d) => cookieAllowed(d, single)));
ok('a "*." entry covers the cookies below it', ['.example.com', 'api.example.com', '.api.example.com'].every((d) => cookieAllowed(d, ['*.example.com'])));

// --- a page the keeper may not open ---
ok('the status names the host and what to do', /did not open login\.other\.test,.*mark the host for signing in/.test(blockedNote(new Set(['login.other.test']))));
ok('nothing blocked, nothing said', blockedNote(new Set()) === '' && blockedNote([]) === '');

// --- is the session alive ---
const page = { httpStatus: 200, onAppHost: true };
const verdict = (seen) => judgeReload({ ...page, ...seen }).state;
ok('a cookie app that shows its page is live', verdict({}) === 'live');
ok('and stays live without ever sending a bearer', verdict({ missedBearers: 9 }) === 'live');
ok('the login page is never live, not even with a bearer', verdict({ onLoginURL: true, sawBearer: true }) === 'dead');
ok('a login form on the page itself is dead', verdict({ passwordField: true }) === 'dead');
ok('a settings page with a password field is live when the probe passes', verdict({ passwordField: true, probePassed: true }) === 'live');
ok('landing outside the app is dead', verdict({ onAppHost: false }) === 'dead');
ok('401 is dead', verdict({ httpStatus: 401 }) === 'dead');
ok('an error status is never live', [403, 404, 500, 502].every((n) => verdict({ httpStatus: n, sawBearer: true, probePassed: true }) === 'error'));
ok('a blocked address says so', /blocked this address/.test(judgeReload({ ...page, httpStatus: 403, blocked: true }).detail));
ok('a bearer app without a bearer is not confirmed', verdict({ usesBearer: true, missedBearers: 1 }) === 'waiting');
ok('and is dead after two reloads', verdict({ usesBearer: true, missedBearers: 2 }) === 'dead');
ok('a bearer app with a bearer is live', verdict({ usesBearer: true, sawBearer: true }) === 'live');

// --- logins per hour, successful ones included ---
const now = 10 * 3600 * 1000;
const minutesAgo = (...m) => m.map((n) => now - n * 60 * 1000);
ok('a login may run while under the cap', loginAllowedAt(minutesAgo(5, 10, 15), now) === 0 && loginAllowedAt(undefined, now) === 0);
ok('the cap counts every login of the last hour', loginAllowedAt(minutesAgo(50, 30, 20, 10), now) === now + 10 * 60 * 1000);
ok('older logins do not count', loginAllowedAt(minutesAgo(61, 30, 20, 10), now) === 0);
ok('the cap is a handful', MAX_LOGINS_PER_HOUR <= 6);

console.log(`${pass} passed, 0 failed`);
