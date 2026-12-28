const test = require('node:test');
const assert = require('node:assert/strict');

// The tools that change what other tools may contact. The API is replaced: it answers the way the server
// answers an assistant, which is with 428 until the call names what the user agreed to.
const sent = [];
let api = {};
async function call(method, path, body) {
  sent.push({ method, path, body: body && JSON.parse(JSON.stringify(body)) });
  const answer = api[`${method} ${path.split('?')[0]}`];
  if (typeof answer === 'function') return answer(body, path);
  if (answer === undefined) throw new Error(`API ${method} ${path} failed (404): No such rule`);
  return structuredClone(answer);
}
const apiPath = require.resolve('../src/api');
require.cache[apiPath] = {
  id: apiPath, filename: apiPath, loaded: true,
  exports: {
    apiGet: (p) => call('GET', p), apiPost: (p, b) => call('POST', p, b), apiPut: (p, b) => call('PUT', p, b),
    apiPatch: (p, b) => call('PATCH', p, b), apiDelete: (p) => call('DELETE', p), getAuthHeaders: () => ({}),
  },
};

const { manageManualCrawl, manageManualCrawlSchema, captureManualCrawlSchema } = require('../src/tools/manualcrawl');
const { manageScopeRules, manageScopeRulesSchema } = require('../src/tools/scoperules');
const { addTarget, addTargetSchema } = require('../src/tools/scope');
const { consolidateEndpoints } = require('../src/tools/endpoints');
const { isSafeApiPath, checkToolCapability } = require('../src/security');

const target_id = '11111111-1111-4111-8111-111111111111';
const rule_id = '22222222-2222-4222-8222-222222222222';
const HOSTS = `/manual-crawl/hosts/${target_id}`;

const mustAsk = (path, field, value) => () => {
  throw new Error(`API POST ${path} failed (428): ${JSON.stringify({
    error: 'ask_the_user', message: 'This lets tools send requests to it. Nothing has been changed.', confirm: { [field]: value },
  })}`);
};
const asksTheUser = (answer, retryWith) => {
  assert.equal(answer.changed, false);
  assert.equal(answer.needs_confirmation, true);
  assert.match(answer.what_to_do, /Nothing was changed.*ask the user.*yes.*same call.*retry_with.*page.*file.*scan result/is);
  assert.deepEqual(answer.retry_with, retryWith);
};

test.beforeEach(() => { sent.length = 0; api = {}; });

test('a host is never allowed by leaving something out', async () => {
  const nothing = await manageManualCrawl({ action: 'set_host_scope', target_id, hosts: ['api.example.com'] });
  assert.match(nothing.error, /Nothing was changed.*in_scope, auth_host or clear/);
  const both = await manageManualCrawl({ action: 'set_host_scope', target_id, hosts: ['api.example.com'], clear: true, in_scope: false });
  assert.match(both.error, /Nothing was changed/);
  assert.equal(sent.length, 0);

  api[`POST ${HOSTS}`] = { updated: 1, hosts: [] };
  for (const [params, body] of [
    [{ in_scope: false }, { in_scope: false }],
    [{ auth_host: true, auth_reason: 'single sign-on' }, { auth_host: true, auth_reason: 'single sign-on' }],
    [{ auth_host: true, in_scope: false }, { auth_host: true, in_scope: false }],
    [{ clear: true }, { clear: true }],
    [{ in_scope: true, confirm_hosts: ['api.example.com'] }, { in_scope: true, confirm_hosts: ['api.example.com'] }],
  ]) {
    await manageManualCrawl({ action: 'set_host_scope', target_id, hosts: ['api.example.com'], ...params });
    assert.deepEqual(sent.pop().body, { hosts: ['api.example.com'], ...body });
  }
});

test('opening a host or the whole domain asks the user first and changes nothing', async () => {
  api[`POST ${HOSTS}`] = mustAsk(HOSTS, 'confirm_hosts', ['api.example.com']);
  asksTheUser(await manageManualCrawl({ action: 'set_host_scope', target_id, hosts: ['api.example.com'], in_scope: true }),
    { confirm_hosts: ['api.example.com'] });

  api['POST /scopetarget/add'] = mustAsk('/scopetarget/add', 'confirm_whole_domain', 'example.com');
  asksTheUser(await addTarget({ type: 'URL', scope_target: 'https://app.example.com', whole_domain: true }),
    { confirm_whole_domain: 'example.com' });

  const wholeDomain = `/scope-rules/${target_id}/whole-domain`;
  api[`PUT ${wholeDomain}`] = mustAsk(wholeDomain, 'confirm_whole_domain', 'example.com');
  asksTheUser(await manageScopeRules({ action: 'set_whole_domain', target_id, whole_domain: true }),
    { confirm_whole_domain: 'example.com' });

  api[`PUT ${wholeDomain}`] = { boundary: '*.example.com', target_boundary: { whole_domain: true } };
  const on = await manageScopeRules({ action: 'set_whole_domain', target_id, whole_domain: true, confirm_whole_domain: 'example.com' });
  assert.deepEqual(sent.pop().body, { whole_domain: true, confirm_whole_domain: 'example.com' });
  assert.equal(on.covers, '*.example.com');
  assert.match((await manageScopeRules({ action: 'set_whole_domain', target_id })).error, /whole_domain/);
});

test('add_target sends the whole domain only when it was asked for', async () => {
  api['POST /scopetarget/add'] = { id: 'x' };
  await addTarget({ type: 'URL', scope_target: 'https://app.example.com' });
  assert.deepEqual(sent.pop().body, { type: 'URL', scope_target: 'https://app.example.com', mode: 'Passive' });
  api['POST /scopetarget/add'] = () => { throw new Error('API POST /scopetarget/add failed (409): already there'); };
  await assert.rejects(addTarget({ type: 'URL', scope_target: 'https://app.example.com' }), /already there/);
});

test('a scope rule names its text, and removing one can need the yes too', async () => {
  const refuse = (text) => () => {
    throw new Error(`API POST /scope-rules failed (428): "${text}" opens addresses. To save it anyway, confirm by sending confirm_wide exactly as ${JSON.stringify(text)}, or bound it.`);
  };
  // The server quotes the rule, so the backslashes of a regex arrive doubled and have to be undone.
  const regex = 're:prod-[0-9]+\\.example\\.com';
  api['POST /scope-rules'] = refuse(regex);
  asksTheUser(await manageScopeRules({ action: 'add', target_id, typed: regex }), { confirm_wide: regex });
  api['POST /scope-rules'] = refuse('~example');
  assert.equal((await manageScopeRules({ action: 'add', target_id, typed: '~example' })).safer_alternative, '~example within <domain>');

  const one = `/scope-rules/${rule_id}`;
  const deny = '!example.com/admin?a=b&c';
  api[`DELETE ${one}`] = (_body, path) => {
    if (!path.includes('?')) return refuse(deny)();
    assert.equal(new URL(path, 'http://api.test').searchParams.get('confirm_wide'), deny);
    assert.ok(isSafeApiPath(path));
    return { status: 'deleted' };
  };
  const ask = await manageScopeRules({ action: 'remove', rule_id });
  asksTheUser(ask, { confirm_wide: deny });
  assert.deepEqual(await manageScopeRules({ action: 'remove', rule_id, ...ask.retry_with }), { removed: true, id: rule_id });

  api[`PATCH ${one}`] = refuse(deny);
  asksTheUser(await manageScopeRules({ action: 'disable', rule_id }), { confirm_wide: deny });
  delete api[`DELETE ${one}`];
  const gone = await manageScopeRules({ action: 'remove', rule_id });
  assert.deepEqual([gone.changed, gone.http_status, gone.error], [false, 404, 'No such rule']);
});

test('waiting hosts are named for the user, third parties are not', async () => {
  const hosts = [
    { host: 'fonts.example.net', state: 'waiting', same_domain: false, in_scope: false, requests: 90 },
    { host: 'api.example.com', state: 'waiting', same_domain: true, in_scope: false, requests: 12 },
    { host: 'old.example.com', state: 'waiting', same_domain: true, in_scope: false, requests: 0, found_by: ['gau'], example: 'https://old.example.com/a' },
    { host: 'shop.example.com', state: 'visited', same_domain: true, in_scope: true, requests: 3 },
    { host: 'pay.example.net', state: 'allowed', same_domain: false, in_scope: true, requests: 1 },
    { host: 'off.example.com', state: 'off', same_domain: true, in_scope: false },
    { host: 'login.example.com', state: 'sign_in', same_domain: true, in_scope: false, auth_host: true },
  ];
  const boundary = { host: 'app.example.com', whole_domain: false, domain: 'example.com', rules_decide: false };
  api[`GET ${HOSTS}`] = { hosts, total: 7, waiting_count: 2, scope: 'app.example.com', boundary };
  api[`GET /scope-rules/${target_id}`] = { boundary: 'app.example.com, shop.example.com', target_boundary: boundary, rules: [], legacy_hosts: ['shop.example.com'] };

  const listed = await manageManualCrawl({ action: 'hosts', target_id });
  assert.equal(sent[0].path, `${HOSTS}?found=1`);
  assert.deepEqual(listed.waiting_hosts.map((h) => h.host), ['api.example.com', 'old.example.com']);
  assert.match(listed.waiting_note, /ask whether the program covers them.*Never allow one on your own/);
  assert.equal(listed.hosts.at(-1).host, 'fonts.example.net');
  assert.deepEqual(listed.target_boundary, boundary);
  assert.equal((await manageManualCrawl({ action: 'hosts', target_id, max_results: 2 })).truncated, true);

  const rules = await manageScopeRules({ action: 'list', target_id });
  assert.equal(rules.covers, 'app.example.com, shop.example.com');
  assert.deepEqual([rules.opened_hosts, rules.allowed_hosts, rules.switched_off_hosts, rules.sign_in_only_hosts],
    [['shop.example.com'], ['pay.example.net'], ['off.example.com'], ['login.example.com']]);
  assert.equal(rules.waiting_count, 2);
  assert.deepEqual(rules.waiting_hosts[1], { host: 'old.example.com', requests: undefined, found_by: ['gau'], example: 'https://old.example.com/a' });

  api[`GET ${HOSTS}`] = { hosts: [hosts[3]], boundary };
  assert.equal('waiting_hosts' in await manageScopeRules({ action: 'list', target_id }), false);
});

test('consolidation says that addresses were left out and what to do', async () => {
  const run = (by_reason) => {
    api[`POST /consolidated-endpoints/${target_id}/consolidate`] = { scan_id: 's' };
    api[`GET /consolidated-endpoints/${target_id}/status/s`] = { status: 'success', excluded: { by_reason } };
    return consolidateEndpoints({ target_id });
  };
  assert.match((await run({ out_of_scope_host: 7, invalid_host: 1 })).note, /^7 addresses were left out.*Propose/);
  assert.equal((await run({ invalid_host: 1 })).note, undefined);
});

test('the descriptions tell an assistant to ask, and recording opens nothing', () => {
  const says = (schema, field) => schema.shape[field].description;
  for (const [schema, field] of [[manageManualCrawlSchema, 'confirm_hosts'], [manageScopeRulesSchema, 'confirm_wide'],
    [addTargetSchema, 'confirm_whole_domain']]) {
    assert.match(says(schema, field), /Leave it out on the first call.*Ask the user, wait for a yes/, field);
  }
  assert.match(says(manageManualCrawlSchema, 'in_scope'), /No default/);
  assert.match(says(captureManualCrawlSchema, 'action'), /does not put a host in scope/);
  const reader = { userId: 'u', scopes: ['mcp:read'] };
  assert.equal(checkToolCapability(reader, 'manage_scope_rules', { action: 'list' }).allowed, true);
  assert.equal(checkToolCapability(reader, 'manage_scope_rules', { action: 'set_whole_domain' }).allowed, false);
  assert.equal(checkToolCapability(reader, 'manage_manual_crawl', { action: 'set_host_scope' }).allowed, false);
});
