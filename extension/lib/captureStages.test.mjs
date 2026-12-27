// Tests for the webRequest stage machine. They replay the real chrome event ORDER, because a stage that
// looks right alone can still destroy the record of the stage before it.
// Run with: node lib/captureStages.test.mjs

import {
  applyRequestBodyStage,
  applyRequestHeadersStage,
  closeRedirectHop,
  isBrowserRedirect,
  methodAfterRedirect,
  splitRedirectedHook,
} from './captureStages.js';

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
const section = (name) => console.log(`\n--- ${name} ---`);

function newRecord(url, method) {
  return { url, method, postData: '', formData: null, headers: {}, responseHeaders: {}, statusCode: 0, redirectChain: [] };
}

section('a login POST that 302s keeps its own request and its own answer');
{
  const record = newRecord('https://app.example.test/login', 'POST');
  applyRequestBodyStage(record, { text: '', formData: { username: 'carlos', password: 'hunter2' } });
  applyRequestHeadersStage(record, { 'content-type': 'application/x-www-form-urlencoded' });
  closeRedirectHop(
    record,
    { url: 'https://app.example.test/login', redirectUrl: 'https://app.example.test/me', statusCode: 302 },
    { location: '/me', 'set-cookie': 'sid=1' }
  );

  check('the credentials', record.formData, { username: 'carlos', password: 'hunter2' });
  check('the status', record.statusCode, 302);
  check('the cookie it set', record.responseHeaders['set-cookie'], 'sid=1');
  check('where it went', record.redirectChain, [
    { location: 'https://app.example.test/me', statusCode: 302, from: 'https://app.example.test/login' },
  ]);
}

section('an empty parse never overwrites a body already recorded');
{
  const record = newRecord('https://x.test/a', 'POST');
  applyRequestBodyStage(record, { text: 'a=1', formData: null });
  applyRequestBodyStage(record, { text: '', formData: null });
  applyRequestBodyStage(record, null);
  check('body kept', record.postData, 'a=1');
}

section('a real body still replaces an empty one');
{
  const record = newRecord('https://x.test/a', 'POST');
  applyRequestBodyStage(record, { text: '', formData: null });
  applyRequestBodyStage(record, { text: '{"a":1}', formData: null });
  check('body recorded', record.postData, '{"a":1}');
}

section('the stages tolerate a missing record');
{
  check('body stage', applyRequestBodyStage(null, { text: 'a' }), null);
  check('headers stage', applyRequestHeadersStage(undefined, {}), undefined);
  check('redirect stage', closeRedirectHop(null, {}, {}), null);
}

section('a redirect Chrome made up itself');
{
  check('HSTS upgrade', isBrowserRedirect({ statusCode: 307, statusLine: 'HTTP/1.1 307 Internal Redirect' }), true);
  check('a real 307', isBrowserRedirect({ statusCode: 307, statusLine: 'HTTP/1.1 307 Temporary Redirect' }), false);
}

section('the method of the next hop');
{
  check('302 after POST', methodAfterRedirect(302, 'POST'), 'GET');
  check('303 after PUT', methodAfterRedirect(303, 'PUT'), 'GET');
  check('302 after PUT', methodAfterRedirect(302, 'PUT'), 'PUT');
  check('307 after POST', methodAfterRedirect(307, 'POST'), 'POST');
  check('302 after HEAD', methodAfterRedirect(302, 'HEAD'), 'HEAD');
}

section('a redirected fetch: the body asked and the body answered are two requests');
{
  const seen = {
    url: 'https://x.test/login', finalUrl: 'https://x.test/me', method: 'POST', postData: 'u=a',
    statusCode: 200, responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"id":1}', mimeType: 'application/json',
  };
  const [asked, answered] = splitRedirectedHook(seen, new Map([['https://x.test/me', 'GET']]));
  check('the first request', [asked.url, asked.method, asked.postData, asked.statusCode, asked.responseBody],
    ['https://x.test/login', 'POST', 'u=a', 0, '']);
  check('the last answer', [answered.url, answered.method, answered.postData, answered.statusCode, answered.responseBody],
    ['https://x.test/me', 'GET', '', 200, '{"id":1}']);
  check('a 307 keeps its method', splitRedirectedHook(seen, new Map([['https://x.test/me', 'POST']]))[1].method, 'POST');
}

section('a fetch without a redirect stays one record');
{
  const plain = { url: 'https://x.test/a#top', method: 'GET', statusCode: 200, responseBody: 'x' };
  check('no final address', splitRedirectedHook(plain, new Map()).length, 1);
  check('the same address', splitRedirectedHook({ ...plain, finalUrl: 'https://x.test/a' }, new Map()), [plain]);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (failures.length) {
  console.log('\nFailures:');
  failures.forEach((f) => console.log('  ' + f));
}
process.exit(fail ? 1 : 0);
