const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');

const settings = require('../src/mcpSettings');
const { clampLimit, limitResults } = require('../src/utils/truncate');
const { createSessionStore, IDLE_MS } = require('../src/sessions');

test.afterEach(() => settings._reset());

const reading = (row) => settings.refreshSettings({ force: true, read: async () => row });

test('the saved result limit is the default of every list, and a call can still ask for its own', async () => {
  assert.equal(clampLimit(undefined), 50);
  await reading({ enabled: true, max_results: 5, result_truncation_length: 900 });
  assert.equal(clampLimit(undefined), 5);
  assert.equal(clampLimit(undefined, 25), 5, 'a tool with its own default follows a lower setting');
  assert.equal(clampLimit(200), 200);
  assert.equal(limitResults(Array.from({ length: 9 }, (_, i) => i)).data.length, 5);
  assert.equal(settings.defaultChars(3000), 900);

  await reading({ enabled: true, max_results: 200, result_truncation_length: 3000 });
  assert.equal(clampLimit(undefined), 200);
  assert.equal(clampLimit(undefined, 25), 25, 'a small default on purpose is not raised');
  assert.equal(settings.defaultChars(2000), 2000, 'the shipped length leaves each tool its own');
});

test('the settings are cached, and a failed read keeps the last known ones', async () => {
  let reads = 0;
  const read = async () => { reads += 1; return { enabled: false, max_results: 7, result_truncation_length: 3000 }; };
  await settings.refreshSettings({ read });
  await settings.refreshSettings({ read });
  assert.equal(reads, 1);
  const after = await settings.refreshSettings({ force: true, read: async () => { throw new Error('database is away'); } });
  assert.equal(after.enabled, false, 'an unreadable database must not turn the server back on');
});

test('the off switch refuses assistants', async () => {
  const { refuseWhenTurnedOff } = require('../src/index');
  const answer = {};
  const res = { status(code) { answer.code = code; return this; }, json(body) { answer.body = body; } };

  settings._reset({ enabled: true });
  assert.equal(await refuseWhenTurnedOff(res), false);
  assert.deepEqual(answer, {});

  settings._reset({ enabled: false });
  assert.equal(await refuseWhenTurnedOff(res), true);
  assert.equal(answer.code, 503);
  assert.match(answer.body.error.message, /turned off/);
});

test('a session nobody used for two hours is closed, a connected one is not', async () => {
  let clock = 0;
  const closed = [];
  const store = createSessionStore({ now: () => clock });
  const entry = (name) => ({ userId: 'u', transport: { close: async () => { closed.push(name); } } });
  store.add('idle', entry('idle'));
  store.add('used', entry('used'));
  store.add('listening', entry('listening'));

  const stream = new EventEmitter();
  store.track('listening', stream);
  clock = IDLE_MS - 1;
  const call = new EventEmitter();
  store.track('used', call);
  call.emit('close');

  clock = IDLE_MS + 1;
  assert.equal(await store.closeIdle(), 1);
  assert.deepEqual(closed, ['idle']);
  assert.equal(store.get('idle'), undefined);

  stream.emit('close');
  clock += IDLE_MS + 1;
  assert.equal(await store.closeIdle(), 2);
  assert.equal(store.size, 0);
});
