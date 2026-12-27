import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { addChildScopeTarget, importScopeTargets, planOutOfScope } from './addChildTarget';

const answer = (status, body) => ({
  ok: status < 300,
  status,
  json: async () => body,
  text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
});

describe('adding scope targets', () => {
  let answers;
  beforeEach(() => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
      const body = JSON.parse(init.body);
      return answers[body.scope_target || body.values[0]];
    });
  });
  afterEach(() => vi.restoreAllMocks());

  test('an import counts a target that is there already apart from the failed ones', async () => {
    answers = {
      '*.new.example': answer(201, { id: 't-1' }),
      '*.old.example': answer(409, '*.old.example is already in your target list. Open it from Scope targets.'),
      'bad value': answer(400, 'Enter a domain such as *.example.com.'),
    };
    const targets = Object.keys(answers).map((name) => ({ type: 'Wildcard', scope_target: name }));
    expect(await importScopeTargets(targets)).toEqual({
      total: 3, success: 1, alreadyAdded: 1, failed: 1, errors: ['bad value: Enter a domain such as *.example.com.'], firstId: 't-1',
      rules: 0, rulesFailed: [],
    });
  });

  test('the review says what keeps an out of scope entry away, and what nothing does', async () => {
    const rule = (stored_as, typed, effect = 'deny') => ({ type: 'URL', scope_target: stored_as, stored_as, typed, effect });
    const entries = [
      { entry: 'old.example', rules: [rule('a', '!old.example'), rule('b', '!old.example'), rule('c', '!old.example')] },
      { entry: '*.example', rules: [rule('a', '=a', 'allow')] },
      { entry: '192.0.2.0/24', rules: [], problem: 'No rule can hold it.' },
      { entry: 'far.example', rules: [] },
    ];
    globalThis.fetch.mockImplementation(async () => answer(200, { entries }));
    const skipped = [
      ...entries.map(({ entry }) => ({ name: entry, reason: 'Out.', outOfScope: entry })), { name: 'app', reason: 'An app.' },
    ];
    const plan = await planOutOfScope([{ type: 'URL', scope_target: 'a', id: 'x' }], skipped);
    expect(plan.skipped.map((entry) => entry.reason)).toEqual([
      'Out. The rule !old.example on a and 2 more targets keeps scans away.',
      'Out. Scans of a stay on that address.',
      'Out. No rule can hold it.',
      'Out. No target of this import reaches it.',
      'An app.',
    ]);
    expect(plan.skipped.map((entry) => Boolean(entry.openEnd))).toEqual([false, false, true, false, false]);
    expect(plan.rules).toHaveLength(4);
    globalThis.fetch.mockImplementation(async () => answer(500, 'Broken.'));
    await expect(planOutOfScope([], skipped)).rejects.toThrow('Broken.');
  });

  test('rules are saved on the imported targets, also on one that was there, and a rule that is not saved is named', async () => {
    const saved = [];
    globalThis.fetch.mockImplementation(async (url, init) => {
      if (url === '/api/scopetarget/read') {
        return answer(200, [
          { id: 't-1', type: 'Wildcard', scope_target: '*.New.example' }, { id: 't-2', type: 'URL', scope_target: 'https://old.example' },
        ]);
      }
      const body = JSON.parse(init.body);
      if (url === '/api/scope-rules') {
        if (body.typed === '!broken') return answer(403, { message: 'Read only.' });
        saved.push(`${body.scope_target_id} ${body.typed} ${body.confirm_wide}`);
        return answer(201, {});
      }
      return { '*.new.example': answer(201, {}), 'https://old.example': answer(409, 'there'), bad: answer(400, 'No.') }[body.scope_target];
    });
    const rule = (type, scope_target, typed) => ({ type, scope_target, stored_as: scope_target, typed, effect: 'deny' });
    const result = await importScopeTargets(
      [{ type: 'Wildcard', scope_target: '*.new.example' }, { type: 'URL', scope_target: 'https://old.example' }, { type: 'URL', scope_target: 'bad' }],
      [
        rule('Wildcard', '*.new.example', '!x'), rule('URL', 'https://old.example', '!x'), rule('URL', 'https://old.example', '!broken'),
        rule('URL', 'bad', '!x'), rule('URL', 'https://not-ticked.example', '!x'),
      ]
    );
    expect(saved).toEqual(['t-1 !x !x', 't-2 !x !x']);
    expect(result.rules).toBe(2);
    expect(result.rulesFailed).toEqual(['!broken on https://old.example: Read only.']);
  });

  test.each([
    ['a parent', 'p-1', answer(200, { created: ['t-1'], reused: [] }), answer(200, { created: [], reused: ['t-2'] })],
    ['no parent', null, answer(201, { id: 't-1' }), answer(409, 'already in your target list')],
  ])('a child with %s says whether it is new', async (name, parentId, added, there) => {
    answers = { 'https://new.example': added, 'https://old.example': there, 'https://bad.example': answer(403, { message: 'Read only.' }) };
    const add = (value) => addChildScopeTarget({ parentId, type: 'URL', value });
    expect(await add('https://new.example')).toBe(true);
    expect(await add('https://old.example')).toBe(false);
    await expect(add('https://bad.example')).rejects.toThrow('Read only.');
  });
});
