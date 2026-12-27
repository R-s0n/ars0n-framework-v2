import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { addChildScopeTarget, importScopeTargets } from './addChildTarget';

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
    });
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
