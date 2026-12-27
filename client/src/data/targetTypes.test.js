import { test, expect } from 'vitest';
import { targetTypeById } from './targetTypes';

// The server accepts these too: normalizeCompanyTarget in server/utils/scopeTargetValue.go.
test('a company name can hold the usual punctuation', () => {
  const { validate } = targetTypeById('Company');
  for (const name of ['A&B Example', "Example's Shop, Inc.", 'Example (Holding) Ltd.', 'Exämple + Partner', '3 Examples']) {
    expect(validate(name).valid, name).toBe(true);
  }
  for (const name of ['', '-example', 'example; id', 'example $(id)', 'example `id`', 'a|b', '<b>', 'a\nb', 'a'.repeat(201)]) {
    expect(validate(name).valid, name).toBe(false);
  }
});
