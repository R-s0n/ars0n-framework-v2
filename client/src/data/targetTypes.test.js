import { test, expect } from 'vitest';
import { targetTypeById, urlTargetKey } from './targetTypes';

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

test('an address with and without its default port is one URL target', () => {
  const same = ['https://app.example.test', 'https://app.example.test:443/', 'HTTPS://App.Example.test', 'app.example.test'];
  expect(new Set(same.map(urlTargetKey)).size).toBe(1);
  expect(urlTargetKey('http://app.example.test:80')).toBe(urlTargetKey('http://app.example.test'));

  const others = ['https://app.example.test:8443', 'http://app.example.test', 'https://app.example.test/Admin', 'https://app.example.test/admin'];
  expect(new Set([same[0], ...others].map(urlTargetKey)).size).toBe(5);
});
