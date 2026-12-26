import { describe, test, expect } from 'vitest';
import { QUERY_FIELDS, QUERY_PRESETS } from './QueryLanguageHelp';

function knownFieldPatterns() {
  const exact = new Set();
  const prefixes = [];
  for (const [name] of QUERY_FIELDS) {
    if (name.includes('<NAME>')) {
      prefixes.push(name.replace('<NAME>', ''));
    } else {
      exact.add(name);
    }
  }
  return { exact, prefixes };
}

function extractFieldsFromQuery(query) {
  const fields = [];
  const stripped = String(query || '').replace(/"[^"]*"/g, '""');
  const re = /\b(has:[a-z0-9_.-]+|[a-z][a-z0-9_.-]*)\s*(?:=|!=|~|!~|\^=|\$=|=~|>=|<=|>|<)/gi;
  let m;
  while ((m = re.exec(stripped)) !== null) {
    fields.push(m[1].toLowerCase());
  }
  return fields;
}

describe('QueryLanguageHelp QUERY_PRESETS contract (BUILD-SPEC 3.5.5)', () => {
  test('every field named by QUERY_PRESETS is documented in QUERY_FIELDS', () => {
    const { exact, prefixes } = knownFieldPatterns();
    expect(QUERY_PRESETS.length).toBeGreaterThanOrEqual(4);

    for (const preset of QUERY_PRESETS) {
      const fields = extractFieldsFromQuery(preset.query);
      expect(fields.length, `preset ${preset.key} should reference at least one field`).toBeGreaterThan(0);
      for (const field of fields) {
        const matched = exact.has(field) || prefixes.some((p) => field.startsWith(p));
        expect(matched, `field "${field}" in preset "${preset.key}" must be in QUERY_FIELDS`).toBe(true);
      }
    }
  });
});
