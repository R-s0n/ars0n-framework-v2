// @vitest-environment node
import { describe, test, expect } from 'vitest';
import {
  TOOLS,
  TOOL_NAMES,
  REQUIREMENT_KEYS,
  KNOWN_PROVIDERS,
} from '../data/toolNames';
import { TARGET_TYPES } from '../data/targetTypes';
import { ADD_TARGET_METHODS } from '../data/addTargetMethods';
import { STATUS_WORDS, SCAN_STATUS, normalizeScanStatus } from '../utils/formatters';

const DASH_RE = /[\u2014\u2013]/;
const ALLOWED_REQ_KEYS = new Set(REQUIREMENT_KEYS);
const ALLOWED_PROVIDERS = new Set(KNOWN_PROVIDERS);

const EXPECTED_STATUS_WORDS = [
  'Not run',
  'Queued',
  'Running',
  'Paused',
  'Cancelling',
  'Completed',
  'Partial',
  'Cancelled',
  'Failed',
  'Interrupted',
];

function checkToolNames(entries) {
  const findings = [];
  const nameToId = new Map();
  const idToMeta = new Map();

  for (const [key, entry] of Object.entries(entries)) {
    const name = entry?.name;
    if (typeof name !== 'string' || name.length === 0 || name.length > 28) {
      findings.push(`tool-name:${key}: length invalid (${name?.length ?? 0})`);
    }
    if (typeof name === 'string') {
      if (DASH_RE.test(name)) findings.push(`tool-name:${key}: contains em/en dash`);
      if (name.includes('!')) findings.push(`tool-name:${key}: contains exclamation mark`);
      if (/\s$/.test(name)) findings.push(`tool-name:${key}: trailing whitespace`);
    }
    if (entry.id) {
      if (nameToId.has(name) && nameToId.get(name) !== entry.id) {
        findings.push(`tool-name:${key}: duplicate name "${name}" across distinct tool ids`);
      }
      nameToId.set(name, entry.id);

      const prev = idToMeta.get(entry.id);
      if (prev) {
        if (prev.name !== entry.name || prev.oneLine !== entry.oneLine || prev.upstream !== entry.upstream) {
          findings.push(`tool-name:${key}: shared tool id "${entry.id}" drifted in name/oneLine/upstream`);
        }
      } else {
        idToMeta.set(entry.id, {
          name: entry.name,
          oneLine: entry.oneLine,
          upstream: entry.upstream,
        });
      }
    }
  }
  return findings;
}

function checkOneLines(records) {
  const findings = [];
  for (const { source, id, oneLine } of records) {
    if (typeof oneLine !== 'string' || oneLine.length === 0) {
      findings.push(`one-line:${source}:${id}: missing oneLine`);
      continue;
    }
    if (oneLine.length > 70) {
      findings.push(`one-line:${source}:${id}: length ${oneLine.length} > 70`);
    }
    if (!oneLine.endsWith('.')) {
      findings.push(`one-line:${source}:${id}: must end with a full stop`);
    }
    if (DASH_RE.test(oneLine)) {
      findings.push(`one-line:${source}:${id}: contains em/en dash`);
    }
  }
  return findings;
}

function checkRequirements(entries) {
  const findings = [];
  for (const [key, entry] of Object.entries(entries)) {
    const reqs = Array.isArray(entry.requires) ? entry.requires : [];
    for (const req of reqs) {
      if (!req || typeof req !== 'object') {
        findings.push(`requirement:${key}: invalid entry`);
        continue;
      }
      const reqKeys = Object.keys(req);
      if (reqKeys.length !== 1 || !ALLOWED_REQ_KEYS.has(reqKeys[0])) {
        findings.push(`requirement:${key}: unknown requirement key ${reqKeys.join(',')}`);
        continue;
      }
      const rk = reqKeys[0];
      if ((rk === 'apiKey' || rk === 'paidPlan') && !ALLOWED_PROVIDERS.has(req[rk])) {
        findings.push(`requirement:${key}: unknown provider "${req[rk]}"`);
      }
    }
    const enh = Array.isArray(entry.enhancedBy) ? entry.enhancedBy : [];
    for (const provider of enh) {
      if (!ALLOWED_PROVIDERS.has(provider)) {
        findings.push(`requirement:${key}: unknown enhancedBy provider "${provider}"`);
      }
    }
  }
  return findings;
}

function checkStatusWords(words, statusMap, sampleRawWords) {
  const findings = [];
  if (JSON.stringify([...words]) !== JSON.stringify(EXPECTED_STATUS_WORDS)) {
    findings.push('status-word: STATUS_WORDS does not match closed ten-word list');
  }
  if (Object.keys(statusMap).length !== 10) {
    findings.push(`status-word: SCAN_STATUS has ${Object.keys(statusMap).length} keys, expected 10`);
  }
  const allowedSet = new Set(EXPECTED_STATUS_WORDS);
  for (const raw of sampleRawWords) {
    const res = normalizeScanStatus(raw);
    if (!allowedSet.has(res.label)) {
      findings.push(`status-word: "${raw}" mapped to non-closed label "${res.label}"`);
    }
  }
  const unknown = normalizeScanStatus('throttled');
  if (unknown.key !== 'failed' || unknown.unrecognized !== 'throttled') {
    findings.push('status-word: unknown word did not map to Failed with unrecognized');
  }
  return findings;
}

describe('UI contract test (BUILD-SPEC 5.10.9)', () => {
  test('tool-name: every tool record meets length, punctuation, and uniqueness rules', () => {
    expect(checkToolNames(TOOLS)).toEqual([]);
    expect(checkToolNames(TOOL_NAMES)).toEqual([]);
  });

  test('one-line: every tool, target type, and add-target method has a valid <= 70 char sentence', () => {
    const all = [
      ...Object.entries(TOOL_NAMES).map(([id, t]) => ({ source: 'toolNames', id, oneLine: t.oneLine })),
      ...TARGET_TYPES.map((t) => ({ source: 'targetTypes', id: t.id, oneLine: t.oneLine })),
      ...ADD_TARGET_METHODS.map((m) => ({ source: 'addTargetMethods', id: m.id, oneLine: m.oneLine })),
    ];
    expect(checkOneLines(all)).toEqual([]);
  });

  test('status-word: STATUS_WORDS and normalizeScanStatus hold the closed ten-word list', () => {
    const rawFixtures = [
      '',
      'idle',
      'ready',
      'never_run',
      'pending',
      'queued',
      'starting',
      'running',
      'processing',
      'paused',
      'cancelling',
      'cancel_requested',
      'success',
      'completed',
      'partial',
      'cancelled',
      'aborted',
      'failed',
      'error',
      'interrupted',
      'unknown_custom_word',
    ];
    expect(checkStatusWords(STATUS_WORDS, SCAN_STATUS, rawFixtures)).toEqual([]);
  });

  test('requirement: requires and enhancedBy use only the closed vocabularies', () => {
    expect(checkRequirements(TOOL_NAMES)).toEqual([]);
  });

  test('self-test: every rule catches known violations', () => {
    const badNames = checkToolNames({
      a: { id: 'a', name: 'A tool name that exceeds twenty-eight chars!', oneLine: 'Ok.', upstream: null },
      b: { id: 'b', name: 'Bad\u2014Name ', oneLine: 'Ok.', upstream: null },
      c: { id: 'c', name: 'Dup', oneLine: 'Ok.', upstream: null },
      d: { id: 'd', name: 'Dup', oneLine: 'Ok.', upstream: null },
    });
    expect(badNames.length).toBeGreaterThanOrEqual(5);

    const badOneLines = checkOneLines([
      { source: 'test', id: '1', oneLine: 'No period at end' },
      { source: 'test', id: '2', oneLine: 'Has an em\u2014dash inside the sentence.' },
      { source: 'test', id: '3', oneLine: 'This sentence is deliberately far longer than seventy characters so the rule fails it.' },
    ]);
    expect(badOneLines).toHaveLength(3);

    const badReqs = checkRequirements({
      x: { requires: [{ optional: true }], enhancedBy: ['unknown-vendor'] },
    });
    expect(badReqs).toHaveLength(2);

    const badStatus = checkStatusWords(['Not run'], { not_run: {} }, []);
    expect(badStatus).toHaveLength(2);
  });
});
