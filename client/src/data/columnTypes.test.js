import React from 'react';
import { describe, test, expect } from 'vitest';
import { render } from '@testing-library/react';
import { COLUMN_TYPES, COLUMN_TYPE_KEYS } from './columnTypes';
import { compareByType } from '../utils/formatters';

describe('COLUMN_TYPES and compareByType (BUILD-SPEC 3.1.17, 3.18 check 23a)', () => {
  test('defines the exact closed list of 19 column types', () => {
    expect(COLUMN_TYPE_KEYS).toEqual([
      'text',
      'host',
      'url',
      'ip',
      'cidr',
      'port',
      'status-code',
      'count',
      'bytes',
      'duration',
      'timestamp',
      'severity',
      'verdict',
      'state',
      'tags',
      'found-by',
      'score',
      'boolean',
      'json',
    ]);
    expect(COLUMN_TYPE_KEYS).toHaveLength(19);
    expect(COLUMN_TYPES.json.sortable).toBe(false);
  });

  test('host orders by parent domain, ip orders numerically, bytes orders by raw byte value', () => {
    expect(compareByType('host', 'b.example.com', 'a.other.com')).toBeLessThan(0);
    expect(compareByType('host', 'api.northwind.example', 'app.northwind.example')).toBeLessThan(0);

    expect(compareByType('url', 'https://b.example.com/z', 'https://a.other.com/a')).toBeLessThan(0);
    expect(compareByType('url', 'https://a.example.com/a', 'https://a.example.com/b')).toBeLessThan(0);

    expect(compareByType('ip', '10.0.0.9', '10.0.0.10')).toBeLessThan(0);
    expect(compareByType('ip', '192.168.1.1', '2001:db8::1')).toBeLessThan(0);
    expect(compareByType('cidr', '10.0.0.0/24', '10.0.0.0/16')).toBeGreaterThan(0);

    expect(compareByType('bytes', 2150, 1048576)).toBeLessThan(0);
    expect(compareByType('severity', 'critical', 'high')).toBeLessThan(0);
    expect(compareByType('severity', 'medium', 'low')).toBeLessThan(0);
    expect(compareByType('state', 'running', 'completed')).toBeLessThan(0);
    expect(compareByType('found-by', ['subfinder', 'ctl', 'gau'], ['subfinder'])).toBeLessThan(0);
    expect(compareByType('boolean', true, false)).toBeLessThan(0);
  });

  test('empty values sort last in both ascending and descending directions for every type', () => {
    const sample = {
      text: 'Alpha',
      host: 'api.example.com',
      url: 'https://api.example.com/v1',
      ip: '10.0.0.1',
      cidr: '10.0.0.0/24',
      port: 443,
      'status-code': 200,
      count: 42,
      bytes: 2048,
      duration: 5000,
      timestamp: '2026-12-21T15:00:00Z',
      severity: 'high',
      verdict: 'interesting',
      state: 'completed',
      tags: ['nginx'],
      'found-by': ['subfinder'],
      score: 87,
      boolean: true,
      json: { a: 1 },
    };

    for (const type of COLUMN_TYPE_KEYS) {
      expect(compareByType(type, null, sample[type], 'asc')).toBeGreaterThan(0);
      expect(compareByType(type, null, sample[type], 'desc')).toBeGreaterThan(0);
      expect(compareByType(type, '', sample[type], 'desc')).toBeGreaterThan(0);
      expect(compareByType(type, sample[type], null, 'desc')).toBeLessThan(0);
    }
  });

  test('status-code renders neutral with no tone class, count shows muted 0, found-by uses TOOL_NAMES', () => {
    const { container: c1 } = render(<>{COLUMN_TYPES['status-code'].render(403)}</>);
    const codeEl = c1.querySelector('.af-status-code');
    expect(codeEl).toBeTruthy();
    expect(codeEl.textContent).toBe('403');
    expect(codeEl.className).not.toMatch(/danger|warning|success|info|is-/i);

    const { container: c2 } = render(<>{COLUMN_TYPES.count.render(0)}</>);
    expect(c2.querySelector('.af-cell-muted').textContent).toBe('0');

    const { container: c3 } = render(<>{COLUMN_TYPES['found-by'].render(['subfinder', 'ctl', 'gau', 'amass'])}</>);
    expect(c3.textContent).toBe('Subfinder, CTL +2');
  });
});
