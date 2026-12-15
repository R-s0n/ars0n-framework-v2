import { describe, test, expect } from 'vitest';
import {
  formatCount,
  formatEmpty,
  formatDuration,
  formatElapsedClock,
  normalizeScanStatus,
  compareValues,
  matchesQuery,
  buildCsv,
} from './formatters';

describe('UI Formatters', () => {
  test('formatCount formats numbers with commas and normalizes missing values to -', () => {
    expect(formatCount(0)).toBe('0');
    expect(formatCount(1240)).toBe('1,240');
    expect(formatCount('54321')).toBe('54,321');
    expect(formatCount(null)).toBe('-');
    expect(formatCount(undefined)).toBe('-');
    expect(formatCount('N/A')).toBe('-');
    expect(formatCount('---')).toBe('-');
  });

  test('formatEmpty normalizes legacy empty placeholders to -', () => {
    expect(formatEmpty('')).toBe('-');
    expect(formatEmpty('N/A')).toBe('-');
    expect(formatEmpty('n/a')).toBe('-');
    expect(formatEmpty('---')).toBe('-');
    expect(formatEmpty('--')).toBe('-');
    expect(formatEmpty('api.example.com')).toBe('api.example.com');
  });

  test('formatDuration normalizes ms, seconds, and HH:MM:SS consistently', () => {
    expect(formatDuration(450)).toBe('450ms');
    expect(formatDuration(14200)).toBe('14.2s');
    expect(formatDuration(192000)).toBe('3m 12s');
    expect(formatDuration(5040000)).toBe('1h 24m');
    expect(formatDuration('00:02:15')).toBe('2m 15s');
    expect(formatDuration('45.3s')).toBe('45.3s');
    expect(formatDuration('N/A')).toBe('-');
  });

  test('formatElapsedClock formats live ticking durations', () => {
    expect(formatElapsedClock(0)).toBe('00:00');
    expect(formatElapsedClock(134000)).toBe('02:14');
    expect(formatElapsedClock(3734000)).toBe('1:02:14');
  });

  test('normalizeScanStatus maps backend statuses to canonical pills', () => {
    expect(normalizeScanStatus('success')).toEqual({ key: 'completed', label: 'Completed', tone: 'success' });
    expect(normalizeScanStatus('pending')).toEqual({ key: 'queued', label: 'Queued', tone: 'warning' });
    expect(normalizeScanStatus('running')).toEqual({ key: 'running', label: 'Running', tone: 'running' });
    expect(normalizeScanStatus('failed')).toEqual({ key: 'error', label: 'Error', tone: 'danger' });
    expect(normalizeScanStatus('canceled')).toEqual({ key: 'cancelled', label: 'Cancelled', tone: 'muted' });
    expect(normalizeScanStatus('')).toEqual({ key: 'idle', label: 'Idle', tone: 'muted' });
  });

  test('matchesQuery supports multi-term AND and -term exclusion', () => {
    expect(matchesQuery('api.prod.example.com', 'api prod')).toBe(true);
    expect(matchesQuery('api.staging.example.com', 'api -staging')).toBe(false);
    expect(matchesQuery('api.prod.example.com', 'api -staging')).toBe(true);
    expect(matchesQuery('anything', '')).toBe(true);
  });

  test('compareValues sorts numbers and natural alphanumeric strings', () => {
    expect(compareValues(2, 10)).toBeLessThan(0);
    expect(compareValues('host2.com', 'host10.com')).toBeLessThan(0);
    expect(compareValues(null, 'a')).toBeGreaterThan(0);
  });

  test('buildCsv quotes values containing commas or quotes', () => {
    const csv = buildCsv(
      [
        { key: 'host', label: 'Host' },
        { key: 'note', label: 'Note' },
      ],
      [{ host: 'a.example.com', note: 'hello, "world"' }]
    );
    expect(csv).toBe('Host,Note\r\na.example.com,"hello, ""world"""');
  });
});
