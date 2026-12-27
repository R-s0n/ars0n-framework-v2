import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, test, expect } from 'vitest';
import {
  SCAN_STATUS,
  STATUS_WORDS,
  countOf,
  formatCount,
  formatCompact,
  formatOf,
  formatProgress,
  formatPercent,
  formatEmpty,
  parseDurationMs,
  formatDuration,
  formatElapsedClock,
  formatEstimate,
  parseServerTime,
  formatRelativeTime,
  formatAbsoluteTime,
  formatExactTime,
  formatDate,
  formatTimestamp,
  formatSize,
  formatBytes,
  normalizeScanStatus,
  isLiveStatus,
  isTerminalStatus,
  compareValues,
  compareByType,
  parseQuery,
  matchesQuery,
  buildCsv,
  buildJson,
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

  test('formatCompact uses commas below 10,000 and lowercase k above', () => {
    expect(formatCompact(9876)).toBe('9,876');
    expect(formatCompact(12400)).toBe('12.4k');
    expect(formatCompact(1200000)).toBe('1.2M');
    expect(formatCompact(null)).toBe('-');
  });

  test('formatOf, formatProgress, and formatPercent format counts consistently', () => {
    expect(formatOf(12, 40)).toBe('12 of 40');
    expect(formatProgress({ done: 3, total: 8, noun: 'Scan' })).toBe('Scan 3 of 8');
    expect(formatProgress({ done: 3, total: null, noun: 'Scan' })).toBe('Scan 3');
    expect(formatPercent(3, 8)).toBe(38);
    expect(formatPercent(3, null)).toBeNull();
    expect(formatPercent(3, 0)).toBeNull();
  });

  test('formatEmpty normalizes legacy empty placeholders to -', () => {
    expect(formatEmpty('')).toBe('-');
    expect(formatEmpty('N/A')).toBe('-');
    expect(formatEmpty('n/a')).toBe('-');
    expect(formatEmpty('---')).toBe('-');
    expect(formatEmpty('--')).toBe('-');
    expect(formatEmpty('api.example.com')).toBe('api.example.com');
  });

  test('formatDuration and parseDurationMs normalize ms, seconds, minutes, hours, and HH:MM:SS', () => {
    expect(formatDuration(450)).toBe('450ms');
    expect(formatDuration(14200)).toBe('14s');
    expect(formatDuration(62000)).toBe('1m 02s');
    expect(formatDuration(192000)).toBe('3m 12s');
    expect(formatDuration(3900000)).toBe('1h 05m');
    expect(formatDuration(5040000)).toBe('1h 24m');
    expect(formatDuration('00:02:15')).toBe('2m 15s');
    expect(formatDuration('45.3s')).toBe('45s');
    expect(formatDuration('N/A')).toBe('-');
    expect(parseDurationMs('00:02:15')).toBe(135000);
    expect(parseDurationMs('1h 05m')).toBe(3900000);
  });

  test('formatElapsedClock formats live ticking durations', () => {
    expect(formatElapsedClock(0)).toBe('00:00');
    expect(formatElapsedClock(134000)).toBe('02:14');
    expect(formatElapsedClock(3734000)).toBe('1:02:14');
  });

  test('formatEstimate formats estimated seconds cleanly', () => {
    expect(formatEstimate(40)).toBe('~ 40s');
    expect(formatEstimate(840)).toBe('~ 14m');
    expect(formatEstimate(7800)).toBe('~ 2h 10m');
    expect(formatEstimate(0)).toBe('-');
    expect(formatEstimate(null)).toBe('-');
  });

  test('formatSize uses decimal units cleanly', () => {
    expect(formatSize(38000000)).toBe('38 MB');
    expect(formatSize(412000000)).toBe('412 MB');
    expect(formatSize(14200000000)).toBe('14.2 GB');
    expect(formatSize(null)).toBe('-');
  });

  test('parseServerTime, formatRelativeTime, formatTimestamp, and formatDate handle server times', () => {
    const fixedNow = Date.UTC(2026, 11, 21, 16, 0, 0);
    expect(parseServerTime('0001-01-01T00:00:00Z')).toBeNull();
    expect(parseServerTime({ Time: '2026-12-21T15:55:00Z', Valid: false })).toBeNull();
    expect(parseServerTime({ Time: '2026-12-21T15:55:00Z', Valid: true })).toBe(fixedNow - 5 * 60 * 1000);
    // Without a zone the server means UTC, whatever zone the browser is in.
    expect(parseServerTime('2026-12-21 15:55:00.000000')).toBe(fixedNow - 5 * 60 * 1000);
    expect(parseServerTime('2026-12-21T15:55:00')).toBe(fixedNow - 5 * 60 * 1000);
    expect(parseServerTime('2026-12-21 15:55:00+00')).toBe(fixedNow - 5 * 60 * 1000);

    expect(formatRelativeTime(fixedNow - 15 * 1000, fixedNow)).toBe('just now');
    expect(formatRelativeTime(fixedNow - 5 * 60 * 1000, fixedNow)).toBe('5 minutes ago');
    expect(formatRelativeTime(fixedNow - 24 * 60 * 60 * 1000, fixedNow)).toBe('yesterday');
    const eightDaysAgo = fixedNow - 8 * 24 * 60 * 60 * 1000;
    expect(formatRelativeTime(eightDaysAgo, fixedNow)).toBe(formatAbsoluteTime(eightDaysAgo));

    expect(formatTimestamp(fixedNow - 5 * 60 * 1000, fixedNow)).toBe('5 minutes ago');
    const twoDaysAgo = fixedNow - 2 * 24 * 60 * 60 * 1000;
    expect(formatTimestamp(twoDaysAgo, fixedNow)).toBe(formatAbsoluteTime(twoDaysAgo));
    expect(formatDate(Date.UTC(2026, 11, 3, 12, 0, 0))).toBe('Dec 3, 2026');
    expect(formatExactTime(fixedNow)).toContain('2026');
  });

  test('normalizeScanStatus maps every alias into the closed ten-word vocabulary', () => {
    expect(Object.keys(SCAN_STATUS)).toHaveLength(10);
    expect(STATUS_WORDS).toEqual([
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
    ]);
    expect(SCAN_STATUS.cancelling.label).toBe('Cancelling');

    expect(normalizeScanStatus('')).toEqual(SCAN_STATUS.not_run);
    expect(normalizeScanStatus('idle')).toEqual(SCAN_STATUS.not_run);
    expect(normalizeScanStatus('ready')).toEqual(SCAN_STATUS.not_run);
    expect(normalizeScanStatus('never_run')).toEqual(SCAN_STATUS.not_run);

    expect(normalizeScanStatus('pending')).toEqual(SCAN_STATUS.queued);
    expect(normalizeScanStatus('pending', { pendingMeans: 'running' })).toEqual(SCAN_STATUS.running);
    expect(normalizeScanStatus('queued', { pendingMeans: 'running' })).toEqual(SCAN_STATUS.queued);
    expect(normalizeScanStatus('starting', { pendingMeans: 'running' })).toEqual(SCAN_STATUS.queued);

    expect(normalizeScanStatus('running')).toEqual(SCAN_STATUS.running);
    expect(normalizeScanStatus('processing')).toEqual(SCAN_STATUS.running);
    expect(normalizeScanStatus('paused')).toEqual(SCAN_STATUS.paused);
    expect(normalizeScanStatus('cancelling')).toEqual(SCAN_STATUS.cancelling);
    expect(normalizeScanStatus('cancel_requested')).toEqual(SCAN_STATUS.cancelling);

    expect(normalizeScanStatus('success')).toEqual(SCAN_STATUS.completed);
    expect(normalizeScanStatus('completed')).toEqual(SCAN_STATUS.completed);
    expect(normalizeScanStatus('partial')).toEqual(SCAN_STATUS.partial);
    expect(normalizeScanStatus('completed_with_errors')).toEqual(SCAN_STATUS.partial);
    expect(normalizeScanStatus('canceled')).toEqual(SCAN_STATUS.cancelled);
    expect(normalizeScanStatus('aborted')).toEqual(SCAN_STATUS.cancelled);
    expect(normalizeScanStatus('failed')).toEqual(SCAN_STATUS.failed);
    expect(normalizeScanStatus('error')).toEqual(SCAN_STATUS.failed);
    expect(normalizeScanStatus('timeout')).toEqual(SCAN_STATUS.failed);
    expect(normalizeScanStatus('interrupted')).toEqual(SCAN_STATUS.interrupted);

    // Unrecognized word maps to Failed with unrecognized property (never an eleventh word)
    expect(normalizeScanStatus('throttled')).toEqual({
      ...SCAN_STATUS.failed,
      unrecognized: 'throttled',
    });

    expect(isLiveStatus('cancelling')).toBe(true);
    expect(isLiveStatus('paused')).toBe(true);
    expect(isLiveStatus('pending', { pendingMeans: 'running' })).toBe(true);
    expect(isLiveStatus('discovering_ips')).toBe(true);
    expect(isLiveStatus('port_scanning')).toBe(true);
    expect(isLiveStatus('error')).toBe(false);
    expect(isTerminalStatus('error')).toBe(true);
    expect(isTerminalStatus('throttled')).toBe(true);
    expect(isTerminalStatus('cancelled')).toBe(true);
  });

  test('knows every status word the server stores for a run', () => {
    const words = ['triageStore.go', 'flowDetectionActive.go', 'detectedFlowRun.go'].flatMap((file) => [
      ...readFileSync(resolve(__dirname, '../../../server/utils', file), 'utf8')
        .matchAll(/^\s*(?:TriageRun|flowRun|detectedFlowRun)[A-Z]\w*\s*=\s*"([a-z_]+)"/gm),
    ].map((m) => m[1]));
    expect(words).toContain('incomplete');
    expect(words.filter((word) => normalizeScanStatus(word).unrecognized)).toEqual([]);
    expect(normalizeScanStatus('incomplete')).toEqual(SCAN_STATUS.partial);
  });

  test('matchesQuery and parseQuery implement every case of BUILD-SPEC 3.2', () => {
    const sep = '\u001f';
    expect(matchesQuery('api.example.com', 'api')).toBe(true);
    expect(matchesQuery('staging-api.example.com', 'api -staging')).toBe(false);
    expect(matchesQuery('api.example.com', 'api -staging')).toBe(true);
    expect(matchesQuery('https://a.example/login.php?x=1', '"login.php"')).toBe(true);
    expect(matchesQuery(`admin${sep}panel`, '"admin panel"')).toBe(false);
    expect(matchesQuery('Admin Panel Login', '"admin panel"')).toBe(true);
    expect(matchesQuery('404 Not Found', '-"not found"')).toBe(false);
    expect(matchesQuery('anything', '-')).toBe(true);
    expect(matchesQuery('has unclosed phrase here', '"unclosed phrase')).toBe(true);
    expect(matchesQuery('api.example.com', 'API')).toBe(true);
    expect(matchesQuery('anything', '')).toBe(true);
    expect(parseQuery('api -"not found" -staging "admin panel"')).toEqual({
      include: ['api', 'admin panel'],
      exclude: ['not found', 'staging'],
    });
  });

  test('compareValues keeps empty values last in both ascending and descending directions', () => {
    expect(compareValues(2, 10, 'asc')).toBeLessThan(0);
    expect(compareValues(2, 10, 'desc')).toBeGreaterThan(0);
    expect(compareValues('host2.com', 'host10.com')).toBeLessThan(0);
    expect(compareValues(null, 'a', 'asc')).toBeGreaterThan(0);
    expect(compareValues(null, 'a', 'desc')).toBeGreaterThan(0);
    expect(compareValues('N/A', 'alpha', 'desc')).toBeGreaterThan(0);
    expect(compareValues('-', 'alpha', 'asc')).toBeGreaterThan(0);
  });

  test('formatBytes uses 1,024-based units and buildJson builds column-keyed rows', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2150)).toBe('2.1 KB');
    expect(formatBytes(1048576)).toBe('1.0 MB');
    expect(formatBytes(null)).toBe('-');

    expect(
      buildJson(
        [
          { key: 'host', label: 'Host' },
          { key: 'len', label: 'Bytes', exportValue: (r) => r.bytes },
        ],
        [{ host: 'a.example.com', bytes: 2150 }]
      )
    ).toEqual([{ host: 'a.example.com', len: 2150 }]);
  });

  test('compareByType handles host, ip, bytes, and keeps empties last', () => {
    expect(compareByType('host', 'b.example.com', 'a.other.com')).toBeLessThan(0);
    expect(compareByType('ip', '10.0.0.9', '10.0.0.10')).toBeLessThan(0);
    expect(compareByType('bytes', 2150, 1048576)).toBeLessThan(0);
    expect(compareByType('bytes', null, 1048576, 'desc')).toBeGreaterThan(0);
  });

  test('buildCsv makes text that starts a formula plain, and keeps numbers', () => {
    const cell = (value) => buildCsv([{ key: 'v', label: 'V' }], [{ v: value }]).split('\r\n').slice(1).join('\r\n');
    expect(cell('=HYPERLINK("http://evil.example/")')).toBe('"\'=HYPERLINK(""http://evil.example/"")"');
    expect(cell('+1')).toBe("'+1");
    expect(cell('-2+3')).toBe("'-2+3");
    expect(cell('@SUM(A1)')).toBe("'@SUM(A1)");
    expect(cell('\t=1')).toBe("'\t=1");
    expect(cell('  =1')).toBe("'  =1");
    expect(cell(-5)).toBe('-5');
    expect(cell('-')).toBe('-');
    expect(cell('a=b')).toBe('a=b');
    expect(buildCsv([{ key: 'v', label: '=V' }], [])).toBe("'=V");
  });

  test('one of something reads in the singular', () => {
    expect(countOf(1, 'live web servers')).toBe('1 live web server');
    expect(countOf(1, 'servers profiled')).toBe('1 server profiled');
    expect(countOf(1, 'entries')).toBe('1 entry');
    expect(countOf(1, 'cookies')).toBe('1 cookie');
    expect(countOf(0, 'findings')).toBe('0 findings');
    expect(countOf(1204, 'endpoints')).toBe('1,204 endpoints');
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
