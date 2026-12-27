/* ============================================================================
 * Ars0n Framework v2 - Shared UI Formatters, Query Matching & CSV Export
 * ============================================================================ */

const EMPTY_MARKERS = new Set(['', '-', '--', '---', 'n/a', 'N/A', 'null', 'undefined']);

const naturalCollator = new Intl.Collator(undefined, {
  numeric: true,
  sensitivity: 'base',
});

/**
 * Closed vocabulary of ten canonical scan statuses (BUILD-SPEC 2.9).
 * Contributions cannot add an eleventh word.
 */
export const SCAN_STATUS = Object.freeze({
  not_run: Object.freeze({ key: 'not_run', label: 'Not run', tone: 'off' }),
  queued: Object.freeze({ key: 'queued', label: 'Queued', tone: 'off' }),
  running: Object.freeze({ key: 'running', label: 'Running', tone: 'neutral' }),
  paused: Object.freeze({ key: 'paused', label: 'Paused', tone: 'warning' }),
  cancelling: Object.freeze({ key: 'cancelling', label: 'Cancelling', tone: 'warning' }),
  completed: Object.freeze({ key: 'completed', label: 'Completed', tone: 'success' }),
  partial: Object.freeze({ key: 'partial', label: 'Partial', tone: 'warning' }),
  cancelled: Object.freeze({ key: 'cancelled', label: 'Cancelled', tone: 'off' }),
  failed: Object.freeze({ key: 'failed', label: 'Failed', tone: 'danger' }),
  interrupted: Object.freeze({ key: 'interrupted', label: 'Interrupted', tone: 'warning' }),
});

export const STATUS_WORDS = Object.freeze([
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

export const LIVE_STATUS_KEYS = new Set(['queued', 'running', 'paused', 'cancelling']);
export const TERMINAL_STATUS_KEYS = new Set(['completed', 'partial', 'cancelled', 'failed', 'interrupted']);

const NOT_RUN_ALIASES = new Set([
  '',
  'idle',
  'ready',
  'none',
  'not_run',
  'not run',
  'not started',
  'never',
  'never_run',
  'never probed',
  'no scan running',
  'ready to scan',
]);

const QUEUED_ALIASES = new Set(['queued', 'planned', 'starting', 'waiting']);

const RUNNING_ALIASES = new Set([
  'running',
  'in_progress',
  'in progress',
  'processing',
  'scanning',
  'active',
  'probing',
  'detecting',
  'validating',
  'investigating',
  'recording',
  'live',
  'discovering_ips',
  'port_scanning',
]);

const CANCELLING_ALIASES = new Set(['cancelling', 'canceling', 'cancel_requested']);
const COMPLETED_ALIASES = new Set(['success', 'succeeded', 'completed', 'complete', 'done', 'finished']);
const PARTIAL_ALIASES = new Set(['partial', 'partial_success', 'completed_with_errors', 'incomplete']);
const CANCELLED_ALIASES = new Set(['cancelled', 'canceled', 'stopped', 'aborted']);
const FAILED_ALIASES = new Set(['error', 'failed', 'fail', 'timeout', 'timed_out']);

const warnedUnrecognized = new Set();

/**
 * Normalize scan status values across all tools and backend endpoints (BUILD-SPEC 2.9.2).
 * An unrecognized word maps to Failed with `unrecognized: String(raw)`.
 */
export function normalizeScanStatus(raw, { pendingMeans = 'queued' } = {}) {
  if (raw === null || raw === undefined) return SCAN_STATUS.not_run;
  const s = String(raw).trim().toLowerCase();
  if (NOT_RUN_ALIASES.has(s)) return SCAN_STATUS.not_run;
  if (s === 'pending') {
    return pendingMeans === 'running' ? SCAN_STATUS.running : SCAN_STATUS.queued;
  }
  if (QUEUED_ALIASES.has(s)) return SCAN_STATUS.queued;
  if (RUNNING_ALIASES.has(s)) return SCAN_STATUS.running;
  if (s === 'paused') return SCAN_STATUS.paused;
  if (CANCELLING_ALIASES.has(s)) return SCAN_STATUS.cancelling;
  if (COMPLETED_ALIASES.has(s)) return SCAN_STATUS.completed;
  if (PARTIAL_ALIASES.has(s)) return SCAN_STATUS.partial;
  if (CANCELLED_ALIASES.has(s)) return SCAN_STATUS.cancelled;
  if (FAILED_ALIASES.has(s)) return SCAN_STATUS.failed;
  if (s === 'interrupted') return SCAN_STATUS.interrupted;

  const rawText = String(raw).trim();
  if (
    typeof process !== 'undefined' &&
    process.env?.NODE_ENV !== 'production' &&
    process.env?.NODE_ENV !== 'test' &&
    !warnedUnrecognized.has(rawText)
  ) {
    warnedUnrecognized.add(rawText);
    console.warn(`[normalizeScanStatus] Unrecognized status: "${rawText}"`);
  }
  return { ...SCAN_STATUS.failed, unrecognized: rawText };
}

export function isLiveStatus(raw, opts) {
  return LIVE_STATUS_KEYS.has(normalizeScanStatus(raw, opts).key);
}

export function isTerminalStatus(raw, opts) {
  return TERMINAL_STATUS_KEYS.has(normalizeScanStatus(raw, opts).key);
}

/**
 * Format numeric counts consistently with thousands separators and a single
 * '-' empty placeholder for missing values.
 */
export function formatCount(value, { empty = '-' } = {}) {
  if (value === null || value === undefined || value === '') return empty;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (EMPTY_MARKERS.has(trimmed)) return empty;
    const parsed = Number(trimmed.replace(/,/g, ''));
    if (Number.isNaN(parsed)) return trimmed;
    return parsed.toLocaleString('en-US');
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return empty;
    return value.toLocaleString('en-US');
  }
  return String(value);
}

/**
 * The noun for a count. Nouns are written in the plural, and 1 takes the singular of the last plural
 * word: "live web servers" becomes "live web server", "servers profiled" becomes "server profiled".
 */
export function nounFor(count, noun) {
  if (Number(count) !== 1) return noun;
  return String(noun).replace(/(\w*[^s\s])s(?!.*[^s\s]s\b)\b/, '$1').replace(/(?<!cook)ie\b/, 'y');
}

/** A count with its noun, such as "1 live web server" or "1,204 endpoints". */
export function countOf(count, noun) {
  return `${formatCount(count)} ${nounFor(count, noun)}`;
}

const compactFormatter = new Intl.NumberFormat('en-US', {
  notation: 'compact',
  maximumFractionDigits: 1,
});

/**
 * Compact formatting for KPI tiles only: below 10,000 uses formatCount,
 * 10,000+ uses compact notation with lowercase 'k' (e.g. 12.4k, 1.2M).
 */
export function formatCompact(value, { empty = '-' } = {}) {
  if (value === null || value === undefined || value === '') return empty;
  const num = typeof value === 'number'
    ? value
    : Number(String(value).trim().replace(/,/g, ''));
  if (!Number.isFinite(num)) return formatCount(value, { empty });
  if (Math.abs(num) < 10000) return formatCount(num, { empty });
  return compactFormatter.format(num).replace(/K$/, 'k');
}

export function formatOf(done, total) {
  return `${formatCount(done)} of ${formatCount(total)}`;
}

export function formatProgress({ done, total = null, noun = 'Item' } = {}) {
  if (done === null || done === undefined) return noun;
  if (total === null || total === undefined) {
    return `${noun} ${formatCount(done)}`;
  }
  return `${noun} ${formatCount(done)} of ${formatCount(total)}`;
}

export function formatPercent(done, total) {
  const d = Number(done);
  const t = Number(total);
  if (!Number.isFinite(d) || !Number.isFinite(t) || t <= 0) return null;
  return Math.max(0, Math.min(100, Math.round((d / t) * 100)));
}

/**
 * Normalize missing/empty string values to a single '-'.
 */
export function formatEmpty(value, fallback = '-') {
  if (value === null || value === undefined) return fallback;
  const s = String(value).trim();
  if (EMPTY_MARKERS.has(s)) return fallback;
  return s;
}

/**
 * Parse a numeric or string duration into milliseconds, or null if invalid.
 */
export function parseDurationMs(input, { unit = 'ms' } = {}) {
  if (input === null || input === undefined || input === '') return null;
  if (typeof input === 'number') {
    if (!Number.isFinite(input) || input < 0) return null;
    return unit === 's' ? input * 1000 : input;
  }
  if (typeof input !== 'string') return null;

  const raw = input.trim();
  if (EMPTY_MARKERS.has(raw)) return null;

  // HH:MM:SS or MM:SS
  const colonMatch = raw.match(/^(\d+):(\d{1,2})(?::(\d{1,2}(?:\.\d+)?))?$/);
  if (colonMatch) {
    if (colonMatch[3] !== undefined) {
      const hrs = parseInt(colonMatch[1], 10);
      const mins = parseInt(colonMatch[2], 10);
      const secs = parseFloat(colonMatch[3]);
      return (hrs * 3600 + mins * 60 + secs) * 1000;
    }
    const mins = parseInt(colonMatch[1], 10);
    const secs = parseFloat(colonMatch[2]);
    return (mins * 60 + secs) * 1000;
  }

  if (/^\d+(\.\d+)?\s*ms$/i.test(raw)) {
    return parseFloat(raw);
  }
  if (/^\d+(\.\d+)?\s*s$/i.test(raw)) {
    return parseFloat(raw) * 1000;
  }
  if (/^\d+(\.\d+)?$/.test(raw)) {
    const n = parseFloat(raw);
    return unit === 's' ? n * 1000 : n;
  }

  // Human forms like "1h 05m", "3m 12s", "2h 10m 5s"
  const humanMatch = raw.match(/^(?:(\d+)\s*h)?\s*(?:(\d+)\s*m)?\s*(?:(\d+(?:\.\d+)?)\s*s)?$/i);
  if (humanMatch && (humanMatch[1] || humanMatch[2] || humanMatch[3])) {
    const h = humanMatch[1] ? parseInt(humanMatch[1], 10) : 0;
    const m = humanMatch[2] ? parseInt(humanMatch[2], 10) : 0;
    const s = humanMatch[3] ? parseFloat(humanMatch[3]) : 0;
    return (h * 3600 + m * 60 + s) * 1000;
  }

  return null;
}

/**
 * Standardize durations across cards, history tables, and auto-scan banners (BUILD-SPEC 2.14).
 * Whole seconds below a minute, zero-padded seconds after minutes, zero-padded minutes after hours.
 */
export function formatDuration(input, { empty = '-', unit = 'ms' } = {}) {
  if (input === null || input === undefined || input === '') return empty;
  if (typeof input === 'string' && EMPTY_MARKERS.has(input.trim())) return empty;

  const ms = parseDurationMs(input, { unit });
  if (ms === null || !Number.isFinite(ms) || ms < 0) {
    return typeof input === 'string' && input.trim() ? input.trim() : empty;
  }

  if (ms < 1000) return `${Math.round(ms)}ms`;

  const roundedSec = Math.round(ms / 1000);
  if (roundedSec < 60) {
    return `${roundedSec}s`;
  }

  const wholeSeconds = Math.floor(ms / 1000);
  const hours = Math.floor(wholeSeconds / 3600);
  const minutes = Math.floor((wholeSeconds % 3600) / 60);
  const seconds = wholeSeconds % 60;

  if (hours > 0) {
    return minutes > 0
      ? `${hours}h ${String(minutes).padStart(2, '0')}m`
      : `${hours}h`;
  }
  return seconds > 0
    ? `${minutes}m ${String(seconds).padStart(2, '0')}s`
    : `${minutes}m`;
}

/**
 * Format elapsed duration as a compact tabular clock ("02:14" or "1:02:14").
 */
export function formatElapsedClock(ms) {
  if (!Number.isFinite(ms) || ms < 0) return '00:00';
  const whole = Math.floor(ms / 1000);
  const hours = Math.floor(whole / 3600);
  const minutes = Math.floor((whole % 3600) / 60);
  const seconds = whole % 60;
  const pad = (n) => String(n).padStart(2, '0');
  if (hours > 0) {
    return `${hours}:${pad(minutes)}:${pad(seconds)}`;
  }
  return `${pad(minutes)}:${pad(seconds)}`;
}

/**
 * Format an estimated scan time in seconds (e.g. "~ 2h 10m", "~ 14m", "~ 40s", "-").
 */
export function formatEstimate(seconds, { empty = '-' } = {}) {
  const s = Number(seconds);
  if (seconds === null || seconds === undefined || !Number.isFinite(s) || s <= 0) return empty;
  const rounded = Math.round(s);
  if (rounded < 60) return `~ ${rounded}s`;
  const totalMinutes = Math.round(rounded / 60);
  if (totalMinutes < 60) return `~ ${totalMinutes}m`;
  const hours = Math.floor(totalMinutes / 60);
  const mins = totalMinutes % 60;
  if (mins === 0) return `~ ${hours}h`;
  return `~ ${hours}h ${String(mins).padStart(2, '0')}m`;
}

/**
 * Parse server timestamps: ISO string, Date, epoch ms, Go sql.NullTime `{ Time, Valid }`.
 * Go zero time `0001-01-01...` returns null.
 */
const ZONELESS_TIMESTAMP = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/;

export function parseServerTime(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0) return null;
    return value;
  }
  if (value instanceof Date) {
    const t = value.getTime();
    return Number.isFinite(t) && value.getUTCFullYear() > 1 ? t : null;
  }
  if (typeof value === 'object') {
    if ('Valid' in value && !value.Valid) return null;
    if ('Time' in value) return parseServerTime(value.Time);
    if ('time' in value) return parseServerTime(value.time);
    return null;
  }
  const str = String(value).trim();
  if (!str || EMPTY_MARKERS.has(str) || str.startsWith('0001-01-01')) return null;
  // The database stores UTC and some routes return it without a zone ("2026-12-26 11:50:09.42").
  // Date.parse would read that as local time, hours off for anyone outside UTC.
  const ms = Date.parse(ZONELESS_TIMESTAMP.test(str) ? `${str.replace(' ', 'T')}Z` : str);
  if (!Number.isFinite(ms)) return null;
  if (new Date(ms).getUTCFullYear() <= 1) return null;
  return ms;
}

const relativeFormatter = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });

const absoluteTimeFormatter = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
});

const exactTimeFormatter = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
  timeZoneName: 'short',
});

const dateOnlyFormatter = new Intl.DateTimeFormat('en-US', {
  month: 'short',
  day: 'numeric',
  year: 'numeric',
});

export function formatAbsoluteTime(input, { empty = '-' } = {}) {
  const ms = parseServerTime(input);
  if (ms === null) return empty;
  return absoluteTimeFormatter.format(new Date(ms));
}

export function formatExactTime(input, { empty = '-' } = {}) {
  const ms = parseServerTime(input);
  if (ms === null) return empty;
  return exactTimeFormatter.format(new Date(ms));
}

export function formatDate(input, { empty = '-' } = {}) {
  const ms = parseServerTime(input);
  if (ms === null) return empty;
  return dateOnlyFormatter.format(new Date(ms));
}

/**
 * Relative time for cards, run strips, and the Activity drawer (relative up to 7 days, then absolute).
 */
export function formatRelativeTime(input, now = Date.now(), { empty = '-' } = {}) {
  const ms = parseServerTime(input);
  if (ms === null) return empty;
  const diffSec = Math.round((now - ms) / 1000);
  const absSec = Math.abs(diffSec);
  if (absSec < 45) return 'just now';
  const sign = diffSec >= 0 ? -1 : 1;
  if (absSec < 3600) {
    const mins = Math.max(1, Math.round(absSec / 60));
    return relativeFormatter.format(sign * mins, 'minute');
  }
  if (absSec < 86400) {
    const hrs = Math.max(1, Math.round(absSec / 3600));
    return relativeFormatter.format(sign * hrs, 'hour');
  }
  const days = Math.round(absSec / 86400);
  if (days < 7) {
    return relativeFormatter.format(sign * Math.max(1, days), 'day');
  }
  return formatAbsoluteTime(ms, { empty });
}

/**
 * Table-cell timestamp (BUILD-SPEC 2.14, 3.1.1): relative within 24 hours, absolute afterwards.
 */
export function formatTimestamp(input, now = Date.now(), { empty = 'Never' } = {}) {
  const ms = parseServerTime(input);
  if (ms === null) return empty;
  if (Math.abs(now - ms) < 86400000) {
    return formatRelativeTime(ms, now, { empty });
  }
  return formatAbsoluteTime(ms, { empty });
}

/**
 * Format byte sizes in decimal units (1 MB = 1,000,000 bytes, whole MB below 1 GB, 1 decimal from 1 GB).
 */
export function formatSize(bytes, { empty = '-' } = {}) {
  if (bytes === null || bytes === undefined || bytes === '') return empty;
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return empty;
  if (n === 0) return '0 B';
  if (n < 1e6) return `${Math.max(1, Math.round(n / 1e3))} KB`;
  if (n < 1e9) return `${Math.round(n / 1e6)} MB`;
  return `${(n / 1e9).toFixed(1)} GB`;
}

/**
 * Format byte sizes in binary units (1,024-based: B, KB, MB, GB at 1 decimal; BUILD-SPEC 3.1.17).
 */
export function formatBytes(bytes, { empty = '-' } = {}) {
  if (bytes === null || bytes === undefined || bytes === '') return empty;
  const n = typeof bytes === 'number'
    ? bytes
    : Number(String(bytes).trim().replace(/,/g, ''));
  if (!Number.isFinite(n) || n < 0) return empty;
  if (n < 1024) return `${Math.round(n)} B`;
  const kb = n / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(1)} GB`;
}

export function isEmptyValue(value) {
  if (value === null || value === undefined) return true;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed === '' || EMPTY_MARKERS.has(trimmed);
  }
  if (typeof value === 'number') {
    return !Number.isFinite(value);
  }
  if (Array.isArray(value)) {
    return value.length === 0;
  }
  return false;
}

/**
 * Natural sort comparator (numbers sort numerically, strings sort case-insensitively).
 * Empty values always sort last in both ascending and descending order (BUILD-SPEC 3.3 rule 5).
 */
export function compareValues(a, b, dir = 'asc') {
  const aEmpty = isEmptyValue(a);
  const bEmpty = isEmptyValue(b);
  if (aEmpty && bEmpty) return 0;
  if (aEmpty) return 1;
  if (bEmpty) return -1;
  let cmp;
  if (typeof a === 'number' && typeof b === 'number') {
    cmp = a - b;
  } else {
    cmp = naturalCollator.compare(String(a), String(b));
  }
  return dir === 'desc' ? -cmp : cmp;
}

const SEVERITY_RANK = {
  critical: 0,
  high: 1,
  medium: 2,
  med: 2,
  moderate: 2,
  low: 3,
  info: 4,
  informational: 4,
  unknown: 4,
};

const VERDICT_RANK = {
  new: 0,
  interesting: 1,
  dismissed: 2,
  unverified: 0,
  valid: 1,
  ruled_out: 2,
  'ruled out': 2,
  skipped: 3,
  untested: 0,
  validated: 1,
  rejected: 2,
  not_enough_info: 3,
  'not enough info': 3,
};

const STATE_ORDER = {
  not_run: 0,
  queued: 1,
  running: 2,
  paused: 3,
  cancelling: 4,
  completed: 5,
  partial: 6,
  cancelled: 7,
  failed: 8,
  interrupted: 9,
};

function reverseHostLabels(host) {
  const cleaned = String(host || '')
    .trim()
    .toLowerCase()
    .replace(/\.$/, '');
  if (!cleaned) return [];
  return cleaned.split('.').reverse();
}

function compareHostStrings(a, b) {
  const la = reverseHostLabels(a);
  const lb = reverseHostLabels(b);
  const len = Math.min(la.length, lb.length);
  for (let i = 0; i < len; i += 1) {
    const cmp = naturalCollator.compare(la[i], lb[i]);
    if (cmp !== 0) return cmp;
  }
  return la.length - lb.length;
}

function parseUrlParts(raw) {
  const str = String(raw || '').trim();
  try {
    const u = new URL(str.includes('://') ? str : `https://${str}`);
    return {
      host: u.hostname,
      path: `${u.pathname || '/'}${u.search || ''}${u.hash || ''}`,
    };
  } catch {
    const noScheme = str.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
    const slashIdx = noScheme.indexOf('/');
    if (slashIdx < 0) return { host: noScheme.split(':')[0], path: '' };
    return {
      host: noScheme.slice(0, slashIdx).split(':')[0],
      path: noScheme.slice(slashIdx),
    };
  }
}

function parseIpv4(raw) {
  const s = String(raw || '').trim();
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function expandIpv6(raw) {
  const s = String(raw || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!s.includes(':')) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 2 ? missing < 0 : missing !== 0) return null;
  const groups = [
    ...left,
    ...Array(Math.max(0, missing)).fill('0'),
    ...right,
  ];
  if (groups.length !== 8) return null;
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => g.padStart(4, '0')).join(':');
}

function compareIpStrings(a, b) {
  const a4 = parseIpv4(a);
  const b4 = parseIpv4(b);
  if (a4 && b4) {
    for (let i = 0; i < 4; i += 1) {
      if (a4[i] !== b4[i]) return a4[i] - b4[i];
    }
    return 0;
  }
  if (a4 && !b4) return -1;
  if (!a4 && b4) return 1;
  const a6 = expandIpv6(a);
  const b6 = expandIpv6(b);
  if (a6 && b6) return a6.localeCompare(b6);
  if (a6 && !b6) return -1;
  if (!a6 && b6) return 1;
  return naturalCollator.compare(String(a), String(b));
}

function parseBytesValue(raw) {
  if (typeof raw === 'number') return Number.isFinite(raw) ? raw : null;
  const s = String(raw || '').trim();
  const num = Number(s.replace(/,/g, ''));
  if (Number.isFinite(num)) return num;
  const m = s.match(/^([0-9.]+)\s*(b|kb|mb|gb|tb)$/i);
  if (!m) return null;
  const val = parseFloat(m[1]);
  const unit = m[2].toLowerCase();
  const mult = { b: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3, tb: 1024 ** 4 }[unit] || 1;
  return val * mult;
}

function parseNumberValue(raw) {
  if (typeof raw === 'number') return Number.isFinite(raw) ? raw : null;
  const n = Number(String(raw || '').trim().replace(/,/g, ''));
  return Number.isFinite(n) ? n : null;
}

function parseBoolValue(raw) {
  if (typeof raw === 'boolean') return raw;
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'true' || s === 'yes' || s === '1') return true;
  if (s === 'false' || s === 'no' || s === '0') return false;
  return null;
}

function normalizeList(raw) {
  if (Array.isArray(raw)) return raw.map((x) => String(x || '').trim()).filter(Boolean);
  if (typeof raw === 'string') return raw.split(',').map((x) => x.trim()).filter(Boolean);
  return [];
}

/**
 * Type-aware comparator for the 19 closed column types (BUILD-SPEC 3.1.17, 3.3).
 * Empty values ALWAYS sort last in both ascending and descending directions.
 */
export function compareByType(type, a, b, dir = 'asc') {
  const aEmpty = isEmptyValue(a);
  const bEmpty = isEmptyValue(b);
  if (aEmpty && bEmpty) return 0;
  if (aEmpty) return 1;
  if (bEmpty) return -1;

  let cmp = 0;
  switch (type) {
    case 'host':
      cmp = compareHostStrings(a, b);
      break;
    case 'url': {
      const ua = parseUrlParts(a);
      const ub = parseUrlParts(b);
      cmp = compareHostStrings(ua.host, ub.host) || naturalCollator.compare(ua.path, ub.path);
      break;
    }
    case 'ip':
      cmp = compareIpStrings(a, b);
      break;
    case 'cidr': {
      const [aAddr, aPref] = String(a).trim().split('/');
      const [bAddr, bPref] = String(b).trim().split('/');
      cmp = compareIpStrings(aAddr, bAddr) || ((Number(aPref) || 0) - (Number(bPref) || 0));
      break;
    }
    case 'port':
    case 'status-code':
    case 'count':
    case 'score': {
      const na = parseNumberValue(a);
      const nb = parseNumberValue(b);
      if (na === null && nb === null) return 0;
      if (na === null) return 1;
      if (nb === null) return -1;
      cmp = na - nb;
      break;
    }
    case 'bytes': {
      const ba = parseBytesValue(a);
      const bb = parseBytesValue(b);
      if (ba === null && bb === null) return 0;
      if (ba === null) return 1;
      if (bb === null) return -1;
      cmp = ba - bb;
      break;
    }
    case 'duration': {
      const da = parseDurationMs(a);
      const db = parseDurationMs(b);
      if (da === null && db === null) return 0;
      if (da === null) return 1;
      if (db === null) return -1;
      cmp = da - db;
      break;
    }
    case 'timestamp': {
      const ta = parseServerTime(a);
      const tb = parseServerTime(b);
      if (ta === null && tb === null) return 0;
      if (ta === null) return 1;
      if (tb === null) return -1;
      cmp = ta - tb;
      break;
    }
    case 'severity': {
      const ra = SEVERITY_RANK[String(a).trim().toLowerCase()] ?? 99;
      const rb = SEVERITY_RANK[String(b).trim().toLowerCase()] ?? 99;
      cmp = ra - rb;
      break;
    }
    case 'verdict': {
      const ra = VERDICT_RANK[String(a).trim().toLowerCase()] ?? 99;
      const rb = VERDICT_RANK[String(b).trim().toLowerCase()] ?? 99;
      cmp = ra !== rb ? ra - rb : naturalCollator.compare(String(a), String(b));
      break;
    }
    case 'state': {
      const sa = STATE_ORDER[normalizeScanStatus(a).key] ?? 99;
      const sb = STATE_ORDER[normalizeScanStatus(b).key] ?? 99;
      cmp = sa - sb;
      break;
    }
    case 'tags': {
      const ta = normalizeList(a)[0] || '';
      const tb = normalizeList(b)[0] || '';
      cmp = naturalCollator.compare(ta, tb);
      break;
    }
    case 'found-by': {
      const la = normalizeList(a);
      const lb = normalizeList(b);
      cmp = lb.length - la.length || naturalCollator.compare(la.join(', '), lb.join(', '));
      break;
    }
    case 'boolean': {
      const ba = parseBoolValue(a);
      const bb = parseBoolValue(b);
      if (ba === null && bb === null) return 0;
      if (ba === null) return 1;
      if (bb === null) return -1;
      cmp = (ba ? 0 : 1) - (bb ? 0 : 1);
      break;
    }
    case 'json':
      return 0;
    case 'text':
    default:
      cmp = naturalCollator.compare(String(a), String(b));
      break;
  }

  return dir === 'desc' ? -cmp : cmp;
}

/**
 * Parse a shared search query into include and exclude tokens (BUILD-SPEC 3.2).
 * Supports space-separated terms, -term exclusions, "quoted phrases", and -"excluded phrases".
 */
export function parseQuery(query) {
  const input = String(query || '').toLowerCase();
  const include = [];
  const exclude = [];
  let i = 0;
  const len = input.length;

  while (i < len) {
    while (i < len && /\s/.test(input[i])) i += 1;
    if (i >= len) break;

    const isExclude = input[i] === '-';
    if (isExclude) {
      i += 1;
      if (i >= len || /\s/.test(input[i])) {
        continue; // lone '-' is ignored
      }
    }

    if (input[i] === '"') {
      i += 1;
      const start = i;
      while (i < len && input[i] !== '"') i += 1;
      const phrase = input.slice(start, i).trim();
      if (i < len && input[i] === '"') i += 1;
      if (phrase) {
        if (isExclude) exclude.push(phrase);
        else include.push(phrase);
      }
    } else {
      const start = i;
      while (i < len && !/\s/.test(input[i])) i += 1;
      const term = input.slice(start, i).trim();
      if (term) {
        if (isExclude) exclude.push(term);
        else include.push(term);
      }
    }
  }

  return { include, exclude };
}

/**
 * Match a searchable text blob against the shared search syntax (BUILD-SPEC 3.2).
 */
export function matchesQuery(haystack, query) {
  const { include, exclude } = parseQuery(query);
  if (include.length === 0 && exclude.length === 0) return true;
  const text = String(haystack || '').toLowerCase();
  return (
    include.every((t) => text.includes(t)) &&
    !exclude.some((t) => text.includes(t))
  );
}

/**
 * Text from a scanned site can start a spreadsheet formula, so it is quoted with an apostrophe by the
 * same rule as the server's export (neutralizeCSVFormula). A lone "-" is our own mark for an empty cell.
 */
function neutralizeCsvFormula(str) {
  return str !== '-' && (/^[=+\-@\t\r]/.test(str) || /^[ \t\r\n]+[=+\-@]/.test(str)) ? `'${str}` : str;
}

/**
 * Escape a single CSV cell safely per RFC 4180.
 */
function escapeCsvCell(value) {
  if (value === null || value === undefined) return '';
  const str = typeof value === 'number' ? String(value) : neutralizeCsvFormula(String(value));
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Build CSV content from table columns and rows.
 */
export function buildCsv(columns, rows) {
  const header = columns.map((c) => escapeCsvCell(c.label || c.key)).join(',');
  const lines = rows.map((row) =>
    columns
      .map((col) => {
        const val = col.exportValue
          ? col.exportValue(row)
          : (col.accessor ? col.accessor(row) : row[col.key]);
        return escapeCsvCell(val);
      })
      .join(',')
  );
  return [header, ...lines].join('\r\n');
}

/**
 * Trigger a browser download of CSV data.
 */
export function downloadCsv(columns, rows, filename = 'results.csv') {
  const csv = buildCsv(columns, rows);
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename.endsWith('.csv') ? filename : `${filename}.csv`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

/**
 * Build JSON export rows keyed by column key (BUILD-SPEC 3.1.11).
 */
export function buildJson(columns, rows) {
  return rows.map((row) => {
    const obj = {};
    for (const col of columns) {
      const val = col.exportValue
        ? col.exportValue(row)
        : (col.accessor ? col.accessor(row) : row[col.key]);
      obj[col.key] = val === undefined ? null : val;
    }
    return obj;
  });
}

/**
 * Trigger a browser download of JSON data (2-space indented).
 */
export function downloadJson(columns, rows, filename = 'results.json') {
  const json = JSON.stringify(buildJson(columns, rows), null, 2);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename.endsWith('.json') ? filename : `${filename}.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
