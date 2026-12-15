/* ============================================================================
 * Ars0n Framework v2 - Shared UI Formatters, Query Matching & CSV Export
 * ============================================================================ */

const EMPTY_MARKERS = new Set(['', '-', '--', '---', 'n/a', 'N/A', 'null', 'undefined']);

const naturalCollator = new Intl.Collator(undefined, {
  numeric: true,
  sensitivity: 'base',
});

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
 * Normalize missing/empty string values to a single '-'.
 */
export function formatEmpty(value, fallback = '-') {
  if (value === null || value === undefined) return fallback;
  const s = String(value).trim();
  if (EMPTY_MARKERS.has(s)) return fallback;
  return s;
}

/**
 * Standardize durations across cards, history tables, and auto-scan banners.
 * Accepts milliseconds (number) or a backend execution_time string (e.g. "00:02:15",
 * "45.3s", "3m 12s", or numeric seconds string).
 */
export function formatDuration(input, { empty = '-', unit = 'ms' } = {}) {
  if (input === null || input === undefined || input === '') return empty;

  let ms = null;
  if (typeof input === 'number') {
    if (!Number.isFinite(input) || input < 0) return empty;
    ms = unit === 's' ? input * 1000 : input;
  } else if (typeof input === 'string') {
    const raw = input.trim();
    if (EMPTY_MARKERS.has(raw)) return empty;

    // Handle HH:MM:SS or MM:SS strings
    const colonMatch = raw.match(/^(\d+):(\d{1,2})(?::(\d{1,2}(?:\.\d+)?))?$/);
    if (colonMatch) {
      if (colonMatch[3] !== undefined) {
        const hrs = parseInt(colonMatch[1], 10);
        const mins = parseInt(colonMatch[2], 10);
        const secs = parseFloat(colonMatch[3]);
        ms = (hrs * 3600 + mins * 60 + secs) * 1000;
      } else {
        const mins = parseInt(colonMatch[1], 10);
        const secs = parseFloat(colonMatch[2]);
        ms = (mins * 60 + secs) * 1000;
      }
    } else if (/^\d+(\.\d+)?\s*ms$/i.test(raw)) {
      ms = parseFloat(raw);
    } else if (/^\d+(\.\d+)?\s*s$/i.test(raw)) {
      ms = parseFloat(raw) * 1000;
    } else if (/^\d+(\.\d+)?$/.test(raw)) {
      const n = parseFloat(raw);
      ms = unit === 's' ? n * 1000 : n;
    } else {
      // Already formatted human string like "3m 12s" or "1h 24m"
      return raw;
    }
  } else {
    return empty;
  }

  if (ms === null || !Number.isFinite(ms) || ms < 0) return empty;
  if (ms < 1000) return `${Math.round(ms)}ms`;

  const totalSeconds = ms / 1000;
  if (totalSeconds < 60) {
    const rounded = Math.round(totalSeconds * 10) / 10;
    return Number.isInteger(rounded) ? `${rounded}s` : `${rounded.toFixed(1)}s`;
  }

  const wholeSeconds = Math.floor(totalSeconds);
  const hours = Math.floor(wholeSeconds / 3600);
  const minutes = Math.floor((wholeSeconds % 3600) / 60);
  const seconds = wholeSeconds % 60;

  if (hours > 0) {
    return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
  }
  return seconds > 0 ? `${minutes}m ${seconds}s` : `${minutes}m`;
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
 * Normalize scan status values across all tools and backend endpoints.
 */
export function normalizeScanStatus(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s || s === 'idle' || s === 'ready' || s === 'not started' || s === 'none') {
    return { key: 'idle', label: 'Idle', tone: 'muted' };
  }
  if (s === 'running' || s === 'in_progress' || s === 'in progress' || s === 'scanning' || s === 'active') {
    return { key: 'running', label: 'Running', tone: 'running' };
  }
  if (s === 'pending' || s === 'queued' || s === 'starting') {
    return { key: 'queued', label: 'Queued', tone: 'warning' };
  }
  if (s === 'paused') {
    return { key: 'paused', label: 'Paused', tone: 'warning' };
  }
  if (s === 'completed' || s === 'success' || s === 'succeeded' || s === 'done' || s === 'finished') {
    return { key: 'completed', label: 'Completed', tone: 'success' };
  }
  if (s === 'cancelled' || s === 'canceled' || s === 'stopped' || s === 'aborted') {
    return { key: 'cancelled', label: 'Cancelled', tone: 'muted' };
  }
  if (s === 'error' || s === 'failed' || s === 'fail' || s === 'timeout' || s === 'timed_out') {
    return { key: 'error', label: 'Error', tone: 'danger' };
  }
  return {
    key: s,
    label: s.charAt(0).toUpperCase() + s.slice(1),
    tone: 'muted',
  };
}

/**
 * Natural sort comparator (numbers sort numerically, strings sort case-insensitively).
 */
export function compareValues(a, b) {
  if (a === b) return 0;
  const aEmpty = a === null || a === undefined || a === '';
  const bEmpty = b === null || b === undefined || b === '';
  if (aEmpty && bEmpty) return 0;
  if (aEmpty) return 1;
  if (bEmpty) return -1;
  if (typeof a === 'number' && typeof b === 'number') {
    return a - b;
  }
  return naturalCollator.compare(String(a), String(b));
}

/**
 * Match a searchable text blob against a space-delimited query supporting
 * positive terms and `-term` exclusions (e.g. "api -staging").
 */
export function matchesQuery(haystack, query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return true;
  const text = String(haystack || '').toLowerCase();
  const tokens = q.split(/\s+/).filter(Boolean);
  for (const token of tokens) {
    if (token.startsWith('-') && token.length > 1) {
      const excluded = token.slice(1);
      if (text.includes(excluded)) return false;
    } else if (!text.includes(token)) {
      return false;
    }
  }
  return true;
}

/**
 * Escape a single CSV cell safely per RFC 4180.
 */
function escapeCsvCell(value) {
  if (value === null || value === undefined) return '';
  const str = String(value);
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
