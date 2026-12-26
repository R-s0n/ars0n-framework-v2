import React from 'react';
import StatusPill from '../components/ui/StatusPill';
import SeverityBadge, { HttpStatusCode } from '../components/ui/SeverityBadge';
import { TOOL_NAMES } from './toolNames';
import {
  formatBytes,
  formatCount,
  formatDuration,
  formatEmpty,
  formatExactTime,
  formatTimestamp,
  isEmptyValue,
  parseServerTime,
} from '../utils/formatters';

const VERDICT_LABELS = {
  new: 'New',
  interesting: 'Interesting',
  dismissed: 'Dismissed',
  unverified: 'Unverified',
  valid: 'Valid',
  ruled_out: 'Ruled out',
  'ruled out': 'Ruled out',
  skipped: 'Skipped',
  untested: 'Untested',
  validated: 'Validated',
  rejected: 'Rejected',
  not_enough_info: 'Not enough info',
  'not enough info': 'Not enough info',
};

function renderMutedEmpty(emptyValue, reason) {
  return (
    <span className="af-cell-muted" title={reason || undefined}>
      {emptyValue}
    </span>
  );
}

function normalizeTagList(value) {
  if (Array.isArray(value)) {
    return value.map((item) => String(item ?? '').trim()).filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [];
}

function formatToolDisplayName(raw) {
  const key = String(raw || '').trim();
  if (!key) return '';
  if (TOOL_NAMES[key]?.name) return TOOL_NAMES[key].name;
  const hyphenKey = key.replace(/_/g, '-');
  if (TOOL_NAMES[hyphenKey]?.name) return TOOL_NAMES[hyphenKey].name;
  for (const entry of Object.values(TOOL_NAMES)) {
    if (entry.kind === key || entry.configKey === key) return entry.name;
  }
  return key;
}

function renderSingleLine(text, { mono = false } = {}) {
  const cls = mono ? 'af-cell-ellipsis af-mono' : 'af-cell-ellipsis';
  return (
    <span className={cls} title={text}>
      {text}
    </span>
  );
}

/**
 * Closed list of 19 column types (BUILD-SPEC 3.1.17).
 * Each entry fixes font, alignment, tabular numerals, sortability, empty value, and default renderer.
 */
export const COLUMN_TYPES = Object.freeze({
  text: Object.freeze({
    font: 'sans',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : String(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return renderSingleLine(formatEmpty(value));
    },
  }),
  host: Object.freeze({
    font: 'mono',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : String(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return renderSingleLine(String(value).trim(), { mono: true });
    },
  }),
  url: Object.freeze({
    font: 'mono',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : String(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      const full = String(value).trim();
      return (
        <span className="af-mono af-cell-url" title={full}>
          {full}
        </span>
      );
    },
  }),
  ip: Object.freeze({
    font: 'mono',
    align: 'start',
    tabular: true,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : String(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return renderSingleLine(String(value).trim(), { mono: true });
    },
  }),
  cidr: Object.freeze({
    font: 'mono',
    align: 'start',
    tabular: true,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : String(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return renderSingleLine(String(value).trim(), { mono: true });
    },
  }),
  port: Object.freeze({
    font: 'mono',
    align: 'end',
    tabular: true,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : Number(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return <span className="af-mono af-tabular">{String(value).trim()}</span>;
    },
  }),
  'status-code': Object.freeze({
    font: 'mono',
    align: 'start',
    tabular: true,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : Number(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return <HttpStatusCode code={value} />;
    },
  }),
  count: Object.freeze({
    font: 'sans',
    align: 'end',
    tabular: true,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : Number(String(v).replace(/,/g, ''))),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      const num = Number(String(value).replace(/,/g, ''));
      if (Number.isFinite(num) && num === 0) {
        return <span className="af-cell-muted af-tabular">0</span>;
      }
      return <span className="af-tabular">{formatCount(value)}</span>;
    },
  }),
  bytes: Object.freeze({
    font: 'mono',
    align: 'end',
    tabular: true,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : v),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return <span className="af-mono af-tabular">{formatBytes(value)}</span>;
    },
  }),
  duration: Object.freeze({
    font: 'sans',
    align: 'end',
    tabular: true,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : v),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return <span className="af-tabular">{formatDuration(value)}</span>;
    },
  }),
  timestamp: Object.freeze({
    font: 'sans',
    align: 'start',
    tabular: true,
    sortable: true,
    emptyValue: 'Never',
    sortKey: (v) => parseServerTime(v),
    render: (value) => {
      const ms = parseServerTime(value);
      if (ms === null) return renderMutedEmpty('Never');
      return (
        <time
          className="af-tabular"
          dateTime={new Date(ms).toISOString()}
          title={formatExactTime(ms)}
        >
          {formatTimestamp(ms)}
        </time>
      );
    },
  }),
  severity: Object.freeze({
    font: 'sans',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : String(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return <SeverityBadge severity={value} />;
    },
  }),
  verdict: Object.freeze({
    font: 'sans',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: 'Unverified',
    sortKey: (v) => (isEmptyValue(v) ? null : String(v)),
    render: (value) => {
      if (isEmptyValue(value)) {
        return <span className="af-badge">Unverified</span>;
      }
      const key = String(value).trim().toLowerCase();
      const label = VERDICT_LABELS[key] || String(value).trim();
      return <span className="af-badge">{label}</span>;
    },
  }),
  state: Object.freeze({
    font: 'sans',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: 'Not run',
    sortKey: (v) => (isEmptyValue(v) ? null : String(v)),
    render: (value) => <StatusPill status={value || 'not_run'} />,
  }),
  tags: Object.freeze({
    font: 'sans',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => {
      const list = normalizeTagList(v);
      return list.length > 0 ? list : null;
    },
    render: (value) => {
      const list = normalizeTagList(value);
      if (list.length === 0) return renderMutedEmpty('-');
      const shown = list.slice(0, 4);
      const rest = list.length - shown.length;
      return (
        <span className="af-cell-tags" title={list.join(', ')}>
          {shown.map((tag, idx) => (
            <span key={`${tag}-${idx}`} className="af-badge">
              {tag}
            </span>
          ))}
          {rest > 0 && <span className="af-cell-muted">+{rest}</span>}
        </span>
      );
    },
  }),
  'found-by': Object.freeze({
    font: 'sans',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => {
      const list = normalizeTagList(v);
      return list.length > 0 ? list : null;
    },
    render: (value) => {
      const names = normalizeTagList(value).map(formatToolDisplayName).filter(Boolean);
      if (names.length === 0) return renderMutedEmpty('-');
      const head = names.slice(0, 2).join(', ');
      const rest = names.length - 2;
      return (
        <span className="af-cell-ellipsis" title={names.join(', ')}>
          {head}
          {rest > 0 ? ` +${rest}` : ''}
        </span>
      );
    },
  }),
  score: Object.freeze({
    font: 'sans',
    align: 'end',
    tabular: true,
    sortable: true,
    emptyValue: '-',
    sortKey: (v) => (isEmptyValue(v) ? null : Number(v)),
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      return <span className="af-tabular">{formatCount(value)}</span>;
    },
  }),
  boolean: Object.freeze({
    font: 'sans',
    align: 'start',
    tabular: false,
    sortable: true,
    emptyValue: 'No',
    sortKey: (v) => (v === null || v === undefined ? null : Boolean(v)),
    render: (value) => {
      const truthy =
        typeof value === 'boolean'
          ? value
          : ['true', 'yes', '1'].includes(String(value || '').trim().toLowerCase());
      return <span>{truthy ? 'Yes' : 'No'}</span>;
    },
  }),
  json: Object.freeze({
    font: 'mono',
    align: 'start',
    tabular: false,
    sortable: false,
    emptyValue: '-',
    sortKey: () => null,
    render: (value) => {
      if (isEmptyValue(value)) return renderMutedEmpty('-');
      let str;
      if (typeof value === 'string') {
        str = value.trim();
      } else {
        try {
          str = JSON.stringify(value);
        } catch {
          str = String(value);
        }
      }
      if (!str || str === '{}' || str === '[]') return renderMutedEmpty('-');
      return renderSingleLine(str, { mono: true });
    },
  }),
});

export const COLUMN_TYPE_KEYS = Object.freeze(Object.keys(COLUMN_TYPES));

export default COLUMN_TYPES;
