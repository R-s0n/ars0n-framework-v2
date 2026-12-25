import React from 'react';
import { formatCount } from '../../utils/formatters';

/**
 * Legacy Request Flow Replay metric cell, lifted out of App.js during Area 1c extraction.
 * Replaced by MetricGrid / ToolCard in Area 2d.
 */
export default function FlowCardMetric({ metric, label, sub, sub2, title }) {
  const value = metric && metric.available ? metric.value : null;
  const missing = value === null || value === undefined;
  const tip = missing
    ? (metric && metric.error
      ? `This number could not be read: ${metric.error}`
      : 'This number has not been read yet.')
    : [title, metric.note].filter(Boolean).join(' ') || undefined;
  return (
    <div className="af-metric-cell" title={tip}>
      <div className={`af-metric-val ${missing ? 'is-warning' : (value > 0 ? '' : 'is-zero')}`.trim()}>
        {missing ? 'n/a' : formatCount(value)}
      </div>
      <div className="af-metric-label card-metric-label" title={label}>{label}</div>
      {!missing && sub && (
        <div className="af-mono" style={{ fontSize: '0.68rem', color: 'var(--af-text-tertiary)' }}>{sub}</div>
      )}
      {!missing && sub2 && (
        <div className="af-mono" style={{ fontSize: '0.64rem', color: 'var(--af-text-tertiary)' }}>{sub2}</div>
      )}
    </div>
  );
}
