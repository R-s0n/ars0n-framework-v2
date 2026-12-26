import React from 'react';
import { formatCount } from '../../utils/formatters';

function isMissingValue(value) {
  if (value === null || value === undefined) return true;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed === '' || trimmed.toLowerCase() === 'n/a';
  }
  return false;
}

/**
 * Shared metric strip / grid used by ToolCard, Overview KPI bands, and results headers (BUILD-SPEC 2.5).
 */
export default function MetricGrid({
  metrics = [],
  variant = 'card',
  className = '',
}) {
  if (!Array.isArray(metrics) || metrics.length === 0) return null;

  const isKpi = variant === 'kpi';
  const variantClass = isKpi ? 'is-kpi' : variant === 'strip' ? 'is-strip' : '';

  return (
    <div className={`af-stats ${variantClass} ${className}`.trim()}>
      {metrics.map((m, idx) => {
        const key = m.key || m.label || idx;
        const missing = !m.loading && isMissingValue(m.value);
        const isNumeric = !missing && typeof m.value === 'number' && !Number.isNaN(m.value);
        const isZero = isNumeric && m.value === 0;
        const formatted = isNumeric ? formatCount(m.value) : String(m.value ?? '');
        const hasOf = !missing && typeof m.of === 'number' && !Number.isNaN(m.of);

        const valClasses = [
          'af-stat-v',
          missing ? 'is-empty' : '',
          isZero ? 'is-zero' : '',
          m.tone === 'critical' && !missing && !isZero ? 'is-critical' : '',
        ]
          .filter(Boolean)
          .join(' ');

        const subText =
          m.sub ||
          (missing && m.emptyReason ? m.emptyReason : null) ||
          (m.tone === 'critical' && !missing && !isZero ? 'Critical' : null);

        const emptyTitle = missing ? (m.emptyReason || 'Not recorded') : undefined;

        const body = (
          <>
            <span className="af-stat-l">{m.label}</span>
            {m.loading ? (
              <span className="af-stat-skel" aria-hidden="true" />
            ) : (
              <span className={valClasses} title={emptyTitle}>
                {missing ? '-' : formatted}
                {hasOf && (
                  <span className="af-stat-of">
                    {' / '}
                    {formatCount(m.of)}
                  </span>
                )}
              </span>
            )}
            {subText && <span className="af-stat-sub">{subText}</span>}
            {m.footer && <span className="af-stat-foot">{m.footer}</span>}
          </>
        );

        if (isKpi && m.href) {
          return (
            <a
              key={key}
              className="af-stat af-stat--link"
              href={m.href}
              title={m.title}
            >
              {body}
            </a>
          );
        }

        if (isKpi && typeof m.onClick === 'function') {
          return (
            <button
              key={key}
              type="button"
              className="af-stat af-stat--btn"
              onClick={m.onClick}
              title={m.title}
              aria-expanded={m.ariaExpanded}
              aria-controls={m.ariaControls}
            >
              {body}
            </button>
          );
        }

        return (
          <div key={key} className="af-stat" title={m.title}>
            {body}
          </div>
        );
      })}
    </div>
  );
}
