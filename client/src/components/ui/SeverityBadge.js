import React from 'react';
import { formatCount } from '../../utils/formatters';

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_MAP = {
  critical: { key: 'critical', label: 'Critical' },
  high: { key: 'high', label: 'High' },
  medium: { key: 'medium', label: 'Medium' },
  med: { key: 'medium', label: 'Medium' },
  moderate: { key: 'medium', label: 'Medium' },
  low: { key: 'low', label: 'Low' },
  info: { key: 'info', label: 'Info' },
  informational: { key: 'info', label: 'Info' },
  unknown: { key: 'info', label: 'Info' },
};

export function SeverityBadge({
  severity = 'info',
  count = null,
  as = 'badge',
  pressed = false,
  onToggle = null,
  className = '',
}) {
  const normalized = SEVERITY_MAP[String(severity || 'info').trim().toLowerCase()] || SEVERITY_MAP.info;
  const content = (
    <>
      <span>{normalized.label}</span>
      {count !== null && count !== undefined && (
        <span className="af-num">{formatCount(count)}</span>
      )}
    </>
  );

  if (as === 'chip') {
    return (
      <button
        type="button"
        className={`af-sev is-chip ${normalized.key} ${className}`.trim()}
        aria-pressed={Boolean(pressed)}
        onClick={() => onToggle?.(normalized.key)}
      >
        {content}
      </button>
    );
  }

  return (
    <span className={`af-sev ${normalized.key} ${className}`.trim()}>
      {content}
    </span>
  );
}

export function SeveritySummary({
  counts = {},
  hideZero = true,
  as = 'badge',
  pressed = null,
  onToggle = null,
  className = '',
}) {
  const isPressed = (key) => {
    if (!pressed) return false;
    if (pressed instanceof Set) return pressed.has(key);
    if (Array.isArray(pressed)) return pressed.includes(key);
    return Boolean(pressed[key]);
  };

  const items = SEVERITY_ORDER.filter((key) => {
    const val = Number(counts?.[key] ?? 0);
    return !hideZero || val > 0;
  });

  if (items.length === 0) return null;

  return (
    <div className={`af-sev-summary ${className}`.trim()}>
      {items.map((key) => (
        <SeverityBadge
          key={key}
          severity={key}
          count={Number(counts?.[key] ?? 0)}
          as={as}
          pressed={isPressed(key)}
          onToggle={onToggle}
        />
      ))}
    </div>
  );
}

/**
 * Neutral HTTP status code number (Ground rule 3 / R11: target HTTP status codes carry no tone).
 */
export function HttpStatusCode({ code, className = '' }) {
  const num = Number(code);
  if (!Number.isFinite(num) || num <= 0) {
    return <span className={`text-secondary af-mono ${className}`.trim()}>-</span>;
  }
  return <span className={`af-status-code ${className}`.trim()}>{num}</span>;
}

export default SeverityBadge;
