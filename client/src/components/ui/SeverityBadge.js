import React from 'react';

const SEVERITY_MAP = {
  critical: { key: 'critical', label: 'Critical' },
  high: { key: 'high', label: 'High' },
  medium: { key: 'medium', label: 'Medium' },
  med: { key: 'medium', label: 'Medium' },
  low: { key: 'low', label: 'Low' },
  info: { key: 'info', label: 'Info' },
  informational: { key: 'info', label: 'Info' },
};

export function SeverityBadge({ severity = 'info', count = null, className = '' }) {
  const normalized = SEVERITY_MAP[String(severity || 'info').trim().toLowerCase()] || SEVERITY_MAP.info;
  return (
    <span className={`af-sev ${normalized.key} ${className}`.trim()}>
      <span>{normalized.label}</span>
      {count !== null && count !== undefined && (
        <span className="af-num">{Number(count).toLocaleString('en-US')}</span>
      )}
    </span>
  );
}

export function HttpStatusCode({ code, className = '' }) {
  const num = Number(code);
  if (!Number.isFinite(num) || num <= 0) {
    return <span className={`text-secondary af-mono ${className}`.trim()}>-</span>;
  }
  const bucket = Math.floor(num / 100);
  const cls = bucket >= 2 && bucket <= 5 ? `s${bucket}` : '';
  return <span className={`af-status-code ${cls} ${className}`.trim()}>{num}</span>;
}

export default SeverityBadge;
