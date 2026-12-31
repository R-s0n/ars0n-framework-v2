import React from 'react';
import { formatCount } from '../utils/formatters';

function linkName({ label, value, side }) {
  const number = value == null ? `${label}, no number yet` : `${formatCount(value)} ${label}`;
  return side ? `${number}, ${side}` : number;
}

/**
 * The numbers of the open target, right under the TargetBar. Items come from useKeyMetrics.
 */
export default function KeyMetricsBar({ items = [] }) {
  if (items.length === 0) return null;

  return (
    <div className="af-metrics" role="group" aria-label="Key metrics">
      {items.map((item) => (
        <a
          key={item.kind}
          className={`af-metric${item.active ? ' is-active' : ''}`}
          href={item.href}
          title={item.title}
          aria-label={linkName(item)}
          aria-current={item.active ? 'true' : undefined}
        >
          <span className="af-metric-line">
            <span className={`af-metric-value${item.value == null ? ' is-empty' : ''}`}>{formatCount(item.value)}</span>
            {item.side && (
              <span className={`af-metric-side${item.tone ? ` is-${item.tone}` : ''}`}>{item.side}</span>
            )}
          </span>
          <span className="af-metric-label">{item.label}</span>
        </a>
      ))}
    </div>
  );
}
