import React from 'react';
import { Card } from 'react-bootstrap';
import StatusPill from './StatusPill';
import { formatCount } from '../../utils/formatters';

function ToolCard({
  title,
  titleHref = null,
  description,
  status = null,
  statusTone = null,
  running = false,
  metrics = [],
  actions = null,
  className = '',
  children,
}) {
  return (
    <Card className={`h-100 af-tool-card ${running ? 'af-card-running' : ''} ${className}`.trim()}>
      <Card.Body className="d-flex flex-column">
        <div className="d-flex justify-content-between align-items-start gap-2 mb-2">
          <Card.Title className="fs-6 mb-0">
            {titleHref ? (
              <a
                href={titleHref}
                className="text-decoration-none"
                style={{ color: 'var(--af-text)' }}
                target="_blank"
                rel="noopener noreferrer"
              >
                {title}
              </a>
            ) : (
              title
            )}
          </Card.Title>
          {status && <StatusPill status={status} tone={statusTone} />}
        </div>
        {description && (
          <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
            {description}
          </Card.Text>
        )}
        {children}
        <div className="mt-auto">
          {metrics.length > 0 && (
            <div className="af-metric-grid mb-3 card-metric">
              {metrics.map((m, idx) => {
                const rawVal = m.rawValue !== undefined ? m.rawValue : m.value;
                const displayVal = typeof m.value === 'number' ? formatCount(m.value) : m.value;
                const isZero =
                  rawVal === 0 ||
                  rawVal === '0' ||
                  rawVal === '-' ||
                  rawVal === null ||
                  rawVal === undefined;
                const toneClass = m.tone === 'critical'
                  ? 'is-critical'
                  : (m.tone === 'success'
                    ? 'is-success'
                    : (m.tone === 'warning' ? 'is-warning' : (isZero ? 'is-zero' : '')));
                return (
                  <div key={m.label || idx} className="af-metric-cell">
                    <div className={`af-metric-val ${toneClass} ${m.className || ''}`.trim()}>
                      {displayVal}
                    </div>
                    <div className="af-metric-label card-metric-label" title={m.label}>
                      {m.label}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
          {actions && <div className="af-card-actions">{actions}</div>}
        </div>
      </Card.Body>
    </Card>
  );
}

export default ToolCard;
