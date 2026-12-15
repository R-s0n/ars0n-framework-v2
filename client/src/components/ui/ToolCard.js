import React from 'react';
import { Card, Badge } from 'react-bootstrap';

function ToolCard({
  title,
  description,
  status = null,
  statusVariant = 'secondary',
  metrics = [],
  actions = null,
  className = '',
  children,
}) {
  return (
    <Card className={`h-100 text-white af-tool-card ${className}`}>
      <Card.Body className="d-flex flex-column">
        <div className="d-flex justify-content-between align-items-start gap-2 mb-2">
          <Card.Title className="text-danger fs-6 mb-0">{title}</Card.Title>
          {status && (
            <Badge bg={statusVariant} className="text-uppercase" style={{ fontSize: '0.72rem' }}>
              {status}
            </Badge>
          )}
        </div>
        {description && <Card.Text className="text-white-50 small mb-3">{description}</Card.Text>}
        {children}
        <div className="mt-auto">
          {metrics.length > 0 && (
            <div className="d-flex justify-content-between gap-2 mb-2 card-metric">
              {metrics.map((m, idx) => (
                <div key={m.label || idx} className="text-center flex-fill">
                  <div className={`fw-bold ${m.className || 'text-white'}`}>{m.value}</div>
                  <div className="text-muted small card-metric-label">{m.label}</div>
                </div>
              ))}
            </div>
          )}
          {actions && <div className="d-flex gap-2">{actions}</div>}
        </div>
      </Card.Body>
    </Card>
  );
}

export default ToolCard;
