import React from 'react';
import { Col, Card, Button, Spinner } from 'react-bootstrap';
import { formatCount } from '../../utils/formatters';

/**
 * Legacy URL discovery tool card, lifted out of App.js during Area 1c extraction.
 * Replaced by ToolCard in Area 2d.
 */
export default function URLToolCard({ tool }) {
  const count = tool.resultCount || 0;
  const secondaryZero = !tool.secondaryCount || tool.secondaryCount === '-' || tool.secondaryCount === '0';
  return (
    <Col className="mb-3">
      <Card
        className={`h-100 text-center af-tool-card ${tool.isScanning ? 'af-card-running' : ''}`.trim()}
        style={{ minHeight: '250px' }}
      >
        <Card.Body className="d-flex flex-column">
          <Card.Title className="mb-2 fs-6">
            <a
              href={tool.link}
              className="text-decoration-none"
              style={{ color: 'var(--af-text)' }}
              target="_blank"
              rel="noopener noreferrer"
            >
              {tool.name}
            </a>
          </Card.Title>
          <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
            {tool.description}
          </Card.Text>
          <div className="mt-auto">
            <div className="af-metric-grid mb-3 card-metric">
              {tool.secondaryLabel && (
                <div className="af-metric-cell">
                  <div className={`af-metric-val ${secondaryZero ? 'is-zero' : ''}`.trim()}>
                    {tool.secondaryCount}
                  </div>
                  <div className="af-metric-label card-metric-label" title={tool.secondaryLabel}>
                    {tool.secondaryLabel}
                  </div>
                </div>
              )}
              <div className="af-metric-cell">
                <div className={`af-metric-val ${count > 0 ? '' : 'is-zero'}`.trim()}>
                  {formatCount(count)}
                </div>
                <div className="af-metric-label card-metric-label" title={tool.resultLabel}>
                  {tool.resultLabel}
                </div>
              </div>
            </div>
            <div className="af-card-actions">
              {tool.onConfig && (
                <Button
                  variant="secondary"
                  size="sm"
                  className="af-btn-secondary"
                  onClick={tool.onConfig}
                  disabled={!tool.isActive || tool.isScanning}
                >
                  Config
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                className="af-btn-secondary"
                onClick={tool.onResults}
                disabled={!(tool.resultCount > 0) && (!tool.status || tool.status !== 'success')}
              >
                Results
              </Button>
              <Button
                variant="secondary"
                size="sm"
                className="af-btn-scan"
                onClick={tool.onScan}
                disabled={!tool.isActive || tool.isScanning}
              >
                <span className="btn-content">
                  {tool.isScanning ? <Spinner animation="border" size="sm" /> : 'Scan'}
                </span>
              </Button>
            </div>
          </div>
        </Card.Body>
      </Card>
    </Col>
  );
}
