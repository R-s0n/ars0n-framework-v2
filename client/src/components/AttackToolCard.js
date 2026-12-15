import { Card, Button, Spinner } from 'react-bootstrap';
import { formatCount } from '../utils/formatters';

// One tool that tests attack vectors.
//
// Deliberately the same shape as every other tool card in the workflow: the name linking to the
// project, one subtitle line saying what it does, centered metrics, and evenly distributed
// Config -> Results -> Scan actions (Scan anchored far right).

const AttackToolCard = ({ tool, status, onConfig, onScan, onResults, disabled = false }) => {
  const eligibility = status?.eligibility;
  const scan = status?.scan;
  const running = scan?.status === 'running';

  const unit = eligibility?.scan_unit || 'vector';
  const unitLabel = unit === 'URL' ? 'URLs' : 'Vectors';
  const scanCount = eligibility?.scan_count;
  const dedupes = unit !== 'vector' && scanCount !== undefined && scanCount !== eligibility?.eligible;

  const primary = running
    ? `${formatCount(scan.completed_vectors)}/${formatCount(scan.eligible_vectors)}`
    : (eligibility
      ? (dedupes ? formatCount(scanCount) : `${formatCount(eligibility.eligible)}/${formatCount(eligibility.total)}`)
      : '-');
  const primaryLabel = running
    ? `${unitLabel} Scanned`
    : (dedupes ? `${unitLabel} to Scan` : 'Eligible Attack Vectors');
  const secondaryRaw = running ? (scan.finding_count || 0) : (scan?.finding_count ?? 0);
  const primaryZero = !running && (!eligibility || (dedupes ? !scanCount : !eligibility.eligible));

  return (
    <Card
      className={`h-100 text-center af-tool-card ${running ? 'af-card-running' : ''}`.trim()}
      style={{ minHeight: '250px' }}
    >
      <Card.Body className="d-flex flex-column">
        <Card.Title className="mb-2 fs-6">
          <a
            href={tool.url}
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

        {/* Metrics AND buttons share one bottom-pinned block, so every card in a row aligns cleanly. */}
        <div className="mt-auto">
          {status && (
            <div className="mb-3">
              <div className="af-metric-grid card-metric">
                <div className="af-metric-cell">
                  <div className={`af-metric-val ${primaryZero ? 'is-zero' : ''}`.trim()}>
                    {running && <Spinner animation="border" size="sm" className="me-2" />}
                    {primary}
                  </div>
                  <div className="af-metric-label card-metric-label" title={primaryLabel}>
                    {primaryLabel}
                  </div>
                </div>
                <div className="af-metric-cell">
                  <div className={`af-metric-val ${secondaryRaw > 0 ? 'is-critical' : 'is-zero'}`}>
                    {formatCount(secondaryRaw)}
                  </div>
                  <div className="af-metric-label card-metric-label">Findings</div>
                </div>
              </div>
              {running && scan.current_host && (
                <div
                  className="mt-1 text-truncate af-mono"
                  style={{ fontSize: '0.72rem', color: 'var(--af-text-tertiary)' }}
                >
                  {scan.current_host}
                </div>
              )}
            </div>
          )}
          <div className="af-card-actions">
            <Button
              variant="secondary"
              size="sm"
              className="af-btn-secondary"
              disabled={disabled}
              onClick={() => onConfig && onConfig(tool)}
            >
              Config
            </Button>
            <Button
              variant="secondary"
              size="sm"
              className="af-btn-secondary"
              disabled={disabled}
              onClick={() => onResults && onResults(tool)}
            >
              Results
            </Button>
            <Button
              variant="secondary"
              size="sm"
              className="af-btn-scan"
              disabled={disabled || running}
              onClick={() => onScan && onScan(tool)}
            >
              {running ? 'Scanning' : 'Scan'}
            </Button>
          </div>
        </div>
      </Card.Body>
    </Card>
  );
};

export default AttackToolCard;
