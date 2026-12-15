import React from 'react';
import { Alert, Spinner, Button } from 'react-bootstrap';

export function LoadingState({ message = 'Loading...', className = 'py-4' }) {
  return (
    <div
      className={`text-center ${className}`}
      style={{ color: 'var(--af-text-secondary)' }}
      role="status"
      aria-live="polite"
    >
      <Spinner animation="border" size="sm" className="me-2" />
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({
  icon = 'bi-inbox',
  title = 'Nothing here yet',
  description = '',
  action = null,
  className = 'py-4',
}) {
  return (
    <div className={`text-center ${className}`} style={{ color: 'var(--af-text-secondary)' }}>
      <i
        className={`bi ${icon} d-block mb-2`}
        style={{ fontSize: '2rem', color: 'var(--af-text-tertiary)' }}
        aria-hidden="true"
      />
      <div className="fw-semibold mb-1" style={{ color: 'var(--af-text)' }}>
        {title}
      </div>
      {description && <div className="small mb-3">{description}</div>}
      {action}
    </div>
  );
}

export function ErrorBanner({ error, onRetry = null, onDismiss = null, className = 'mb-3' }) {
  if (!error) return null;
  const text = typeof error === 'string' ? error : error.message || 'An error occurred';
  return (
    <Alert variant="danger" dismissible={Boolean(onDismiss)} onClose={onDismiss} className={className}>
      <div className="d-flex align-items-center justify-content-between gap-2">
        <span>
          <i className="bi bi-exclamation-triangle-fill me-2" aria-hidden="true" />
          {text}
        </span>
        {onRetry && (
          <Button variant="secondary" className="af-btn-secondary" size="sm" onClick={onRetry}>
            Retry
          </Button>
        )}
      </div>
    </Alert>
  );
}
