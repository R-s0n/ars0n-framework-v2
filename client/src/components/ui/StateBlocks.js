import React from 'react';
import { Alert, Spinner, Button } from 'react-bootstrap';

export function LoadingState({ message = 'Loading...', className = 'py-4' }) {
  return (
    <div className={`text-center text-white-50 ${className}`} role="status" aria-live="polite">
      <Spinner animation="border" variant="danger" size="sm" className="me-2" />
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
    <div className={`text-center text-white-50 ${className}`}>
      <i className={`bi ${icon} d-block mb-2`} style={{ fontSize: '2rem', opacity: 0.55 }} aria-hidden="true" />
      <div className="fw-semibold text-light mb-1">{title}</div>
      {description && <div className="small text-white-50 mb-3">{description}</div>}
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
          <Button variant="outline-light" size="sm" onClick={onRetry}>
            Retry
          </Button>
        )}
      </div>
    </Alert>
  );
}
