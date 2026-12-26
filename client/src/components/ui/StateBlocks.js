import React from 'react';
import { Spinner } from 'react-bootstrap';
import Callout from './Callout';

export function LoadingState({ message = null, label = null, className = 'py-4' }) {
  return (
    <div
      className={`text-center ${className}`}
      style={{ color: 'var(--af-text-secondary)' }}
      role="status"
      aria-live="polite"
    >
      <Spinner animation="border" size="sm" className="me-2" />
      <span>{message || label || 'Loading...'}</span>
    </div>
  );
}

export function EmptyState({
  icon = 'bi-inbox',
  title = 'Nothing here yet',
  description = '',
  body = '',
  action = null,
  className = 'py-4',
}) {
  const text = description || body;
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
      {text && <div className="small mb-3">{text}</div>}
      {action}
    </div>
  );
}

export function ErrorBanner({
  error,
  message = null,
  onRetry = null,
  details = null,
  compact = false,
  className = 'mb-3',
}) {
  const err = error || message;
  if (!err) return null;
  const text = typeof err === 'string' ? err : err.message || 'An error occurred';
  return (
    <Callout
      tone="danger"
      compact={compact}
      details={details}
      action={onRetry ? { label: 'Retry', onClick: onRetry } : null}
      className={className}
    >
      {text}
    </Callout>
  );
}
