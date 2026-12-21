import React, { useId, useState } from 'react';
import Button from './Button';

const TONES = {
  danger: { icon: 'bi-exclamation-circle', label: 'Danger', role: 'alert' },
  warning: { icon: 'bi-exclamation-triangle', label: 'Warning', role: 'status' },
  success: { icon: 'bi-check-lg', label: 'Success', role: 'status' },
  info: { icon: 'bi-info-circle', label: 'Info', role: 'status' },
};

function renderAction(action) {
  if (!action) return null;
  if (React.isValidElement(action)) return action;
  if (typeof action === 'object' && action.label) {
    return (
      <Button
        tier="link"
        size="sm"
        onClick={action.onClick}
        disabled={Boolean(action.disabled)}
      >
        {action.label}
      </Button>
    );
  }
  return action;
}

export default function Callout({
  tone = 'info',
  title = null,
  compact = false,
  action = null,
  details = null,
  detailsLabel = 'View details',
  hideDetailsLabel = 'Hide details',
  onDismiss = null,
  role = null,
  className = '',
  children,
  ...rest
}) {
  const [detailsOpen, setDetailsOpen] = useState(false);
  const detailsId = useId();
  const safeTone = Object.prototype.hasOwnProperty.call(TONES, tone) ? tone : 'info';
  const meta = TONES[safeTone];

  // Critical (danger) notices are not dismissible per the shared primitive spec.
  const canDismiss = Boolean(onDismiss) && safeTone !== 'danger';
  const hasDetails = details !== null && details !== undefined && details !== '';
  const actionEl = renderAction(action);

  const classes = [
    'af-callout',
    `af-callout--${safeTone}`,
    compact ? 'is-compact' : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={classes} role={role || meta.role} {...rest}>
      <div className="af-callout-row">
        <i className={`bi ${meta.icon} af-callout-icon`} aria-hidden="true" />
        <div className="af-callout-body">
          <span className="visually-hidden">{meta.label}: </span>
          {title && <span className="af-callout-title">{title} </span>}
          {children}
          {(actionEl || hasDetails) && (
            <span className="af-callout-actions ms-2">
              {actionEl}
              {hasDetails && (
                <Button
                  tier="link"
                  size="sm"
                  aria-expanded={detailsOpen}
                  aria-controls={detailsId}
                  onClick={() => setDetailsOpen((prev) => !prev)}
                >
                  {detailsOpen ? hideDetailsLabel : detailsLabel}
                </Button>
              )}
            </span>
          )}
        </div>
        {canDismiss && (
          <button
            type="button"
            className="af-callout-dismiss"
            aria-label="Dismiss notice"
            onClick={onDismiss}
          >
            <i className="bi bi-x-lg" aria-hidden="true" />
          </button>
        )}
      </div>
      {hasDetails && detailsOpen && (
        <div id={detailsId} className="af-well">
          {details}
        </div>
      )}
    </div>
  );
}
