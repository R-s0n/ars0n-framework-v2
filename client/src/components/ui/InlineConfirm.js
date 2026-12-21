import React, { useEffect, useId, useRef } from 'react';
import Button from './Button';
import Callout from './Callout';

const VERB_TO_PENDING = {
  delete: 'Deleting\u2026',
  remove: 'Removing\u2026',
  revoke: 'Revoking\u2026',
  disable: 'Disabling\u2026',
  discard: 'Discarding\u2026',
  demote: 'Demoting\u2026',
  cancel: 'Cancelling\u2026',
  stop: 'Stopping\u2026',
  reset: 'Resetting\u2026',
  regenerate: 'Regenerating\u2026',
  rotate: 'Rotating\u2026',
  overwrite: 'Overwriting\u2026',
  replace: 'Replacing\u2026',
  purge: 'Purging\u2026',
  clear: 'Clearing\u2026',
  run: 'Running\u2026',
  add: 'Adding\u2026',
  turn: 'Updating\u2026',
  switch: 'Switching\u2026',
};

function derivePendingLabel(confirmLabel) {
  const firstWord = String(confirmLabel || '').trim().split(/\s+/)[0]?.toLowerCase() || '';
  return VERB_TO_PENDING[firstWord] || 'Working\u2026';
}

export default function InlineConfirm({
  open = false,
  title,
  body = null,
  facts = null,
  confirmLabel,
  tone = 'danger',
  cancelLabel = 'Cancel',
  pending = false,
  pendingLabel = null,
  error = null,
  onConfirm,
  onCancel,
  confirmIcon = null,
  className = '',
  ...rest
}) {
  const headingRef = useRef(null);
  const triggerRef = useRef(null);
  const wasOpenRef = useRef(false);
  const titleId = useId();

  useEffect(() => {
    if (open && !wasOpenRef.current) {
      triggerRef.current = typeof document !== 'undefined' ? document.activeElement : null;
      wasOpenRef.current = true;
      if (headingRef.current && typeof headingRef.current.focus === 'function') {
        headingRef.current.focus();
      }
    } else if (!open && wasOpenRef.current) {
      wasOpenRef.current = false;
      const trigger = triggerRef.current;
      triggerRef.current = null;
      if (trigger && trigger.isConnected && typeof trigger.focus === 'function') {
        trigger.focus();
      }
    }
  }, [open]);

  useEffect(() => {
    return () => {
      if (wasOpenRef.current) {
        wasOpenRef.current = false;
        const trigger = triggerRef.current;
        triggerRef.current = null;
        if (trigger && trigger.isConnected && typeof trigger.focus === 'function') {
          trigger.focus();
        }
      }
    };
  }, []);

  if (!open) return null;

  const safeTone = tone === 'primary' ? 'primary' : 'danger';
  const confirmTier = safeTone;
  const effectivePendingLabel = pendingLabel || derivePendingLabel(confirmLabel);

  const handleKeyDown = (event) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      if (!pending && onCancel) {
        onCancel();
      }
    }
  };

  const classes = [
    'af-inline-confirm',
    `af-inline-confirm--${safeTone}`,
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div
      className={classes}
      role="region"
      aria-labelledby={titleId}
      onKeyDown={handleKeyDown}
      {...rest}
    >
      <h3
        ref={headingRef}
        id={titleId}
        className="af-inline-confirm-title"
        tabIndex={-1}
      >
        {title}
      </h3>
      {body && <div className="af-inline-confirm-body">{body}</div>}
      {Array.isArray(facts) && facts.length > 0 && (
        <dl className="af-inline-confirm-facts">
          {facts.map((fact, idx) => (
            <React.Fragment key={fact.label || idx}>
              <dt>{fact.label}</dt>
              <dd>{fact.value}</dd>
            </React.Fragment>
          ))}
        </dl>
      )}
      {error && (
        <Callout tone="danger" compact>
          {error}
        </Callout>
      )}
      <div className="af-inline-confirm-actions">
        <Button
          tier={confirmTier}
          icon={confirmIcon}
          busy={pending}
          busyLabel={effectivePendingLabel}
          onClick={onConfirm}
        >
          {confirmLabel}
        </Button>
        <Button
          tier="link"
          disabled={pending}
          onClick={onCancel}
        >
          {cancelLabel}
        </Button>
      </div>
    </div>
  );
}
