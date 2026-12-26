import React, { useId } from 'react';

/**
 * Accessible form field wrapper (BUILD-SPEC 3.0 rule 5, 3.9.6).
 * Stacks label above control, links hint/error via aria-describedby, and shows optional CLI flag/provenance.
 */
export default function FormField({
  id = null,
  htmlFor = null,
  label,
  hint = null,
  error = null,
  caveat = null,
  flag = null,
  provenance = null,
  required = false,
  className = '',
  children,
}) {
  const autoId = useId();
  const fieldId = id || htmlFor || autoId;
  const hintId = hint ? `${fieldId}-hint` : null;
  const errorId = error ? `${fieldId}-error` : null;
  const caveatId = caveat ? `${fieldId}-caveat` : null;
  const describedBy = [hintId, caveatId, errorId].filter(Boolean).join(' ') || undefined;

  const content =
    typeof children === 'function'
      ? children({
          id: fieldId,
          'aria-describedby': describedBy,
          'aria-invalid': error ? 'true' : undefined,
          required: Boolean(required),
        })
      : children;

  return (
    <div className={`af-field ${error ? 'is-invalid' : ''} ${className}`.trim()}>
      {(label || flag || provenance) && (
        <div className="af-field-label-row">
          {label && (
            <label htmlFor={fieldId} className="af-field-label">
              {label}
              {required && (
                <span className="af-field-req" aria-hidden="true">
                  {' '}*
                </span>
              )}
            </label>
          )}
          {flag && <code className="af-field-flag">{flag}</code>}
          {provenance && <span className="af-field-prov">{provenance}</span>}
        </div>
      )}

      <div className="af-field-control">{content}</div>

      {hint && (
        <div id={hintId} className="af-field-hint">
          {hint}
        </div>
      )}

      {caveat && (
        <div id={caveatId} className="af-field-caveat">
          {caveat}
        </div>
      )}

      {error && (
        <div id={errorId} className="af-field-error" role="alert">
          {error}
        </div>
      )}
    </div>
  );
}
