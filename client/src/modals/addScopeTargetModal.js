import React, { useMemo, useRef, useState } from 'react';
import { Form } from 'react-bootstrap';
import { AppModal, Button, Callout } from '../components/ui';
import { TARGET_TYPES, targetTypeById } from '../data/targetTypes';

/**
 * AddScopeTargetModal (BUILD-SPEC 3.15.1 row 3, 3.20.2).
 * A7 Form dialog with TARGET_TYPES radio cards, inline validation, duplicate callout,
 * and Restrict visibility checkbox.
 */
export default function AddScopeTargetModal({
  show,
  handleClose,
  onHide,
  selections = {},
  handleSelect,
  handleFormSubmit,
  errorMessage = '',
  scopeTargets = [],
}) {
  const closeFn = onHide || handleClose;
  const radioRefs = useRef([]);
  const [inlineError, setInlineError] = useState('');
  const [duplicateError, setDuplicateError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const selectedTypeId = selections.type || 'Wildcard';
  const selectedRec = useMemo(
    () => targetTypeById(selectedTypeId) || TARGET_TYPES[0],
    [selectedTypeId]
  );

  const availableRecords = useMemo(
    () => TARGET_TYPES.filter((r) => r.status !== 'coming-soon'),
    []
  );

  const existingIdentityKeys = useMemo(() => {
    const set = new Set();
    for (const t of Array.isArray(scopeTargets) ? scopeTargets : []) {
      const rec = targetTypeById(t?.type);
      if (rec && t?.scope_target) {
        set.add(rec.identityKey(t.scope_target));
      }
    }
    return set;
  }, [scopeTargets]);

  const handleSelectType = (typeId) => {
    setInlineError('');
    setDuplicateError('');
    handleSelect?.('type', typeId);
  };

  const handleRadioKeyDown = (event, index) => {
    if (!['ArrowDown', 'ArrowUp', 'ArrowRight', 'ArrowLeft'].includes(event.key)) return;
    event.preventDefault();
    const delta = event.key === 'ArrowDown' || event.key === 'ArrowRight' ? 1 : -1;
    const nextIdx = (index + delta + availableRecords.length) % availableRecords.length;
    const nextRec = availableRecords[nextIdx];
    if (nextRec) {
      handleSelectType(nextRec.id);
      radioRefs.current[nextIdx]?.focus?.();
    }
  };

  const handleSubmit = async (e) => {
    if (e) e.preventDefault();
    setInlineError('');
    setDuplicateError('');

    const rawVal = String(selections.inputText || '').trim();
    if (!selections.type) {
      handleSelect?.('type', selectedRec.id);
    }

    const check = selectedRec.validate(rawVal);
    if (!check.valid) {
      setInlineError(check.message);
      return;
    }

    const key = selectedRec.identityKey(rawVal);
    if (existingIdentityKeys.has(key)) {
      setDuplicateError(`${rawVal} is already a scope target. Open it from the target switcher.`);
      return;
    }

    if (typeof handleFormSubmit === 'function') {
      setSubmitting(true);
      try {
        await handleFormSubmit();
      } finally {
        setSubmitting(false);
      }
    }
  };

  const isRestricted = selections.visibility === 'restricted';
  const combinedBannerError = duplicateError || errorMessage;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="md"
      centered
      title="Add scope target"
      lead="Choose a target type and enter the scope as written in the program."
      footerActions={
        <>
          <Button
            tier="primary"
            size="lg"
            busy={submitting}
            busyLabel="Adding\u2026"
            disabled={submitting || !String(selections.inputText || '').trim()}
            onClick={handleSubmit}
          >
            Add scope target
          </Button>
          <Button tier="link" size="lg" disabled={submitting} onClick={closeFn}>
            Cancel
          </Button>
        </>
      }
    >
      <Form className="af-form-stack" onSubmit={handleSubmit}>
        <div>
          <div id="af-target-type-label" className="af-a5-muted mb-2">
            Target type
          </div>
          <div
            className="af-radio-cards"
            role="radiogroup"
            aria-labelledby="af-target-type-label"
            aria-label="Target type"
          >
            {TARGET_TYPES.map((rec) => {
              const isComingSoon = rec.status === 'coming-soon';
              const isSelected = !isComingSoon && selectedTypeId === rec.id;
              const availIdx = availableRecords.findIndex((a) => a.id === rec.id);

              if (isComingSoon) {
                return (
                  <div key={rec.id} className="af-radio-card is-coming-soon" aria-disabled="true">
                    <div className="af-radio-card-copy">
                      <span className="af-radio-card-title">{rec.label}</span>
                      <span className="af-radio-card-desc">{rec.oneLine}</span>
                      <span className="af-radio-card-unlocks">Not available yet</span>
                    </div>
                  </div>
                );
              }

              return (
                <button
                  key={rec.id}
                  ref={(el) => {
                    if (availIdx >= 0) radioRefs.current[availIdx] = el;
                  }}
                  type="button"
                  role="radio"
                  aria-checked={isSelected}
                  tabIndex={isSelected ? 0 : -1}
                  className="af-radio-card"
                  onClick={() => handleSelectType(rec.id)}
                  onKeyDown={(e) => handleRadioKeyDown(e, availIdx)}
                >
                  <span className="af-radio-dot" aria-hidden="true" />
                  <span className="af-radio-card-copy">
                    <span className="af-radio-card-title">{rec.label}</span>
                    <span className="af-radio-card-desc">{rec.oneLine}</span>
                    {rec.unlocks && (
                      <span className="af-radio-card-unlocks">{rec.unlocks}</span>
                    )}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <Form.Group controlId="scopeTargetInput">
          <Form.Label className="af-a5-muted mb-1">Scope target</Form.Label>
          <Form.Control
            type="text"
            placeholder={selectedRec.placeholder}
            value={selections.inputText || ''}
            isInvalid={Boolean(inlineError)}
            onChange={(e) => {
              setInlineError('');
              setDuplicateError('');
              handleSelect?.('inputText', e.target.value);
            }}
          />
          {inlineError ? (
            <Form.Control.Feedback type="invalid">{inlineError}</Form.Control.Feedback>
          ) : (
            <div className="af-a5-hint mt-1">{selectedRec.inputHint}</div>
          )}
        </Form.Group>

        <Form.Check
          type="checkbox"
          id="scopeTargetRestricted"
          className="af-a5-muted"
          label="Restrict this target to me, invited collaborators and admins"
          checked={isRestricted}
          onChange={(e) =>
            handleSelect?.('visibility', e.target.checked ? 'restricted' : 'workspace')
          }
        />

        {combinedBannerError && (
          <Callout tone="danger" compact>
            {combinedBannerError}
          </Callout>
        )}
      </Form>
    </AppModal>
  );
}
