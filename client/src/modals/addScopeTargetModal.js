import React, { useMemo, useRef, useState } from 'react';
import { Form } from 'react-bootstrap';
import { AppModal, Button, Callout } from '../components/ui';
import { PLANNED_TARGET_TYPES, TARGET_TYPES, targetTypeById } from '../data/targetTypes';
import { PRACTICE_TARGETS, PRACTICE_TARGETS_DOC } from '../data/practiceTargets';
import { wholeDomainChoice } from '../utils/wholeDomain';

/**
 * AddScopeTargetModal (BUILD-SPEC 3.15.1 row 3, 3.20.2 + Boards 10 & 11).
 * 720px dialog with a single scrollable row of 184px target type cards (available + planned),
 * arrow scroll buttons, single "Unlocks ..." line below the row, inline validation,
 * duplicate callout, optional custom workflow selector, and Restrict visibility checkbox.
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
  customWorkflows = [],
  practiceOpen = false,
}) {
  const closeFn = onHide || handleClose;
  const radioRefs = useRef([]);
  const stripRef = useRef(null);
  const [inlineError, setInlineError] = useState('');
  const [duplicateError, setDuplicateError] = useState('');
  const [plannedNotice, setPlannedNotice] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [showPractice, setShowPractice] = useState(practiceOpen);

  const selectedTypeId = selections.type || 'Wildcard';
  const selectedRec = useMemo(
    () => targetTypeById(selectedTypeId) || TARGET_TYPES[0],
    [selectedTypeId]
  );

  const allCards = useMemo(
    () => [
      ...TARGET_TYPES.map((r) => ({ ...r, isPlanned: r.status === 'coming-soon' })),
      ...PLANNED_TARGET_TYPES.map((r) => ({ ...r, isPlanned: true })),
    ],
    []
  );

  const matchingCustomWorkflows = useMemo(() => {
    const wfBase = selectedRec?.workflow || '';
    if (!wfBase || !Array.isArray(customWorkflows)) return [];
    return customWorkflows.filter((w) => w && w.base === wfBase);
  }, [customWorkflows, selectedRec]);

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
    setPlannedNotice('');
    handleSelect?.('type', typeId);
    handleSelect?.('workflowId', '');
    handleSelect?.('wholeDomain', false);
  };

  const announcePlanned = (rec) => {
    setPlannedNotice(`${rec.label} is under construction. It cannot be added yet.`);
  };

  const scrollStrip = (dir) => {
    const el = stripRef.current;
    if (!el) return;
    const step = 384 * dir;
    if (typeof el.scrollBy === 'function') {
      el.scrollBy({ left: step, behavior: 'smooth' });
    } else {
      el.scrollLeft += step;
    }
  };

  const handleRadioKeyDown = (event, index) => {
    if (event.key === 'Enter' || event.key === ' ') {
      const current = allCards[index];
      if (current?.isPlanned) {
        event.preventDefault();
        announcePlanned(current);
      }
      return;
    }
    if (!['ArrowDown', 'ArrowUp', 'ArrowRight', 'ArrowLeft'].includes(event.key)) return;
    event.preventDefault();
    const delta = event.key === 'ArrowDown' || event.key === 'ArrowRight' ? 1 : -1;
    const nextIdx = (index + delta + allCards.length) % allCards.length;
    const nextRec = allCards[nextIdx];
    if (!nextRec) return;
    if (nextRec.isPlanned) {
      announcePlanned(nextRec);
    } else {
      handleSelectType(nextRec.id);
    }
    const targetEl = radioRefs.current[nextIdx];
    targetEl?.focus?.();
    targetEl?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });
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

  const pickPractice = (site) => {
    handleSelectType(site.type);
    handleSelect?.('inputText', site.target);
    setShowPractice(false);
    document.getElementById('scopeTargetInput')?.focus();
  };
  const practiceSite = PRACTICE_TARGETS.find((p) => p.type === selectedTypeId && p.target === String(selections.inputText || '').trim());

  const typed = String(selections.inputText || '').trim() !== '' && !practiceSite;
  const isRestricted = selections.visibility === 'restricted';
  const choice = selectedTypeId === 'URL' ? wholeDomainChoice(selections.inputText) : null;
  const refusal = choice && selections.wholeDomain && /no domain of its own/.test(errorMessage) ? errorMessage : '';
  const combinedBannerError = duplicateError || (refusal ? '' : errorMessage);

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="lg"
      dialogClassName="af-add-target-modal"
      centered
      title="Add scope target"
      lead="Choose a target type and enter the scope as written in the program."
      dirty={typed}
      footerActions={({ requestClose }) => (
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
          <Button tier="link" size="lg" disabled={submitting} onClick={requestClose}>
            Cancel
          </Button>
        </>
      )}
    >
      <Form className="af-form-stack" onSubmit={handleSubmit}>
        <div className="af-typerow">
          <div className="af-typerow-head">
            <div id="af-target-type-label" className="af-a5-muted">
              Target type
            </div>
            <div className="af-typerow-arrows">
              <Button
                tier="secondary"
                size="sm"
                aria-label="Scroll target types left"
                onClick={() => scrollStrip(-1)}
              >
                <i className="bi bi-chevron-left" aria-hidden="true" />
              </Button>
              <Button
                tier="secondary"
                size="sm"
                aria-label="Scroll target types right"
                onClick={() => scrollStrip(1)}
              >
                <i className="bi bi-chevron-right" aria-hidden="true" />
              </Button>
            </div>
          </div>

          <div
            ref={stripRef}
            className="af-typecards"
            role="radiogroup"
            aria-labelledby="af-target-type-label"
            aria-label="Target type"
          >
            {allCards.map((rec, idx) => {
              const isSelected = !rec.isPlanned && selectedTypeId === rec.id;
              return (
                <button
                  key={rec.id}
                  ref={(el) => {
                    radioRefs.current[idx] = el;
                  }}
                  type="button"
                  role="radio"
                  aria-checked={isSelected}
                  aria-disabled={rec.isPlanned ? 'true' : undefined}
                  tabIndex={isSelected ? 0 : -1}
                  className="af-typecard"
                  onClick={() => (rec.isPlanned ? announcePlanned(rec) : handleSelectType(rec.id))}
                  onKeyDown={(e) => handleRadioKeyDown(e, idx)}
                >
                  <span className="af-typecard-nm">{rec.label}</span>
                  <span className="af-typecard-ds">{rec.oneLine}</span>
                  {rec.isPlanned && (
                    <span className="af-typecard-ft">
                      <span className="af-typecard-soon">Under construction</span>
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          {selectedRec?.unlocks && (
            <p className="af-type-unlocks">{selectedRec.unlocks}</p>
          )}
          <div className="af-type-planned-note" role="status" aria-live="polite">
            {plannedNotice}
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
            <div className="af-a5-hint mt-1">{practiceSite ? practiceSite.rule : selectedRec.inputHint}</div>
          )}
        </Form.Group>

        {choice && (
          <div>
            <Form.Check
              type="checkbox"
              id="scopeTargetWholeDomain"
              className="af-a5-muted"
              label={choice.domain ? `Include the whole domain ${choice.domain}` : 'Include the whole domain'}
              checked={Boolean(selections.wholeDomain)}
              isInvalid={Boolean(refusal)}
              aria-invalid={Boolean(refusal)}
              aria-describedby="scopeTargetWholeDomainHint"
              onChange={(e) => handleSelect?.('wholeDomain', e.target.checked)}
            />
            <div
              id="scopeTargetWholeDomainHint"
              className={refusal ? 'invalid-feedback d-block' : 'af-a5-hint mt-1'}
              role={refusal ? 'alert' : undefined}
            >
              {refusal || `Without it, tools request only ${choice.host} and the hosts you open while recording.`}
            </div>
          </div>
        )}

        <div className="af-practice">
          <Button
            tier="link"
            size="sm"
            aria-expanded={showPractice}
            aria-controls="af-practice-list"
            onClick={() => setShowPractice((v) => !v)}
          >
            {showPractice ? 'Hide practice sites' : 'No program yet? Use a practice site'}
          </Button>
          {showPractice && (
            <div id="af-practice-list" className="af-practice-list">
              <p className="af-a5-hint">
                The owners of these sites invite you to scan them.{' '}
                <a href={PRACTICE_TARGETS_DOC} className="af-inline-link" onClick={() => !typed && closeFn?.()}>Read their rules</a>
              </p>
              <ul>
                {PRACTICE_TARGETS.map((site) => (
                  <li key={site.id}>
                    <div>
                      <div className="af-practice-name">{site.name}<span>{site.owner}</span></div>
                      <div className="af-mono">{site.target}</div>
                      <div className="af-practice-learn">{site.learn}</div>
                    </div>
                    <Button
                      tier="secondary"
                      size="sm"
                      aria-label={`Use ${site.name}`}
                      disabled={existingIdentityKeys.has(targetTypeById(site.type).identityKey(site.target))}
                      onClick={() => pickPractice(site)}
                    >
                      {existingIdentityKeys.has(targetTypeById(site.type).identityKey(site.target)) ? 'Added' : 'Use'}
                    </Button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        {matchingCustomWorkflows.length > 0 && (
          <Form.Group controlId="scopeTargetWorkflow">
            <Form.Label className="af-a5-muted mb-1">Workflow</Form.Label>
            <Form.Select
              value={selections.workflowId || ''}
              onChange={(e) => handleSelect?.('workflowId', e.target.value)}
            >
              <option value="">{`${selectedRec.label} (default)`}</option>
              {matchingCustomWorkflows.map((wf) => (
                <option key={wf.id} value={wf.id}>
                  {wf.name}
                </option>
              ))}
            </Form.Select>
          </Form.Group>
        )}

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
